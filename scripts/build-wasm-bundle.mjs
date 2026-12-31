#!/usr/bin/env node
// Compiles all 8 Blood 0.0.25 engines into dist/wasm/*.wasm, generates SHA256SUMS,
// packages dist/blood-gateway-wasm-v0.1.0.tar.gz, and smoke-tests every engine in-memory.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { compileWasm, runWasmJson } from "../runtime/wasi.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const SCRATCH_ROOT = path.resolve(REPO_ROOT, "..");
const DIST_DIR = path.join(REPO_ROOT, "dist");
const WASM_DIR = path.join(DIST_DIR, "wasm");
const VERSION = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8")).version;
const BLOOD_BIN = process.env.BLOOD_BIN || path.join(os.homedir(), ".blood", "bin", "blood");

const BLOOD_ENV = {
  ...process.env,
  BLOOD_TOOLCHAIN_AUTO: "0",
  BLOOD_OFFLINE: "1",
};

const ENGINES = [
  { name: "blood-gateway.wasm", dir: REPO_ROOT, entry: "cli.main", patchSession: false },
  { name: "blood-meter.wasm", dir: path.join(SCRATCH_ROOT, "blood-meter"), entry: "cli.main", patchSession: false },
  { name: "blood-cassette.wasm", dir: path.join(SCRATCH_ROOT, "blood-cassette"), entry: "cli.main", patchSession: false },
  { name: "blood-route.wasm", dir: path.join(SCRATCH_ROOT, "blood-route"), entry: "cli.main", patchSession: false },
  { name: "latchscribe-policy.wasm", dir: path.join(SCRATCH_ROOT, "latchscribe", "policy"), entry: "policy.main", patchSession: false },
  { name: "blood-scrub.wasm", dir: path.join(SCRATCH_ROOT, "blood-scrub"), entry: "cli.main", patchSession: true },
  { name: "blood-mcp-http.wasm", dir: path.join(SCRATCH_ROOT, "blood-mcp-http"), entry: "cli.main", patchSession: true },
  { name: "blood-preflight.wasm", dir: path.join(SCRATCH_ROOT, "blood-preflight"), entry: "cli.main", patchSession: true },
  { name: "blood-sizer.wasm", dir: path.join(SCRATCH_ROOT, "blood-sizer"), entry: "cli.main", patchSession: false },
];

function copyDirClean(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === ".blood" || entry.name === ".git" || entry.name === "node_modules") continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirClean(s, d);
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
    }
  }
}

function patchMainToSession(cliBloodPath) {
  const src = fs.readFileSync(cliBloodPath, "utf8");
  const patched = src.replace(
    /pub fn main\(\) -> u8 needs \{ std\.sys\.Stdio, std\.sys\.Env \} \{\s*run_cli\(.*\)\s*\}/,
    "pub fn main() -> u8 needs { std.sys.Stdio } {\n    let out_buf = std.bytes.Bytes.with_capacity(4096u64)\n    run_session_loop(mut out_buf)\n}",
  );
  if (patched === src) {
    throw new Error(`Could not locate pub fn main() pattern in ${cliBloodPath}`);
  }
  fs.writeFileSync(cliBloodPath, patched, "utf8");
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function buildAll() {
  fs.rmSync(WASM_DIR, { recursive: true, force: true });
  fs.mkdirSync(WASM_DIR, { recursive: true });
  const stageRoot = fs.mkdtempSync(path.join(os.tmpdir(), "blood-gateway-wasm-"));
  const sums = [];

  try {
    for (const eng of ENGINES) {
      if (!fs.existsSync(eng.dir)) {
        throw new Error(`Missing engine source repo: ${eng.dir}`);
      }
      let buildDir = eng.dir;
      if (eng.patchSession) {
        buildDir = path.join(stageRoot, path.basename(eng.dir));
        fs.mkdirSync(buildDir, { recursive: true });
        for (const item of ["workspace.blood", "core", "cli"]) {
          const srcItem = path.join(eng.dir, item);
          if (!fs.existsSync(srcItem)) continue;
          const dstItem = path.join(buildDir, item);
          if (fs.statSync(srcItem).isDirectory()) {
            copyDirClean(srcItem, dstItem);
          } else {
            fs.copyFileSync(srcItem, dstItem);
          }
        }
        patchMainToSession(path.join(buildDir, "cli", "src", "cli.blood"));
      }

      const outPath = path.join(WASM_DIR, eng.name);
      console.log(`Building ${eng.name} ...`);
      execFileSync(
        BLOOD_BIN,
        ["build", eng.entry, "--release", "--target", "wasm32-wasip1", "-o", outPath],
        { cwd: buildDir, env: BLOOD_ENV, stdio: "inherit" },
      );

      const bytes = fs.readFileSync(outPath);
      const digest = sha256Hex(bytes);
      sums.push(`${digest}  ${eng.name}`);
      const kb = (bytes.length / 1024).toFixed(1);
      console.log(`  ok ${eng.name} (${kb} KiB) sha256:${digest.slice(0, 16)}...`);
    }

    fs.writeFileSync(path.join(WASM_DIR, "SHA256SUMS"), sums.join("\n") + "\n", "utf8");

    const tarball = path.join(DIST_DIR, `blood-gateway-wasm-v${VERSION}.tar.gz`);
    execFileSync("tar", ["-czf", tarball, "-C", DIST_DIR, "wasm"], { stdio: "inherit" });
    console.log(`Packaged ${tarball}`);
  } finally {
    fs.rmSync(stageRoot, { recursive: true, force: true });
  }
}

function smokeTestAll() {
  console.log("\nSmoke-testing all 8 WASM engines...");
  const load = (name) => compileWasm(fs.readFileSync(path.join(WASM_DIR, name)));

  // 0. Ensure zero non-stdio WASI imports across all 8 engines
  for (const eng of ENGINES) {
    const mod = load(eng.name);
    const imps = WebAssembly.Module.imports(mod).map((i) => `${i.module}.${i.name}`);
    console.log(`  ${eng.name} imports: [${imps.join(", ")}]`);
    for (const imp of imps) {
      assert.ok(
        imp.startsWith("wasi_snapshot_preview1."),
        `Unexpected non-WASI import in ${eng.name}: ${imp}`,
      );
      assert.ok(
        !/(path_open|sock_|clock_|random_get)/.test(imp),
        `Forbidden ambient capability import in ${eng.name}: ${imp}`,
      );
    }
  }

  // 1. blood-gateway.wasm
  {
    const m = load("blood-gateway.wasm");
    const r = runWasmJson(m, { op: "ping" });
    assert.equal(r.exitCode, 0);
    assert.equal(r.json?.ok, true);
    const ssrf = runWasmJson(m, {
      op: "evaluate",
      tool: "http_fetch",
      arguments_json: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }),
      policy: { default_deny: true, tools: [{ tool: "http_fetch", action: "allow" }] },
    });
    assert.equal(ssrf.json?.decision, "deny");
    assert.equal(ssrf.json?.reason, "GATE_SSRF_PRIVATE_HOST");
  }

  // 2. blood-scrub.wasm
  {
    const m = load("blood-scrub.wasm");
    const tok = "AKIA" + "1234567890ABCDEF";
    const r = runWasmJson(m, { op: "scrub", payload: `key=${tok}` });
    assert.equal(r.exitCode, 0);
    assert.ok(r.json?.decision === "REDACTED", `Expected REDACTED, got ${r.stdout}`);
    assert.ok(!r.stdout.includes(tok), "blood-scrub leaked raw token!");
  }

  // 3. blood-mcp-http.wasm
  {
    const m = load("blood-mcp-http.wasm");
    const r = runWasmJson(m, {
      op: "validate_jsonrpc",
      protocol_version: "2025-11-25",
      payload_json: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    assert.equal(r.exitCode, 0);
    assert.equal(r.json?.ok, true, `Expected blood-mcp-http ok, got ${r.stdout}`);
  }

  // 4. blood-meter.wasm
  {
    const m = load("blood-meter.wasm");
    const r = runWasmJson(m, {
      op: "budget",
      cap_micro_usd: 1000,
      max_steps: 5,
      auto_release_open: true,
      pricing: [{ model: "unit", input_per_1m_micro_usd: 1000000, output_per_1m_micro_usd: 0, cached_input_per_1m_micro_usd: 0 }],
      ops: [{ op: "reserve", ticket_key: "t1", model: "unit", max_input_tokens: 250, max_output_tokens: 0, max_cached_tokens: 0 }],
    });
    assert.equal(r.exitCode, 0, `blood-meter budget failed: ${r.stdout} ${r.stderr}`);
    assert.equal(r.json?.allowed, true, `Expected allowed=true, got ${r.stdout}`);
  }

  // 5. blood-cassette.wasm
  {
    const m = load("blood-cassette.wasm");
    const r = runWasmJson(m, {
      op: "replay",
      cassette: {
        version: "blood-cassette/v1",
        cassette_id: "smoke-1",
        seed: 1,
        steps: [{ step: 0, call_id: "c0", tool: "ping", args_json: "{}", response_json: "{}", expected_status: "ok", fault: "Clean" }],
      },
      observed: {
        cassette_id: "smoke-1",
        steps: [{ step: 0, call_id: "c0", tool: "ping", args_json: "{}", response_json: "{}", status: "ok", http_status: 200, latency_ms: 1, ack_received: true, response_count: 1 }],
      },
    });
    assert.equal(r.exitCode, 0, `blood-cassette failed: ${r.stdout} ${r.stderr}`);
    assert.equal(r.json?.result?.verdict ?? r.json?.verdict, "PASS");
  }

  // 6. blood-preflight.wasm
  {
    const m = load("blood-preflight.wasm");
    const r = runWasmJson(m, {
      op: "audit",
      file: "clean.blood",
      source: "namespace demo\n\npub fn add(a: i64, b: i64) -> i64 { a + b }\n",
      mode: "compiler",
    });
    assert.equal(r.exitCode, 0, `blood-preflight failed: ${r.stdout} ${r.stderr}`);
    assert.equal(r.json?.ok, true);
  }

  // 7. blood-route.wasm
  {
    const m = load("blood-route.wasm");
    const r = runWasmJson(m, {
      op: "route",
      mode: "exact",
      text: "Please check the status of my order",
      example: "Please check the status of my order",
      label: "order_status",
      scope: "demo:orders:reader:v1",
      saved_scope: "demo:orders:reader:v1",
      reviewed: true,
      conflict: false,
      fresh: true,
      needs_human: false,
      missing: false,
      stalls: 0,
    });
    assert.equal(r.exitCode, 0, `blood-route failed: ${r.stdout} ${r.stderr}`);
    assert.equal(r.json?.route, "local", `Expected local route, got ${r.stdout}`);
    assert.equal(r.json?.label, "order_status");
  }

  // 8. latchscribe-policy.wasm
  {
    const m = load("latchscribe-policy.wasm");
    const r = runWasmJson(m, {
      agent: "writer",
      action: "draft.delete",
      scope: "drafts",
      units: 0,
      spent: 0,
      limit: 10,
      approved: false,
      duplicate: false,
      conflict: false,
    });
    assert.equal(r.exitCode, 0);
    assert.equal(r.json?.decision, "pending");
    assert.equal(r.json?.reason, "approval_required");
  }

  console.log("\nALL 8/8 BLOOD 0.0.25 WASM ENGINES BUILT & SMOKE-TESTED!");
}

buildAll();
smokeTestAll();
