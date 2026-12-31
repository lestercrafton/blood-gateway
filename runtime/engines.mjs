// Fail-closed loader for all 9 Blood 0.0.25 WASM engines with mandatory SHA-256 verification.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { compileWasm, runWasmJson } from "./wasi.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
export const DEFAULT_WASM_DIR = process.env.BLOOD_GATEWAY_WASM_DIR || path.join(REPO_ROOT, "dist", "wasm");

export const ENGINE_NAMES = [
  "blood-gateway.wasm",
  "blood-scrub.wasm",
  "blood-mcp-http.wasm",
  "blood-meter.wasm",
  "blood-cassette.wasm",
  "blood-preflight.wasm",
  "blood-route.wasm",
  "latchscribe-policy.wasm",
  "blood-sizer.wasm",
];

function parseSha256Sums(text) {
  const map = new Map();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const m = trimmed.match(/^([0-9a-f]{64})\s+\*?(.+)$/i);
    if (!m) continue;
    map.set(path.basename(m[2]), m[1].toLowerCase());
  }
  return map;
}

export class BloodEngines {
  /**
   * @param {string} [wasmDir]
   */
  constructor(wasmDir = DEFAULT_WASM_DIR) {
    this.wasmDir = wasmDir;
    this.modules = new Map();
    this.hashes = new Map();
    this.sizes = new Map();
    this.loadAndVerifyAll();
  }

  loadAndVerifyAll() {
    const sumsPath = path.join(this.wasmDir, "SHA256SUMS");
    if (!fs.existsSync(sumsPath)) {
      throw new Error(`Missing SHA256SUMS in ${this.wasmDir}. Run 'npm run build:wasm' or install the release bundle.`);
    }
    const sums = parseSha256Sums(fs.readFileSync(sumsPath, "utf8"));
    for (const name of ENGINE_NAMES) {
      const expected = sums.get(name);
      if (!expected) {
        throw new Error(`SHA256SUMS is missing checksum for ${name}`);
      }
      const filePath = path.join(this.wasmDir, name);
      if (!fs.existsSync(filePath)) {
        throw new Error(`Missing WASM engine: ${filePath}`);
      }
      const bytes = fs.readFileSync(filePath);
      const actual = crypto.createHash("sha256").update(bytes).digest("hex");
      if (actual !== expected) {
        throw new Error(`SHA-256 mismatch for ${name}: expected ${expected}, got ${actual}`);
      }
      const mod = compileWasm(bytes);
      const imps = WebAssembly.Module.imports(mod);
      for (const imp of imps) {
        if (imp.module !== "wasi_snapshot_preview1" || /(path_open|sock_|clock_|random_get)/.test(imp.name)) {
          throw new Error(`Engine ${name} requested forbidden import ${imp.module}.${imp.name}`);
        }
      }
      this.modules.set(name, mod);
      this.hashes.set(name, actual);
      this.sizes.set(name, bytes.length);
    }
  }

  report() {
    return ENGINE_NAMES.map((name) => ({
      engine: name,
      bytes: this.sizes.get(name),
      sha256: this.hashes.get(name),
      imports: WebAssembly.Module.imports(this.modules.get(name)).map((i) => `${i.module}.${i.name}`),
    }));
  }

  evalGate(req) {
    return runWasmJson(this.modules.get("blood-gateway.wasm"), { op: "evaluate", ...req });
  }

  verifyChain(entries) {
    return runWasmJson(this.modules.get("blood-gateway.wasm"), { op: "verify_chain", entries });
  }

  checkPolicy(policy) {
    return runWasmJson(this.modules.get("blood-gateway.wasm"), { op: "check_policy", policy });
  }

  scrubPayload(payload, policy = null) {
    const body = { op: "scrub", payload: String(payload) };
    if (policy) body.policy = policy;
    return runWasmJson(this.modules.get("blood-scrub.wasm"), body);
  }

  validateJsonRpc(payloadJson, protocolVersion = "2025-11-25") {
    return runWasmJson(this.modules.get("blood-mcp-http.wasm"), {
      op: "validate_jsonrpc",
      protocol_version: protocolVersion,
      payload_json: typeof payloadJson === "string" ? payloadJson : JSON.stringify(payloadJson),
    });
  }

  checkBudget({ capMicroUsd, maxSteps, spentMicroUsd, costMicroUsd, stepCount = 0 }) {
    const ops = [];
    if (spentMicroUsd > 0) {
      ops.push({
        op: "reserve",
        ticket_key: "prior",
        model: "unit",
        max_input_tokens: spentMicroUsd,
        max_output_tokens: 0,
        max_cached_tokens: 0,
      });
    }
    ops.push({
      op: "reserve",
      ticket_key: "call",
      model: "unit",
      max_input_tokens: costMicroUsd,
      max_output_tokens: 0,
      max_cached_tokens: 0,
    });
    const effectiveMaxSteps = Math.max(2, maxSteps - stepCount + ops.length);
    if (maxSteps > 0 && stepCount >= maxSteps) {
      return {
        exitCode: 1,
        json: { allowed: false, reason: "step_cap_exceeded", spent_micro_usd: spentMicroUsd, cap_micro_usd: capMicroUsd },
      };
    }
    return runWasmJson(this.modules.get("blood-meter.wasm"), {
      op: "budget",
      cap_micro_usd: capMicroUsd,
      max_steps: effectiveMaxSteps,
      auto_release_open: true,
      pricing: [{ model: "unit", input_per_1m_micro_usd: 1000000, output_per_1m_micro_usd: 0, cached_input_per_1m_micro_usd: 0 }],
      ops,
    });
  }

  routeIntent(req) {
    return runWasmJson(this.modules.get("blood-route.wasm"), {
      op: "route",
      mode: req.mode || "phrase",
      text: req.text || "",
      example: req.example || "",
      label: req.label || "",
      scope: req.scope || "default",
      saved_scope: req.saved_scope || req.scope || "default",
      reviewed: Boolean(req.reviewed),
      conflict: Boolean(req.conflict),
      fresh: req.fresh !== false,
      needs_human: Boolean(req.needs_human),
      missing: Boolean(req.missing),
      stalls: Number(req.stalls || 0),
    });
  }

  evalLatch(req) {
    return runWasmJson(this.modules.get("latchscribe-policy.wasm"), {
      agent: req.agent || "writer",
      action: req.action || "draft.create",
      scope: req.scope || "drafts",
      units: Number(req.units ?? 0),
      spent: Number(req.spent ?? 0),
      limit: Number(req.limit ?? 1000000),
      approved: Boolean(req.approved),
      duplicate: Boolean(req.duplicate),
      conflict: Boolean(req.conflict),
    });
  }

  replayCassette(cassette, observed) {
    return runWasmJson(this.modules.get("blood-cassette.wasm"), {
      op: "replay",
      cassette,
      observed,
    });
  }

  preflightBlood(source, file = "input.blood", mode = "compiler", targetVersion = "0.0.25") {
    return runWasmJson(this.modules.get("blood-preflight.wasm"), {
      op: "audit",
      file,
      source,
      mode,
      target_version: targetVersion,
    });
  }

  validateSchema(schema, instance, { assertFormats = false, externalSchemas = null } = {}) {
    const req = {
      op: "validate_schema",
      schema_json: JSON.stringify(schema),
      instance_json: JSON.stringify(instance),
      assert_formats: Boolean(assertFormats),
    };
    if (externalSchemas !== null && externalSchemas !== undefined) {
      req.external_schemas_json = JSON.stringify(externalSchemas);
    }
    return runWasmJson(this.modules.get("blood-mcp-http.wasm"), req);
  }

  sizeWorkload(req) {
    return runWasmJson(this.modules.get("blood-sizer.wasm"), {
      op: req?.op || "size_workload",
      items: Number(req?.items || 0),
      sec_per_item: Number(req?.sec_per_item || 0),
      available_hours: Number(req?.available_hours || 0),
      needed_vram_gb: Number(req?.needed_vram_gb || 0),
      offers: Array.isArray(req?.offers) ? req.offers : [],
    });
  }
}
