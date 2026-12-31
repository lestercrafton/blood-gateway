#!/usr/bin/env node
// blood-gateway CLI: drop-in AI agent MCP guardrail gateway backed by 8 Blood 0.0.25 WASM engines.

import fs from "node:fs";
import path from "node:path";
import { BloodEngines } from "../runtime/engines.mjs";
import { GatewayState } from "../runtime/state.mjs";
import { GuardrailPipeline } from "../runtime/pipeline.mjs";
import { startStdioProxy } from "../runtime/proxy-stdio.mjs";
import { startHttpProxy } from "../runtime/proxy-http.mjs";
import { startMcpServer } from "../runtime/mcp-server.mjs";
import { GATEWAY_VERSION as VERSION } from "../runtime/version.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

function printHelp() {
  console.log(`blood-gateway ${VERSION} — 9-engine Blood 0.0.25 WASM MCP guardrail gateway

Usage:
  blood-gateway proxy  --policy <file> [--state <file>] [--ledger <file>] [--cassette <file>] [--role <r>] -- <cmd> [args...]
  blood-gateway http   --policy <file> --upstream <url> [--host 127.0.0.1] [--port 8787] [--state <file>] [--ledger <file>]
  blood-gateway mcp                                  Run standalone stdio MCP server (8 read-only tools)
  blood-gateway eval   --policy <file> --tool <t> [--args '<json>'] [--role <r>]
  blood-gateway size   [--json '<req>'] [--items <n>] [--sec-per-item <n>] [--hours <n>] [--vram <gb>] [--offers '<json>']
  blood-gateway approve <approval_id> [--state <file>]
  blood-gateway pending [--state <file>]
  blood-gateway verify-ledger <ledger.jsonl>
  blood-gateway replay <cassette.json> <observed.json>
  blood-gateway preflight <file.blood> [--mode compiler|strict] [--target 0.0.25|0.0.26|0.0.28]
  blood-gateway doctor                               Verify SHA-256 & WASI imports for all 9 engines
  blood-gateway --version | --help`);
}

function parseFlags(argv) {
  const dashDash = argv.indexOf("--");
  const head = dashDash >= 0 ? argv.slice(0, dashDash) : argv;
  const tail = dashDash >= 0 ? argv.slice(dashDash + 1) : [];
  const flags = {};
  const pos = [];
  for (let i = 0; i < head.length; i++) {
    const a = head[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = head[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      pos.push(a);
    }
  }
  return { flags, pos, tail };
}

function loadPolicy(policyPath) {
  const target = policyPath || path.join(REPO_ROOT, "examples", "gateway.policy.json");
  return JSON.parse(fs.readFileSync(target, "utf8"));
}

function readLedgerEntries(ledgerPath) {
  const raw = fs.readFileSync(ledgerPath, "utf8");
  const entries = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const obj = JSON.parse(trimmed);
    entries.push({
      seq: obj.seq,
      prev_sha256: obj.prev_sha256,
      tool: obj.tool,
      role: obj.role,
      decision: obj.decision,
      request_sha256: obj.request_sha256,
      response_sha256: obj.response_sha256,
      receipt_sha256: obj.receipt_sha256,
    });
  }
  return entries;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    printHelp();
    return 0;
  }
  if (argv[0] === "--version" || argv[0] === "-V") {
    console.log(`blood-gateway ${VERSION} (blood 0.0.25, 9 WASM engines)`);
    return 0;
  }

  const subcmd = argv[0];
  const { flags, pos, tail } = parseFlags(argv.slice(1));
  const engines = new BloodEngines(flags["wasm-dir"] || undefined);

  if (subcmd === "doctor") {
    console.log(JSON.stringify({ ok: true, version: VERSION, engines: engines.report() }, null, 2));
    return 0;
  }

  if (subcmd === "mcp") {
    startMcpServer(engines);
    return 0;
  }

  if (subcmd === "proxy") {
    if (tail.length === 0) {
      console.error("error: proxy requires '-- <upstream-command> [args...]'");
      return 2;
    }
    const policy = loadPolicy(flags.policy);
    const state = new GatewayState(
      flags.state || ".blood-gateway/state.json",
      flags.ledger || ".blood-gateway/ledger.jsonl",
      flags.cassette || null,
    );
    const pipeline = new GuardrailPipeline(engines, policy, state, { role: flags.role });
    return await startStdioProxy({ pipeline, command: tail[0], args: tail.slice(1), role: flags.role });
  }

  if (subcmd === "http") {
    if (!flags.upstream) {
      console.error("error: http requires --upstream <url>");
      return 2;
    }
    const policy = loadPolicy(flags.policy);
    const state = new GatewayState(
      flags.state || ".blood-gateway/state.json",
      flags.ledger || ".blood-gateway/ledger.jsonl",
      flags.cassette || null,
    );
    const pipeline = new GuardrailPipeline(engines, policy, state, { role: flags.role });
    const started = await startHttpProxy({
      pipeline,
      upstreamUrl: String(flags.upstream),
      host: String(flags.host || "127.0.0.1"),
      port: Number(flags.port || 8787),
      role: flags.role || null,
    });
    console.error(`blood-gateway http listening on http://${started.host}:${started.port} -> ${flags.upstream}`);
    return 0;
  }

  if (subcmd === "size") {
    const req = flags.json
      ? JSON.parse(String(flags.json))
      : {
          op: "size_workload",
          items: Number(flags.items || 0),
          sec_per_item: Number(flags["sec-per-item"] || 0),
          available_hours: Number(flags.hours || 0),
          needed_vram_gb: Number(flags.vram || 0),
          offers: flags.offers ? JSON.parse(String(flags.offers)) : [],
        };
    const rep = engines.sizeWorkload(req);
    console.log(JSON.stringify(rep.json, null, 2));
    return rep.json?.ok ? 0 : 1;
  }

  if (subcmd === "eval") {
    if (!flags.tool) {
      console.error("error: eval requires --tool <name>");
      return 2;
    }
    const policy = loadPolicy(flags.policy);
    const state = new GatewayState(null, null, null);
    const pipeline = new GuardrailPipeline(engines, policy, state, { role: flags.role });
    const out = engines.evalGate({
      role: flags.role || policy.default_role || "agent",
      tool: flags.tool,
      arguments_json: flags.args || "{}",
      policy: pipeline.toCorePolicy(),
    });
    console.log(JSON.stringify(out.json, null, 2));
    return out.json?.ok ? 0 : 1;
  }

  if (subcmd === "approve") {
    const id = pos[0];
    if (!id) {
      console.error("error: approve requires <approval_id>");
      return 2;
    }
    const state = new GatewayState(flags.state || ".blood-gateway/state.json");
    const rec = state.approve(id);
    console.log(JSON.stringify(rec, null, 2));
    return 0;
  }

  if (subcmd === "pending") {
    const state = new GatewayState(flags.state || ".blood-gateway/state.json");
    console.log(JSON.stringify(state.listPending(), null, 2));
    return 0;
  }

  if (subcmd === "verify-ledger") {
    const file = pos[0];
    if (!file) {
      console.error("error: verify-ledger requires <ledger.jsonl>");
      return 2;
    }
    const entries = readLedgerEntries(file);
    const rep = engines.verifyChain(entries);
    console.log(JSON.stringify(rep.json, null, 2));
    return rep.json?.ok ? 0 : 1;
  }

  if (subcmd === "replay") {
    const [casFile, obsFile] = pos;
    if (!casFile || !obsFile) {
      console.error("error: replay requires <cassette.json> <observed.json>");
      return 2;
    }
    const cas = JSON.parse(fs.readFileSync(casFile, "utf8"));
    const obs = JSON.parse(fs.readFileSync(obsFile, "utf8"));
    const rep = engines.replayCassette(cas, obs);
    console.log(JSON.stringify(rep.json, null, 2));
    return rep.exitCode;
  }

  if (subcmd === "preflight") {
    const file = pos[0];
    if (!file) {
      console.error("error: preflight requires <file.blood>");
      return 2;
    }
    const src = fs.readFileSync(file, "utf8");
    const rep = engines.preflightBlood(
      src,
      path.basename(file),
      flags.mode || "compiler",
      flags.target ? String(flags.target) : "0.0.25",
    );
    console.log(JSON.stringify(rep.json, null, 2));
    return rep.exitCode;
  }

  console.error(`unknown command: ${subcmd}`);
  return 2;
}

main().then((code) => {
  if (typeof code === "number" && code !== 0) process.exit(code);
}).catch((err) => {
  console.error(`blood-gateway error: ${err.message}`);
  process.exit(2);
});
