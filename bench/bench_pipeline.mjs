#!/usr/bin/env node
// Benchmarks the full multi-engine Blood 0.0.25 WASM guardrail pipeline over 1,000 calls.

import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { BloodEngines } from "../runtime/engines.mjs";
import { GatewayState } from "../runtime/state.mjs";
import { GuardrailPipeline } from "../runtime/pipeline.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const N = 1000;
const WARMUP = 50;

const engines = new BloodEngines();
const state = new GatewayState(null, null, null);
const policy = {
  policy_id: "bench-v1",
  default_deny: true,
  allowed_domains: ["api.example.com"],
  allowed_roots: ["/workspace"],
  budget: { cap_micro_usd: 10000000, max_calls: 100000 },
  tools: [
    { tool: "read_file", action: "allow", allowed_roles: ["agent"], allowed_roots: ["/workspace"], cost_micro_usd: 100 },
  ],
};
const pipeline = new GuardrailPipeline(engines, policy, state);

for (let i = 0; i < WARMUP; i++) {
  const ctx = pipeline.evaluateInbound({ tool: "read_file", args: { path: `/workspace/doc-${i}.md` } });
  pipeline.finalizeOutbound(ctx, { content: [{ type: "text", text: "clean response payload" }] });
}

const latencies = [];
const t0 = performance.now();
for (let i = 0; i < N; i++) {
  const s = performance.now();
  const ctx = pipeline.evaluateInbound({ tool: "read_file", args: { path: `/workspace/doc-${i}.md` } });
  pipeline.finalizeOutbound(ctx, { content: [{ type: "text", text: `response payload ${i}` }] });
  latencies.push(performance.now() - s);
}
const totalMs = performance.now() - t0;
latencies.sort((a, b) => a - b);

const pct = (p) => Number(latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))].toFixed(3));
const rssMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
const throughput = Number(((N / totalMs) * 1000).toFixed(1));

const results = {
  calls: N,
  warmup: WARMUP,
  engines_per_call: ["blood-gateway.wasm", "blood-scrub.wasm (in)", "blood-meter.wasm", "blood-scrub.wasm (out)", "blood-gateway.wasm (receipt)"],
  total_ms: Number(totalMs.toFixed(2)),
  throughput_calls_per_sec: throughput,
  latency_ms: { p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), min: pct(0), max: pct(1) },
  rss_mb: rssMb,
  node_version: process.version,
  platform: `${process.platform}-${process.arch}`,
  timestamp: new Date().toISOString(),
};

fs.writeFileSync(path.join(REPO_ROOT, "bench", "results.json"), JSON.stringify(results, null, 2) + "\n");
console.log(JSON.stringify(results, null, 2));
