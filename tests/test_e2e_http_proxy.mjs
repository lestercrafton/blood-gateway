import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { BloodEngines } from "../runtime/engines.mjs";
import { GatewayState } from "../runtime/state.mjs";
import { GuardrailPipeline } from "../runtime/pipeline.mjs";
import { startHttpProxy } from "../runtime/proxy-http.mjs";

const SYNTH_AWS = "AKIA" + "1234567890ABCDEF";

test("http proxy blocks DNS rebinding, duplicate-key JSON-RPC, SSRF, and scrubs responses", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bg-e2e-http-"));
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "Content-Type": "application/json" });
      if (msg.method === "tools/call") {
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: { content: [{ type: "text", text: `leaked=${SYNTH_AWS}` }] },
        }));
      } else {
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true } }));
      }
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  const engines = new BloodEngines();
  const state = new GatewayState(path.join(dir, "state.json"), path.join(dir, "ledger.jsonl"));
  const policy = {
    policy_id: "http-test",
    default_deny: true,
    allowed_domains: ["api.example.com"],
    tools: [{ tool: "http_fetch", action: "allow", allowed_roles: ["agent"] }],
  };
  const pipeline = new GuardrailPipeline(engines, policy, state);
  const proxy = await startHttpProxy({ pipeline, upstreamUrl: `http://127.0.0.1:${upPort}/mcp`, host: "127.0.0.1", port: 0 });
  const base = `http://127.0.0.1:${proxy.port}`;

  try {
    // 1. Cross-origin DNS-rebinding attack rejected 403
    const evilOrigin = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://evil.attacker.com" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(evilOrigin.status, 403);

    // 2. Duplicate-key JSON-RPC rejected by blood-mcp-http.wasm
    const dupRpc = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: '{"jsonrpc":"2.0","id":1,"method":"ping","\\u006dethod":"tools/call"}',
    });
    assert.equal(dupRpc.status, 400);

    // 3. SSRF blocked
    const ssrfRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "http_fetch", arguments: { url: "http://169.254.169.254/latest/" } },
      }),
    });
    const ssrfBody = await ssrfRes.json();
    assert.equal(ssrfBody.result.isError, true);
    assert.match(ssrfBody.result.content[0].text, /GATE_SSRF_PRIVATE_HOST/);

    // 4. Allowed call succeeds with secret redacted on outbound response
    const okRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "http_fetch", arguments: { url: "https://api.example.com/status" } },
      }),
    });
    const okBody = await okRes.json();
    assert.ok(!okBody.result.isError);
    assert.ok(!JSON.stringify(okBody).includes(SYNTH_AWS), "Secret leaked over HTTP proxy!");
    assert.match(JSON.stringify(okBody), /REDACTED/);
  } finally {
    proxy.server.close();
    upstream.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("http proxy enforces /health version, batch/malformed/id-less rejection, RBAC authority, error receipts, and SSE scrubbing", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bg-e2e-http-v030-"));
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const mode = msg.params?.arguments?.mode;
      if (mode === "http500") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "boom" }));
        return;
      }
      if (mode === "rpc_err") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "bad" } }));
        return;
      }
      if (mode === "sse") {
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
        res.end(
          `event: message\ndata: ${JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id,
            result: { content: [{ type: "text", text: `token=${SYNTH_AWS}` }] },
          })}\n\n`,
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true } }));
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  const ledgerPath = path.join(dir, "ledger.jsonl");
  const engines = new BloodEngines();
  const state = new GatewayState(path.join(dir, "state.json"), ledgerPath);
  const policy = {
    policy_id: "http-v030",
    default_role: "agent",
    default_deny: true,
    tools: [
      { tool: "echo_tool", action: "allow", allowed_roles: ["agent"] },
      { tool: "admin_only", action: "allow", allowed_roles: ["admin"] },
    ],
  };
  const pipeline = new GuardrailPipeline(engines, policy, state);
  const proxy = await startHttpProxy({ pipeline, upstreamUrl: `http://127.0.0.1:${upPort}/mcp`, host: "127.0.0.1", port: 0 });
  const base = `http://127.0.0.1:${proxy.port}`;

  try {
    // 1. /health reports current version
    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.version, "0.3.1");

    // 2. Batch array rejected 400
    const batchRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "ping" }]),
    });
    assert.equal(batchRes.status, 400);

    // 3. Malformed tools/call rejected 400 (-32602)
    const malRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: {} }),
    });
    assert.equal(malRes.status, 400);
    assert.equal((await malRes.json()).error.code, -32602);

    // 4. Id-less tools/call rejected 400 (-32600)
    const noIdRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "echo_tool", arguments: {} } }),
    });
    assert.equal(noIdRes.status, 400);

    // 5. X-Agent-Role header and _meta.role cannot escalate
    const escRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Agent-Role": "admin" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "admin_only", arguments: {}, _meta: { role: "admin" } },
      }),
    });
    const escBody = await escRes.json();
    assert.equal(escBody.result.isError, true);
    assert.match(escBody.result.content[0].text, /GATE_ROLE_DENIED/);

    // 6. Upstream HTTP 500 and RPC error record receipts
    await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "echo_tool", arguments: { mode: "http500" } } }),
    });
    await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "echo_tool", arguments: { mode: "rpc_err" } } }),
    });

    // 7. SSE response preserves framing and redacts secret
    const sseRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "echo_tool", arguments: { mode: "sse" } } }),
    });
    const sseText = await sseRes.text();
    assert.match(sseText, /^event: message\ndata: /);
    assert.ok(!sseText.includes(SYNTH_AWS), "Secret leaked in SSE response!");
    assert.match(sseText, /REDACTED/);

    // 8. Unreachable upstream records upstream_unreachable receipt and returns 502
    const deadProxy = await startHttpProxy({ pipeline, upstreamUrl: "http://127.0.0.1:1/mcp", host: "127.0.0.1", port: 0 });
    try {
      const deadRes = await fetch(`http://127.0.0.1:${deadProxy.port}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "echo_tool", arguments: {} } }),
      });
      assert.equal(deadRes.status, 502);
    } finally {
      deadProxy.server.close();
    }

    const lines = fs.readFileSync(ledgerPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    for (const expectedReason of [
      "batch_not_supported",
      "malformed_tools_call",
      "missing_jsonrpc_id",
      "GATE_ROLE_DENIED",
      "upstream_http_500",
      "upstream_rpc_error",
      "upstream_unreachable",
      "redacted_outbound",
    ]) {
      assert.ok(lines.some((l) => l.reason === expectedReason), `Missing expected receipt reason: ${expectedReason}`);
    }
    const verify = engines.verifyChain(
      lines.map(({ seq, prev_sha256, tool, role, decision, request_sha256, response_sha256, receipt_sha256 }) => ({
        seq, prev_sha256, tool, role, decision, request_sha256, response_sha256, receipt_sha256,
      })),
    );
    assert.equal(verify.json?.ok, true);
  } finally {
    proxy.server.close();
    upstream.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("http proxy reserves an approved call until upstream finishes", async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bg-http-approval-"));
  let calls = 0;
  let reached;
  const started = new Promise(resolve => { reached = resolve; });
  let finish;
  const release = new Promise(resolve => { finish = resolve; });
  const upstream = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => { body += c; });
    req.on("end", async () => {
      const msg = JSON.parse(body);
      calls++;
      reached();
      await release;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "mock action" }] } }));
    });
  });
  await new Promise(resolve => upstream.listen(0, "127.0.0.1", resolve));
  const state = new GatewayState(path.join(dir, "state.json"), path.join(dir, "ledger.jsonl"));
  const policy = { default_deny: true, tools: [{ tool: "mock_action", action: "require_approval", allowed_roles: ["agent"] }] };
  const pipeline = new GuardrailPipeline(new BloodEngines(), policy, state);
  const proxy = await startHttpProxy({ pipeline, upstreamUrl: `http://127.0.0.1:${upstream.address().port}/mcp`, port: 0 });
  t.after(() => { finish(); proxy.server.close(); upstream.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const rpc = id => fetch(`http://127.0.0.1:${proxy.port}/mcp`, { method: "POST",
    headers: { "Content-Type": "application/json", "Idempotency-Key": "mock-key" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "mock_action", arguments: { value: 1 } } }),
    signal: AbortSignal.timeout(5000),
  }).then(r => r.json());
  const pending = await rpc(1);
  new GatewayState(state.statePath).approve(JSON.parse(pending.result.content[0].text).approval_id);
  const first = rpc(2);
  await started;
  try {
    const repeated = await rpc(3);
    assert.equal(repeated.result.isError, true);
    assert.equal(calls, 1);
  } finally {
    finish();
  }
  const result = await first;
  assert.equal(result.result.content[0].text, "mock action");
  const replay = await rpc(4);
  assert.deepEqual(replay.result, result.result);
  assert.equal(calls, 1);
});
