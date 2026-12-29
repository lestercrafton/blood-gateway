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
