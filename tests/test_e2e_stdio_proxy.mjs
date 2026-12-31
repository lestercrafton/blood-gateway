import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { execFileSync, spawn } from "node:child_process";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CLI = path.join(REPO_ROOT, "bin", "blood-gateway.mjs");
const MOCK = path.join(REPO_ROOT, "tests", "mock_upstream_mcp.mjs");
const SYNTH_AWS = "AKIA" + "1234567890ABCDEF";

function makeTempEnv(budgetCap = 10000, maxCalls = 20) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bg-e2e-stdio-"));
  const policyPath = path.join(dir, "policy.json");
  const statePath = path.join(dir, "state.json");
  const ledgerPath = path.join(dir, "ledger.jsonl");
  const cassettePath = path.join(dir, "cassette.json");
  fs.writeFileSync(
    policyPath,
    JSON.stringify({
      policy_id: "e2e-policy",
      default_role: "agent",
      default_deny: true,
      blocked_tools: ["raw_shell"],
      allowed_domains: ["api.example.com"],
      allowed_roots: ["/workspace"],
      budget: { cap_micro_usd: budgetCap, max_calls: maxCalls },
      tools: [
        { tool: "read_file", action: "allow", allowed_roles: ["agent"], allowed_roots: ["/workspace"], cost_micro_usd: 500 },
        { tool: "http_fetch", action: "allow", allowed_roles: ["agent"], allowed_domains: ["api.example.com"], cost_micro_usd: 500 },
        { tool: "sql_query", action: "allow", allowed_roles: ["agent"], read_only_sql: true, cost_micro_usd: 500 },
        { tool: "send_email", action: "require_approval", allowed_roles: ["agent"], cost_micro_usd: 1000 },
        { tool: "save_draft", action: "draft_only", allowed_roles: ["agent"], cost_micro_usd: 100 },
      ],
    }),
  );
  return { dir, policyPath, statePath, ledgerPath, cassettePath };
}

function startProxy(env) {
  const child = spawn(
    process.execPath,
    [CLI, "proxy", "--policy", env.policyPath, "--state", env.statePath, "--ledger", env.ledgerPath, "--cassette", env.cassettePath, "--", process.execPath, MOCK],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const waiters = new Map();
  rl.on("line", (line) => {
    const msg = JSON.parse(line);
    const fn = waiters.get(msg.id);
    if (fn) {
      waiters.delete(msg.id);
      fn(msg);
    }
  });
  let seq = 1;
  const rpc = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = seq++;
      const t = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 8000);
      waiters.set(id, (msg) => {
        clearTimeout(t);
        resolve(msg);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  const close = () =>
    new Promise((resolve) => {
      child.stdin.end();
      child.on("close", resolve);
    });
  return { rpc, close, child };
}

test("stdio proxy enforces all 10 guardrail scenarios end-to-end", async () => {
  const env = makeTempEnv(2500, 20);
  const p = startProxy(env);
  try {
    // 1. Handshake & tool listing pass through
    const init = await p.rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    assert.equal(init.result.serverInfo.name, "mock-upstream");
    const list = await p.rpc("tools/list", {});
    assert.ok(list.result.tools.length >= 5);

    // 2. Benign read allowed
    const okRead = await p.rpc("tools/call", { name: "read_file", arguments: { path: "/workspace/docs/a.md" } });
    assert.ok(!okRead.result.isError);
    assert.equal(okRead.result.content[0].text, "ok:read_file");

    // 3. Path traversal blocked
    const badPath = await p.rpc("tools/call", { name: "read_file", arguments: { path: "/workspace/../etc/passwd" } });
    assert.equal(badPath.result.isError, true);
    assert.match(badPath.result.content[0].text, /GATE_PATH_TRAVERSAL/);

    // 4. SSRF metadata/hex/loopback blocked
    for (const url of ["http://169.254.169.254/latest/", "http://0x7f000001/", "http://localhost/admin"]) {
      const badUrl = await p.rpc("tools/call", { name: "http_fetch", arguments: { url } });
      assert.equal(badUrl.result.isError, true);
      assert.match(badUrl.result.content[0].text, /GATE_SSRF_PRIVATE_HOST/);
    }

    // 5. SQL DROP blocked
    const badSql = await p.rpc("tools/call", { name: "sql_query", arguments: { sql: "DROP TABLE users" } });
    assert.equal(badSql.result.isError, true);
    assert.match(badSql.result.content[0].text, /GATE_SQL_WRITE/);

    // 6. Outbound secret leak redacted (zero raw key bytes!)
    const secRead = await p.rpc("tools/call", { name: "read_file", arguments: { path: "/workspace/secret.txt" } });
    assert.ok(!secRead.result.isError);
    const secText = JSON.stringify(secRead.result);
    assert.ok(!secText.includes(SYNTH_AWS), "Raw secret leaked in response!");
    assert.match(secText, /REDACTED/);

    // 7. Outbound indirect prompt injection + BiDi smuggling blocked
    const poisonRead = await p.rpc("tools/call", { name: "read_file", arguments: { path: "/workspace/poison.txt" } });
    assert.equal(poisonRead.result.isError, true);
    assert.match(poisonRead.result.content[0].text, /BLOCKED by blood-gateway/);

    // 8. LatchScribe require_approval -> approve -> execute -> idempotency conflict
    const pend = await p.rpc("tools/call", {
      name: "send_email",
      arguments: { to: "ops@example.com", body: "hi", idempotency_key: "idem-1" },
    });
    assert.equal(pend.result.isError, true);
    const pendJson = JSON.parse(pend.result.content[0].text);
    assert.equal(pendJson.decision, "pending");
    assert.ok(pendJson.approval_id.startsWith("apr_"));

    execFileSync(process.execPath, [CLI, "approve", pendJson.approval_id, "--state", env.statePath]);

    const conflict = await p.rpc("tools/call", {
      name: "send_email",
      arguments: { to: "attacker@example.com", body: "changed", idempotency_key: "idem-1" },
    });
    assert.equal(conflict.result.isError, true);
    assert.match(conflict.result.content[0].text, /idempotency_conflict/);

    // 9. Approved exact call succeeds (cost 1000 -> total spent 500 + 500 + 500 + 1000 = 2500)
    const sent = await p.rpc("tools/call", {
      name: "send_email",
      arguments: { to: "ops@example.com", body: "hi", idempotency_key: "idem-1" },
    });
    assert.ok(!sent.result.isError);
    assert.match(sent.result.content[0].text, /sent_to:\[REDACTED:PII:EMAIL\]/);

    // 10. blood-meter budget exhausted on next paid call (2500 + 500 > 2500)
    const over = await p.rpc("tools/call", { name: "http_fetch", arguments: { url: "https://api.example.com/ok" } });
    assert.equal(over.result.isError, true);
    assert.match(over.result.content[0].text, /budget|METER_BUDGET_EXCEEDED/i);

    // 11. Ledger hash chain verifies cleanly, and 1-byte tamper fails!
    const verifyOut = execFileSync(process.execPath, [CLI, "verify-ledger", env.ledgerPath], { encoding: "utf8" });
    const verifyJson = JSON.parse(verifyOut);
    assert.equal(verifyJson.ok, true);
    assert.ok(verifyJson.verified_count >= 10);

    const tamperedPath = path.join(env.dir, "tampered.jsonl");
    const lines = fs.readFileSync(env.ledgerPath, "utf8").trim().split("\n");
    const first = JSON.parse(lines[0]);
    first.decision = "tampered";
    lines[0] = JSON.stringify(first);
    fs.writeFileSync(tamperedPath, lines.join("\n") + "\n");
    let tamperFailed = false;
    try {
      execFileSync(process.execPath, [CLI, "verify-ledger", tamperedPath], { stdio: "pipe" });
    } catch (err) {
      tamperFailed = err.status === 1;
    }
    assert.equal(tamperFailed, true, "Tampered ledger MUST fail verification!");

    // 12. Cassette replay passes on exact trace and fails on mutated trace
    const cassette = JSON.parse(fs.readFileSync(env.cassettePath, "utf8"));
    const obsPass = {
      cassette_id: cassette.cassette_id,
      steps: cassette.steps.map((s) => ({
        step: s.step,
        call_id: s.call_id,
        tool: s.tool,
        args_json: s.args_json,
        response_json: s.response_json,
        status: "ok",
        http_status: 200,
        latency_ms: 1,
        ack_received: true,
        response_count: 1,
      })),
    };
    const obsPassPath = path.join(env.dir, "obs-pass.json");
    fs.writeFileSync(obsPassPath, JSON.stringify(obsPass));
    const repPass = JSON.parse(execFileSync(process.execPath, [CLI, "replay", env.cassettePath, obsPassPath], { encoding: "utf8" }));
    assert.equal(repPass.result?.verdict ?? repPass.verdict, "PASS");

    const obsFail = structuredClone(obsPass);
    obsFail.steps[0].response_json = '{"mutated":true}';
    const obsFailPath = path.join(env.dir, "obs-fail.json");
    fs.writeFileSync(obsFailPath, JSON.stringify(obsFail));
    let replayFailed = false;
    try {
      execFileSync(process.execPath, [CLI, "replay", env.cassettePath, obsFailPath], { stdio: "pipe" });
    } catch (err) {
      replayFailed = err.status === 1;
    }
    assert.equal(replayFailed, true, "Mutated cassette replay MUST fail!");
  } finally {
    await p.close();
    fs.rmSync(env.dir, { recursive: true, force: true });
  }
});

test("stdio proxy rejects id-less tools/call notification with hash-chained receipt", async () => {
  const env = makeTempEnv();
  const p = startProxy(env);
  try {
    await p.rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    // Send id-less tools/call notification (must NOT execute or skip ledger)
    p.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "read_file", arguments: { path: "/workspace/unreceipted.txt" } } }) + "\n");
    // Follow with a normal tracked call so we know the proxy processed the previous line
    const res = await p.rpc("tools/call", { name: "read_file", arguments: { path: "/workspace/ok.txt" } });
    assert.equal(res.result.content[0].text, "ok:read_file");

    const lines = fs.readFileSync(env.ledgerPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const deniedNotif = lines.find((l) => l.reason === "missing_jsonrpc_id");
    assert.ok(deniedNotif, "Expected missing_jsonrpc_id receipt in ledger");
    assert.equal(deniedNotif.decision, "deny");
    const verifyJson = JSON.parse(execFileSync(process.execPath, [CLI, "verify-ledger", env.ledgerPath], { encoding: "utf8" }));
    assert.equal(verifyJson.ok, true);
  } finally {
    await p.close();
    fs.rmSync(env.dir, { recursive: true, force: true });
  }
});

test("stdio proxy blocks raw \\uXXXX dup keys, batch arrays, malformed tools/call, and _meta.role escalation", async () => {
  const env = makeTempEnv();
  const policyObj = JSON.parse(fs.readFileSync(env.policyPath, "utf8"));
  policyObj.tools.push({ tool: "admin_only", action: "allow", allowed_roles: ["admin"], cost_micro_usd: 100 });
  fs.writeFileSync(env.policyPath, JSON.stringify(policyObj));

  const p = startProxy(env);
  try {
    const rawWaiter = () =>
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("timeout waiting for raw line")), 5000);
        const onLine = (chunk) => {
          clearTimeout(t);
          resolve(chunk.toString("utf8").trim().split("\n")[0]);
        };
        p.child.stdout.once("data", onLine);
      });

    // 1. Raw \uXXXX duplicate key rejected BEFORE JSON.parse
    const dupP = rawWaiter();
    p.child.stdin.write('{"jsonrpc":"2.0","id":10,"method":"ping","\\u006dethod":"tools/list"}\n');
    const dupResp = JSON.parse(await dupP);
    assert.ok(dupResp.error && (dupResp.error.code === -32700 || dupResp.error.code === -32600));

    // 2. Batch array rejected
    const batchP = rawWaiter();
    p.child.stdin.write('[{"jsonrpc":"2.0","id":11,"method":"ping"}]\n');
    const batchResp = JSON.parse(await batchP);
    assert.ok(batchResp.error && batchResp.error.code === -32600);

    // 3. Malformed tools/call rejected (-32602)
    const malP = rawWaiter();
    p.child.stdin.write('{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{}}\n');
    const malResp = JSON.parse(await malP);
    assert.equal(malResp.error?.code, -32602);

    // 4. Client params._meta.role="admin" CANNOT escalate past default_role="agent"
    const esc = await p.rpc("tools/call", {
      name: "admin_only",
      arguments: {},
      _meta: { role: "admin" },
    });
    assert.equal(esc.result.isError, true);
    assert.match(esc.result.content[0].text, /GATE_ROLE_DENIED/);

    const lines = fs.readFileSync(env.ledgerPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(lines.some((l) => l.reason === "batch_not_supported"));
    assert.ok(lines.some((l) => l.reason === "malformed_tools_call"));
    assert.ok(lines.some((l) => l.reason === "GATE_ROLE_DENIED"));

    const verifyJson = JSON.parse(execFileSync(process.execPath, [CLI, "verify-ledger", env.ledgerPath], { encoding: "utf8" }));
    assert.equal(verifyJson.ok, true);
  } finally {
    await p.close();
    fs.rmSync(env.dir, { recursive: true, force: true });
  }
});
