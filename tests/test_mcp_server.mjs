import assert from "node:assert/strict";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { spawn } from "node:child_process";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CLI = path.join(REPO_ROOT, "bin", "blood-gateway.mjs");

test("blood-gateway mcp server exposes 6 read-only annotated tools backed by 8 WASM engines", async () => {
  const child = spawn(process.execPath, [CLI, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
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
  let id = 1;
  const rpc = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const myId = id++;
      const t = setTimeout(() => reject(new Error(`timeout: ${method}`)), 8000);
      waiters.set(myId, (m) => {
        clearTimeout(t);
        resolve(m);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: myId, method, params }) + "\n");
    });

  try {
    const init = await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    assert.equal(init.result.serverInfo.name, "blood-gateway");

    const list = await rpc("tools/list", {});
    assert.equal(list.result.tools.length, 6);
    for (const tool of list.result.tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
      assert.equal(tool.annotations.idempotentHint, true);
      assert.equal(tool.annotations.openWorldHint, false);
    }

    const doc = await rpc("tools/call", { name: "gateway_doctor", arguments: {} });
    const docJson = JSON.parse(doc.result.content[0].text);
    assert.equal(docJson.ok, true);
    assert.equal(docJson.engine_count, 8);

    const tok = "AKIA" + "1234567890ABCDEF";
    const scr = await rpc("tools/call", { name: "gateway_scrub", arguments: { payload: `k=${tok}` } });
    assert.ok(!scr.result.content[0].text.includes(tok));

    const rte = await rpc("tools/call", {
      name: "gateway_route",
      arguments: { mode: "exact", text: "Please check the status of my order", example: "Please check the status of my order", label: "order_status", reviewed: true, fresh: true },
    });
    assert.equal(JSON.parse(rte.result.content[0].text).route, "local");

    const pf = await rpc("tools/call", {
      name: "gateway_preflight",
      arguments: { source: "namespace demo\n\npub fn add(a: i64, b: i64) -> i64 { a + b }\n" },
    });
    assert.equal(JSON.parse(pf.result.content[0].text).ok, true);
  } finally {
    child.stdin.end();
    await new Promise((r) => child.on("close", r));
  }
});
