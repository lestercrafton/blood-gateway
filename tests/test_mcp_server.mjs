import assert from "node:assert/strict";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { spawn } from "node:child_process";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const CLI = path.join(REPO_ROOT, "bin", "blood-gateway.mjs");

test("blood-gateway mcp server exposes 7 read-only annotated tools backed by 9 WASM engines", async () => {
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
    assert.equal(init.result.serverInfo.version, "0.3.0");

    const list = await rpc("tools/list", {});
    assert.equal(list.result.tools.length, 8);
    for (const tool of list.result.tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
      assert.equal(tool.annotations.idempotentHint, true);
      assert.equal(tool.annotations.openWorldHint, false);
    }

    const doc = await rpc("tools/call", { name: "gateway_doctor", arguments: {} });
    const docJson = JSON.parse(doc.result.content[0].text);
    assert.equal(docJson.ok, true);
    assert.equal(docJson.engine_count, 9);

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

    const pf26 = await rpc("tools/call", {
      name: "gateway_preflight",
      arguments: {
        source: "namespace demo\npub fn f(x: Foo) -> u64 {\n    match x { Foo { MAX_STATES } => 1u64, _ => 0u64 }\n}\n",
        target_version: "0.0.26",
      },
    });
    const pf26Json = JSON.parse(pf26.result.content[0].text);
    assert.ok(pf26Json.findings.some((f) => f.rule_id === "COMPAT_026_SHORTHAND_CONST_PATTERN"));

    const vsLook = await rpc("tools/call", {
      name: "gateway_validate_schema",
      arguments: { schema: { type: "string", pattern: "^(?=ab)ab$" }, instance: "ab" },
    });
    assert.equal(JSON.parse(vsLook.result.content[0].text).valid, true);

    const vsLookBad = await rpc("tools/call", {
      name: "gateway_validate_schema",
      arguments: { schema: { type: "string", pattern: "^(?=ab)ab$" }, instance: "ac" },
    });
    assert.equal(JSON.parse(vsLookBad.result.content[0].text).valid, false);

    const vsFmtBad = await rpc("tools/call", {
      name: "gateway_validate_schema",
      arguments: { schema: { type: "string", format: "uuid" }, instance: "not-a-uuid", assert_formats: true },
    });
    const vsFmtBadJson = JSON.parse(vsFmtBad.result.content[0].text);
    assert.equal(vsFmtBadJson.valid, false);
    assert.match(vsFmtBadJson.detail, /uuid/i);

    const vsFmtOk = await rpc("tools/call", {
      name: "gateway_validate_schema",
      arguments: { schema: { type: "string", format: "uuid" }, instance: "550e8400-e29b-41d4-a716-446655440000", assert_formats: true },
    });
    assert.equal(JSON.parse(vsFmtOk.result.content[0].text).valid, true);

    const szFilm = await rpc("tools/call", {
      name: "gateway_size",
      arguments: {
        items: 500,
        sec_per_item: 2400,
        available_hours: 72,
        needed_vram_gb: 16,
        offers: [
          { gpus: 4, vram_gb: 24, price_millicents: 45000 },
          { gpus: 8, vram_gb: 80, price_millicents: 160000 },
        ],
      },
    });
    const szFilmJson = JSON.parse(szFilm.result.content[0].text);
    assert.equal(szFilmJson.ok, true);
    assert.equal(szFilmJson.gpus, 5);
    assert.equal(szFilmJson.chosen_index, 1);

    const szTrap = await rpc("tools/call", {
      name: "gateway_size",
      arguments: {
        items: 73,
        sec_per_item: 3600,
        available_hours: 24,
        needed_vram_gb: 120,
        offers: [
          { gpus: 8, vram_gb: 24, price_millicents: 100000 },
          { gpus: 8, vram_gb: 80, price_millicents: 120000 },
        ],
      },
    });
    const szTrapJson = JSON.parse(szTrap.result.content[0].text);
    assert.equal(szTrapJson.ok, true);
    assert.equal(szTrapJson.chosen_index, 0);
    assert.equal(szTrapJson.total_cost_millicents, 7500000);
  } finally {
    child.stdin.end();
    await new Promise((r) => child.on("close", r));
  }
});
