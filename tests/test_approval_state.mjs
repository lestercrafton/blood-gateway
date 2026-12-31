import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { GatewayState } from "../runtime/state.mjs";
import { GuardrailPipeline } from "../runtime/pipeline.mjs";
import { BloodEngines } from "../runtime/engines.mjs";

const engines = new BloodEngines();
const policy = { policy_id: "test", default_deny: true, tools: [{ tool: "mock_action", action: "require_approval", allowed_roles: ["agent"] }] };
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bg-approval-"));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  const statePath = path.join(dir, "state.json");
  const make = () => new GuardrailPipeline(engines, policy, new GatewayState(statePath));
  return { statePath, make };
}
const input = { tool: "mock_action", args: { value: 1 }, idempotencyKey: "test-key" };
function authorize(p, input) {
  const pending = p.evaluateInbound(input);
  assert.equal(pending.decision, "pending");
  p.state.approve(pending.approvalId);
  return pending.approvalId;
}

test("approved action can be dispatched only once before completion", t => {
  const { make } = fixture(t);
  const p = make();
  authorize(p, input);
  const first = p.evaluateInbound(input);
  assert.equal(first.proceed, true);
  const other = make();
  assert.equal(other.evaluateInbound(input).proceed, false);
  assert.equal(p.evaluateInbound(input).proceed, false);
  const reply = { content: [{ type: "text", text: "mock result" }] };
  p.finalizeOutbound(first, reply);
  const cached = other.evaluateInbound(input);
  assert.equal(cached.proceed, false);
  assert.equal(cached.decision, "deduplicate");
  assert.deepEqual(cached.cachedResult, reply);
});

test("approved call and outcome survive reopening; no automatic reauthorization", t => {
  const { make } = fixture(t);
  const p = make();
  const noKey = { ...input, idempotencyKey: null };
  const id = authorize(p, noKey);
  assert.equal(p.evaluateInbound(noKey).proceed, true);
  const restarted = make();
  assert.equal(restarted.evaluateInbound(noKey).proceed, false);
  assert.equal(restarted.evaluateInbound(input).proceed, false);
  assert.throws(() => restarted.state.approve(id));
});

test("normal approved dispatch and cached replay remain usable", t => {
  const { make } = fixture(t);
  const p = make();
  authorize(p, input);
  const first = p.evaluateInbound(input);
  assert.equal(first.proceed, true);
  const reply = { content: [{ type: "text", text: "mock result" }] };
  p.finalizeOutbound(first, reply);
  const cached = make().evaluateInbound(input);
  assert.equal(cached.decision, "deduplicate");
  assert.deepEqual(cached.cachedResult, reply);
});

test("key binding, unrelated decisions, and stale approval views remain consistent", t => {
  const { make } = fixture(t);
  const p = make();
  const id = authorize(p, input);
  const wrongKey = { ...input, idempotencyKey: "different-key" };
  assert.equal(p.evaluateInbound(wrongKey).proceed, false);
  assert.equal(p.evaluateInbound({ ...input, idempotencyKey: null }).proceed, false);
  const stale = make();
  const first = p.evaluateInbound(input);
  assert.equal(first.proceed, true);
  assert.throws(() => stale.state.approve(id));
  assert.equal(stale.evaluateInbound(wrongKey).proceed, false);
  assert.equal(stale.evaluateInbound({ ...input, idempotencyKey: null }).proceed, false);
  // A different operation can still be explicitly approved and executed.
  const separate = { ...input, args: { value: 2 }, idempotencyKey: "separate" };
  authorize(stale, separate);
  const second = stale.evaluateInbound(separate);
  assert.equal(second.proceed, true);
  p.finalizeOutbound(first, { content: [{ type: "text", text: "first" }] });
  stale.finalizeOutbound(second, { content: [{ type: "text", text: "second" }] });
  assert.equal(make().evaluateInbound(input).decision, "deduplicate");
  assert.equal(make().evaluateInbound(separate).decision, "deduplicate");
});

test("an upstream error does not return the approval to the pending queue", t => {
  const { make } = fixture(t);
  const p = make();
  const id = authorize(p, input);
  const first = p.evaluateInbound(input);
  assert.equal(first.proceed, true);
  p.recordFinalReceipt({ tool: first.tool, role: first.role, argumentsJson: first.argsJson,
    responseJson: "{}", overrideDecision: "upstream_error", overrideReason: "mock_error",
    costMicroUsd: 0, countCall: true });
  const restarted = make();
  assert.equal(restarted.evaluateInbound(input).reason, "approval_in_flight_or_outcome_unknown");
  assert.equal(restarted.state.listPending().some(rec => rec.id === id), false);
  assert.throws(() => restarted.state.approve(id));
});

test("separate processes serialise the durable approval claim", async t => {
  const { make, statePath } = fixture(t);
  authorize(make(), input);
  const script = `
    import { GatewayState } from "${new URL("../runtime/state.mjs", import.meta.url).href}";
    import { GuardrailPipeline } from "${new URL("../runtime/pipeline.mjs", import.meta.url).href}";
    import { BloodEngines } from "${new URL("../runtime/engines.mjs", import.meta.url).href}";
    const p = new GuardrailPipeline(new BloodEngines(), ${JSON.stringify(policy)}, new GatewayState(process.argv[1]));
    const result = p.evaluateInbound(${JSON.stringify(input)});
    console.log(JSON.stringify({ proceed: result.proceed }));
  `;
  const run = () => promisify(execFile)(process.execPath, ["--input-type=module", "-e", script, statePath], { timeout: 10000 });
  const results = await Promise.all([run(), run()]);
  assert.equal(results.map(r => JSON.parse(r.stdout)).filter(r => r.proceed).length, 1);
  assert.equal(make().evaluateInbound(input).proceed, false);
});
