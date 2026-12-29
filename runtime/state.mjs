// Durable local state store (atomic temp-file rename) for budget tracking,
// LatchScribe pending/approved actions, idempotency keys, and audit chain head.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const GENESIS_SHA256 = "0".repeat(64);

function defaultState() {
  return {
    version: "blood-gateway-state/v1",
    spent_micro_usd: 0,
    calls: 0,
    seq: 0,
    prev_sha256: GENESIS_SHA256,
    idempotency: {}, // key -> { request_sha256, tool, status, approval_id, cached_result }
    approvals: {}, // approval_id -> { id, tool, role, arguments_json, request_sha256, idempotency_key, status, created_at, approved_at }
    drafts: [], // staged draft_only calls
  };
}

export class GatewayState {
  /**
   * @param {string | null} [statePath]
   * @param {string | null} [ledgerPath]
   * @param {string | null} [cassettePath]
   */
  constructor(statePath = null, ledgerPath = null, cassettePath = null) {
    this.statePath = statePath;
    this.ledgerPath = ledgerPath;
    this.cassettePath = cassettePath;
    this.data = defaultState();
    this.cassetteSteps = [];
    if (this.statePath && fs.existsSync(this.statePath)) {
      this.reload();
    }
  }

  reload() {
    if (!this.statePath || !fs.existsSync(this.statePath)) return;
    const raw = fs.readFileSync(this.statePath, "utf8");
    const parsed = JSON.parse(raw);
    this.data = { ...defaultState(), ...parsed };
  }

  save() {
    if (!this.statePath) return;
    const dir = path.dirname(this.statePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.statePath}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, this.statePath);
  }

  nextChainHead() {
    return { seq: this.data.seq + 1, prev_sha256: this.data.prev_sha256 };
  }

  commitReceipt(entry, costMicroUsd = 0, countCall = false) {
    this.data.seq = entry.seq;
    this.data.prev_sha256 = entry.receipt_sha256;
    if (costMicroUsd > 0) this.data.spent_micro_usd += costMicroUsd;
    if (countCall) this.data.calls += 1;
    this.save();
    if (this.ledgerPath) {
      fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true });
      fs.appendFileSync(this.ledgerPath, JSON.stringify(entry) + "\n", "utf8");
    }
  }

  appendCassetteStep({ tool, argsJson, responseJson, status }) {
    if (!this.cassettePath) return;
    const stepIdx = this.cassetteSteps.length;
    this.cassetteSteps.push({
      step: stepIdx,
      call_id: `c${stepIdx}`,
      tool,
      args_json: argsJson,
      response_json: responseJson,
      expected_status: "ok",
      fault: "Clean",
    });
    fs.mkdirSync(path.dirname(this.cassettePath), { recursive: true });
    const doc = {
      version: "blood-cassette/v1",
      cassette_id: path.basename(this.cassettePath, ".json"),
      seed: 1,
      steps: this.cassetteSteps,
    };
    const tmp = `${this.cassettePath}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, this.cassettePath);
  }

  checkIdempotency(key, requestSha256) {
    if (!key) return { duplicate: false, conflict: false, record: null };
    const rec = this.data.idempotency[key];
    if (!rec) return { duplicate: false, conflict: false, record: null };
    if (rec.request_sha256 !== requestSha256) {
      return { duplicate: true, conflict: true, record: rec };
    }
    return { duplicate: true, conflict: false, record: rec };
  }

  findApprovedMatch(tool, requestSha256, idempotencyKey = null) {
    for (const rec of Object.values(this.data.approvals)) {
      if (rec.tool === tool && rec.request_sha256 === requestSha256 && rec.status === "approved") {
        if (!idempotencyKey || !rec.idempotency_key || rec.idempotency_key === idempotencyKey) {
          return rec;
        }
      }
    }
    return null;
  }

  createPendingApproval({ tool, role, argumentsJson, requestSha256, idempotencyKey = null }) {
    for (const rec of Object.values(this.data.approvals)) {
      if (rec.tool === tool && rec.request_sha256 === requestSha256 && rec.status === "pending") {
        return rec;
      }
    }
    const id = "apr_" + crypto.createHash("sha256").update(`${tool}|${requestSha256}|${this.data.seq}`).digest("hex").slice(0, 16);
    const rec = {
      id,
      tool,
      role,
      arguments_json: argumentsJson,
      request_sha256: requestSha256,
      idempotency_key: idempotencyKey,
      status: "pending",
      created_at: new Date().toISOString(),
      approved_at: null,
    };
    this.data.approvals[id] = rec;
    if (idempotencyKey) {
      this.data.idempotency[idempotencyKey] = {
        request_sha256: requestSha256,
        tool,
        status: "pending",
        approval_id: id,
        cached_result: null,
      };
    }
    this.save();
    return rec;
  }

  approve(id) {
    const rec = this.data.approvals[id];
    if (!rec) throw new Error(`Approval ID not found: ${id}`);
    rec.status = "approved";
    rec.approved_at = new Date().toISOString();
    this.save();
    return rec;
  }

  markApplied({ idempotencyKey, approvalId, tool, requestSha256, cachedResult }) {
    if (approvalId && this.data.approvals[approvalId]) {
      this.data.approvals[approvalId].status = "applied";
    }
    if (idempotencyKey) {
      this.data.idempotency[idempotencyKey] = {
        request_sha256: requestSha256,
        tool,
        status: "applied",
        approval_id: approvalId || null,
        cached_result: cachedResult,
      };
    }
    this.save();
  }

  stageDraft({ tool, role, argumentsJson, requestSha256 }) {
    const draftId = "drf_" + crypto.createHash("sha256").update(`${tool}|${requestSha256}|${this.data.drafts.length}`).digest("hex").slice(0, 12);
    const rec = {
      id: draftId,
      tool,
      role,
      arguments_json: argumentsJson,
      request_sha256: requestSha256,
      created_at: new Date().toISOString(),
    };
    this.data.drafts.push(rec);
    this.save();
    return rec;
  }

  listPending() {
    return Object.values(this.data.approvals).filter((r) => r.status === "pending");
  }
}
