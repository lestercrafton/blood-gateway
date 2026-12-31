// 7-stage Blood 0.0.25 WASM guardrail pipeline uniting all 8 engines.

import crypto from "node:crypto";

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

export class GuardrailPipeline {
  /**
   * @param {import('./engines.mjs').BloodEngines} engines
   * @param {any} policy
   * @param {import('./state.mjs').GatewayState} state
   * @param {{ role?: string, tenant?: string, protocolVersion?: string }} [opts]
   */
  constructor(engines, policy, state, opts = {}) {
    this.engines = engines;
    this.policy = policy;
    this.state = state;
    this.role = opts.role || policy.default_role || "agent";
    this.tenant = opts.tenant || policy.tenant || "default";
    this.protocolVersion = opts.protocolVersion || "2025-11-25";
  }

  budgetPolicy() {
    return {
      cap_micro_usd: Number(this.policy.budget?.cap_micro_usd ?? 0),
      max_calls: Number(this.policy.budget?.max_calls ?? 0),
    };
  }

  toCorePolicy() {
    return {
      policy_id: this.policy.policy_id || "default",
      default_deny: this.policy.default_deny !== false,
      blocked_tools: Array.isArray(this.policy.blocked_tools) ? this.policy.blocked_tools : [],
      allowed_domains: Array.isArray(this.policy.allowed_domains) ? this.policy.allowed_domains : [],
      allowed_roots: Array.isArray(this.policy.allowed_roots) ? this.policy.allowed_roots : [],
      tools: Array.isArray(this.policy.tools)
        ? this.policy.tools.map((t) => ({
            tool: t.tool,
            action: t.action || "allow",
            allowed_roles: Array.isArray(t.allowed_roles) ? t.allowed_roles : [],
            allowed_domains: Array.isArray(t.allowed_domains) ? t.allowed_domains : [],
            allowed_roots: Array.isArray(t.allowed_roots) ? t.allowed_roots : [],
            read_only_sql: Boolean(t.read_only_sql),
            block_shell_meta: Boolean(t.block_shell_meta),
            max_amount_cents: Number(t.max_amount_cents || 0),
            cost_micro_usd: Number(t.cost_micro_usd || 0),
          }))
        : [],
    };
  }

  resolveRole(explicitCliRole = null, clientSuggestedRole = null) {
    if (typeof explicitCliRole === "string" && explicitCliRole.trim()) {
      return explicitCliRole.trim();
    }
    if (this.policy.trust_client_role === true && typeof clientSuggestedRole === "string" && clientSuggestedRole.trim()) {
      return clientSuggestedRole.trim();
    }
    return this.role;
  }

  validateRpcFrame(rawObj) {
    const res = this.engines.validateJsonRpc(JSON.stringify(rawObj), this.protocolVersion);
    if (res.exitCode !== 0 || !res.json?.ok) {
      return { ok: false, error: res.json?.detail || res.json?.error || "invalid JSON-RPC frame" };
    }
    return { ok: true };
  }

  /**
   * Run inbound Stages 1–5 before invoking the upstream MCP tool.
   */
  evaluateInbound(input) {
    return this.state.transaction(() => this.evaluateInboundLocked(input));
  }

  evaluateInboundLocked({ tool, args = {}, role = null, idempotencyKey = null }) {
    const effRole = role || this.role;
    const argsJson = typeof args === "string" ? args : JSON.stringify(args ?? {});
    const reqHash = sha256Hex(`${effRole}|${tool}|${argsJson}`);
    const corePolicy = this.toCorePolicy();

    // Check idempotency & approvals from durable state
    const idem = this.state.checkIdempotency(idempotencyKey, reqHash);
    const approvedRec = this.state.findApprovedMatch(tool, reqHash, idempotencyKey);
    if (!idem.conflict && (idem.record?.status === "in_flight" ||
        this.state.hasInFlightApproval(tool, reqHash))) {
      const reason = "approval_in_flight_or_outcome_unknown";
      const receipt = this.recordFinalReceipt({
        tool, role: effRole, argumentsJson: argsJson, responseJson: "", overrideDecision: "deny",
        overrideReason: reason, costMicroUsd: 0, countCall: false,
      });
      return { proceed: false, decision: "deny", reason, findings: [], receipt };
    }
    const isDuplicateApplied = idem.duplicate && !idem.conflict && idem.record?.status === "applied";

    const head = this.state.nextChainHead();

    // Stage 1: blood-gateway.wasm (RBAC + SSRF + Path Jail + SQL/Shell + Amount Cap + Latch mode)
    const gateRes = this.engines.evalGate({
      seq: head.seq,
      prev_sha256: head.prev_sha256,
      role: effRole,
      tenant: this.tenant,
      tool,
      arguments_json: argsJson,
      response_json: "",
      approved: Boolean(approvedRec),
      duplicate: isDuplicateApplied,
      conflict: idem.conflict,
      policy: corePolicy,
    });

    if (gateRes.exitCode === 2 || !gateRes.json?.receipt_sha256) {
      return {
        proceed: false,
        decision: "deny",
        reason: gateRes.json?.error || "gate_engine_error",
        findings: [{ rule_id: "GATE_ENGINE_ERROR", severity: "high", detail: gateRes.json?.error || "malformed gate request" }],
        receipt: null,
      };
    }

    const g = gateRes.json;

    // Early exits for deny / idempotency_conflict / deduplicate
    if (g.decision === "deny") {
      const entry = {
        seq: g.seq,
        prev_sha256: g.prev_sha256,
        tool,
        role: effRole,
        decision: g.decision,
        request_sha256: g.request_sha256,
        response_sha256: g.response_sha256,
        receipt_sha256: g.receipt_sha256,
        reason: g.reason,
        timestamp: new Date().toISOString(),
      };
      this.state.commitReceipt(entry, 0, false);
      this.state.appendCassetteStep({ tool, argsJson, responseJson: JSON.stringify({ error: g.reason }), status: "error" });
      return { proceed: false, decision: "deny", reason: g.reason, findings: g.findings || [], receipt: entry };
    }

    if (g.decision === "deduplicate") {
      return {
        proceed: false,
        decision: "deduplicate",
        reason: "already_applied",
        cachedResult: idem.record?.cached_result ?? null,
        findings: [],
        receipt: null,
      };
    }

    // Stage 2: blood-route.wasm (optional deterministic offline triage)
    let routeResult = null;
    if (this.policy.route?.enabled && typeof args?.text === "string" && this.policy.route.example) {
      const rr = this.engines.routeIntent({
        mode: this.policy.route.mode || "phrase",
        text: args.text,
        example: this.policy.route.example,
        label: this.policy.route.label || tool,
        scope: this.policy.route.scope || this.tenant,
        reviewed: true,
        fresh: true,
      });
      if (rr.exitCode === 0 && rr.json) routeResult = rr.json;
    }

    // Stage 3: blood-scrub.wasm on tool arguments (secrets, PII, Trojan-Source Unicode, LLM01)
    let scrubbedArgsJson = argsJson;
    let inboundScrub = null;
    const scrubIn = this.engines.scrubPayload(argsJson, {
      policy_id: `${corePolicy.policy_id}-inbound`,
      block_on_injection: true,
      block_on_secret: Boolean(this.policy.scrub?.block_on_inbound_secret),
    });
    if (scrubIn.json) {
      inboundScrub = scrubIn.json;
      if (scrubIn.json.decision === "BLOCKED") {
        const entry = this.recordFinalReceipt({
          tool,
          role: effRole,
          argumentsJson: argsJson,
          responseJson: "",
          approved: Boolean(approvedRec),
          duplicate: false,
          conflict: false,
          overrideDecision: "blocked_inbound_scrub",
          overrideReason: "inbound_scrub_blocked",
          costMicroUsd: 0,
          countCall: false,
        });
        return {
          proceed: false,
          decision: "deny",
          reason: "inbound_scrub_blocked",
          findings: scrubIn.json.receipt?.findings || [],
          receipt: entry,
        };
      }
      if (scrubIn.json.decision === "REDACTED" && typeof scrubIn.json.scrubbed_text === "string") {
        scrubbedArgsJson = scrubIn.json.scrubbed_text;
      }
    }

    // Stage 4: blood-meter.wasm micro-USD & call budget gate
    const budget = this.budgetPolicy();
    const callCost = Number(g.cost_micro_usd || 0);
    if (budget.cap_micro_usd > 0 || budget.max_calls > 0) {
      const meterRes = this.engines.checkBudget({
        capMicroUsd: budget.cap_micro_usd || Number.MAX_SAFE_INTEGER,
        maxSteps: budget.max_calls,
        spentMicroUsd: this.state.data.spent_micro_usd,
        costMicroUsd: callCost,
        stepCount: this.state.data.calls,
      });
      if (meterRes.exitCode !== 0 || meterRes.json?.allowed === false) {
        const reason = meterRes.json?.reason || "budget_exceeded";
        const entry = this.recordFinalReceipt({
          tool,
          role: effRole,
          argumentsJson: argsJson,
          responseJson: "",
          approved: Boolean(approvedRec),
          duplicate: false,
          conflict: false,
          overrideDecision: "deny_budget",
          overrideReason: reason,
          costMicroUsd: 0,
          countCall: false,
        });
        return {
          proceed: false,
          decision: "deny",
          reason,
          findings: [{ rule_id: "METER_BUDGET_EXCEEDED", severity: "high", detail: reason }],
          receipt: entry,
        };
      }
    }

    // Stage 5: latchscribe-policy.wasm enforcement for draft_only / require_approval
    if (g.decision === "draft_staged") {
      const draft = this.state.stageDraft({ tool, role: effRole, argumentsJson: scrubbedArgsJson, requestSha256: g.request_sha256 });
      const entry = {
        seq: g.seq,
        prev_sha256: g.prev_sha256,
        tool,
        role: effRole,
        decision: g.decision,
        request_sha256: g.request_sha256,
        response_sha256: g.response_sha256,
        receipt_sha256: g.receipt_sha256,
        reason: g.reason,
        draft_id: draft.id,
        timestamp: new Date().toISOString(),
      };
      this.state.commitReceipt(entry, 0, true);
      this.state.appendCassetteStep({ tool, argsJson, responseJson: JSON.stringify({ draft_id: draft.id, status: "draft_staged" }), status: "ok" });
      return { proceed: false, decision: "draft_staged", reason: "draft_only_policy", draftId: draft.id, findings: [], receipt: entry };
    }

    if (g.decision === "pending") {
      const latchCheck = this.engines.evalLatch({
        agent: "writer",
        action: "draft.delete",
        scope: "drafts",
        units: 0,
        spent: this.state.data.calls,
        limit: budget.max_calls > 0 ? budget.max_calls : 1000000,
        approved: false,
        duplicate: false,
        conflict: false,
      });
      const apr = this.state.createPendingApproval({
        tool,
        role: effRole,
        argumentsJson: argsJson,
        requestSha256: g.request_sha256,
        idempotencyKey,
      });
      const entry = {
        seq: g.seq,
        prev_sha256: g.prev_sha256,
        tool,
        role: effRole,
        decision: g.decision,
        request_sha256: g.request_sha256,
        response_sha256: g.response_sha256,
        receipt_sha256: g.receipt_sha256,
        reason: latchCheck.json?.reason || g.reason,
        approval_id: apr.id,
        timestamp: new Date().toISOString(),
      };
      this.state.commitReceipt(entry, 0, false);
      return {
        proceed: false,
        decision: "pending",
        reason: "approval_required",
        approvalId: apr.id,
        findings: [],
        receipt: entry,
      };
    }

    let parsedScrubbedArgs = args;
    try {
      parsedScrubbedArgs = JSON.parse(scrubbedArgsJson);
    } catch {
      parsedScrubbedArgs = args;
    }

    // All checks passed. Claim and durably save the approval before either
    // transport may forward the request; no async work inside this transaction.
    if (approvedRec && !this.state.claimApproval({
      approvalId: approvedRec.id, tool, requestSha256: reqHash, idempotencyKey,
    })) {
      return { proceed: false, decision: "deny", reason: "approval_unavailable", findings: [], receipt: null };
    }

    return {
      proceed: true,
      tool,
      role: effRole,
      argsJson,
      scrubbedArgs: parsedScrubbedArgs,
      costMicroUsd: callCost,
      requestSha256: g.request_sha256,
      approvalId: approvedRec?.id ?? null,
      approved: Boolean(approvedRec),
      idempotencyKey,
      inboundScrub,
      routeResult,
    };
  }

  /**
   * Run outbound Stage 6 (blood-scrub.wasm) and Stage 7 (hash-chained receipt + cassette).
   */
  finalizeOutbound(inboundCtx, rawResponseObj) {
    return this.state.transaction(() => this.finalizeOutboundLocked(inboundCtx, rawResponseObj));
  }

  finalizeOutboundLocked(inboundCtx, rawResponseObj) {
    const rawRespJson = typeof rawResponseObj === "string" ? rawResponseObj : JSON.stringify(rawResponseObj ?? {});
    const scrubOut = this.engines.scrubPayload(rawRespJson, {
      policy_id: `${this.policy.policy_id || "default"}-outbound`,
      block_on_injection: true,
      block_on_secret: false,
    });

    let finalDecision = inboundCtx.approved ? "allow" : "allow";
    let finalResponseObj = rawResponseObj;
    let finalResponseJson = rawRespJson;
    let findings = [];

    if (scrubOut.json) {
      findings = scrubOut.json.receipt?.findings || [];
      if (scrubOut.json.decision === "BLOCKED") {
        finalDecision = "blocked_outbound_scrub";
        finalResponseObj = {
          isError: true,
          content: [
            {
              type: "text",
              text: "[BLOCKED by blood-gateway: indirect prompt injection or disallowed content detected in tool response]",
            },
          ],
        };
        finalResponseJson = JSON.stringify(finalResponseObj);
      } else if (scrubOut.json.decision === "REDACTED" && typeof scrubOut.json.scrubbed_text === "string") {
        finalDecision = "redacted_outbound";
        finalResponseJson = scrubOut.json.scrubbed_text;
        try {
          finalResponseObj = JSON.parse(finalResponseJson);
        } catch {
          finalResponseObj = {
            content: [{ type: "text", text: scrubOut.json.scrubbed_text }],
          };
        }
      }
    }

    const head = this.state.nextChainHead();
    const coreRes = this.engines.evalGate({
      seq: head.seq,
      prev_sha256: head.prev_sha256,
      role: inboundCtx.role,
      tenant: this.tenant,
      tool: inboundCtx.tool,
      arguments_json: inboundCtx.argsJson,
      response_json: finalResponseJson,
      approved: inboundCtx.approved,
      duplicate: false,
      conflict: false,
      policy: this.toCorePolicy(),
    });

    const g = coreRes.json;
    const entry = {
      seq: g.seq,
      prev_sha256: g.prev_sha256,
      tool: inboundCtx.tool,
      role: inboundCtx.role,
      decision: finalDecision === "allow" ? g.decision : finalDecision,
      request_sha256: g.request_sha256,
      response_sha256: g.response_sha256,
      receipt_sha256: g.receipt_sha256,
      reason: finalDecision === "allow" ? g.reason : finalDecision,
      cost_micro_usd: inboundCtx.costMicroUsd,
      timestamp: new Date().toISOString(),
    };
    // Recompute receipt hash matching exact stored decision when outbound scrub altered decision
    if (entry.decision !== g.decision) {
      entry.receipt_sha256 = sha256Hex(
        `${entry.seq}|${entry.prev_sha256}|${entry.tool}|${entry.role}|${entry.decision}|${entry.request_sha256}|${entry.response_sha256}`,
      );
    }

    this.state.commitReceipt(entry, inboundCtx.costMicroUsd, true);
    if (inboundCtx.idempotencyKey || inboundCtx.approvalId) {
      this.state.markApplied({
        idempotencyKey: inboundCtx.idempotencyKey,
        approvalId: inboundCtx.approvalId,
        tool: inboundCtx.tool,
        requestSha256: entry.request_sha256,
        cachedResult: finalResponseObj,
      });
    }
    this.state.appendCassetteStep({
      tool: inboundCtx.tool,
      argsJson: inboundCtx.argsJson,
      responseJson: finalResponseJson,
      status: finalDecision === "blocked_outbound_scrub" ? "error" : "ok",
    });

    return { decision: finalDecision, response: finalResponseObj, findings, receipt: entry };
  }

  recordFinalReceipt(input) {
    return this.state.transaction(() => this.recordFinalReceiptLocked(input));
  }

  recordFinalReceiptLocked({ tool, role, argumentsJson, responseJson, overrideDecision, overrideReason, costMicroUsd, countCall }) {
    const head = this.state.nextChainHead();
    const requestSha256 = sha256Hex(`${role}|${tool}|${argumentsJson}`);
    const responseSha256 = sha256Hex(responseJson);
    const receiptSha256 = sha256Hex(
      `${head.seq}|${head.prev_sha256}|${tool}|${role}|${overrideDecision}|${requestSha256}|${responseSha256}`,
    );
    const entry = {
      seq: head.seq,
      prev_sha256: head.prev_sha256,
      tool,
      role,
      decision: overrideDecision,
      request_sha256: requestSha256,
      response_sha256: responseSha256,
      receipt_sha256: receiptSha256,
      reason: overrideReason,
      cost_micro_usd: costMicroUsd,
      timestamp: new Date().toISOString(),
    };
    this.state.commitReceipt(entry, costMicroUsd, countCall);
    return entry;
  }
}
