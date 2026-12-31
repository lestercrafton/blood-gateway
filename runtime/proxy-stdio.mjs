// Real stdio MCP proxy: spawns any upstream stdio MCP server, intercepts every
// tools/call through the 7-stage Blood WASM pipeline, and relays NDJSON safely.

import { spawn } from "node:child_process";
import readline from "node:readline";

function writeMsg(stream, obj) {
  stream.write(JSON.stringify(obj) + "\n");
}

function makeToolError(id, code, message, details = {}) {
  return {
    jsonrpc: "2.0",
    id,
    result: {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify({ blocked_by: "blood-gateway", code, message, ...details }),
        },
      ],
    },
  };
}

/**
 * Start a stdio MCP guardrail proxy wrapping `command` + `args`.
 *
 * @param {{
 *   pipeline: import('./pipeline.mjs').GuardrailPipeline,
 *   command: string,
 *   args: string[],
 *   env?: NodeJS.ProcessEnv,
 *   role?: string,
 * }} opts
 */
export function startStdioProxy({ pipeline, command, args = [], env = process.env, role = null }) {
  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "pipe"],
    env,
  });

  // Track in-flight tools/call requests by JSON-RPC id
  const pendingCalls = new Map();

  child.stderr.on("data", (chunk) => {
    process.stderr.write(chunk);
  });

  child.on("error", (err) => {
    process.stderr.write(`blood-gateway upstream spawn error: ${err.message}\n`);
    process.exit(2);
  });

  const upstreamRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  upstreamRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(trimmed + "\n");
      return;
    }

    const key = msg && msg.id !== undefined ? String(msg.id) : null;
    if (key && pendingCalls.has(key)) {
      const inboundCtx = pendingCalls.get(key);
      pendingCalls.delete(key);
      if (msg.result !== undefined) {
        const finalized = pipeline.finalizeOutbound(inboundCtx, msg.result);
        msg.result = finalized.response;
        writeMsg(process.stdout, msg);
        return;
      }
      // Upstream returned a JSON-RPC error; record ledger step cleanly
      pipeline.recordFinalReceipt({
        tool: inboundCtx.tool,
        role: inboundCtx.role,
        argumentsJson: inboundCtx.argsJson,
        responseJson: JSON.stringify(msg.error || {}),
        overrideDecision: "upstream_error",
        overrideReason: "upstream_rpc_error",
        costMicroUsd: 0,
        countCall: true,
      });
    }
    writeMsg(process.stdout, msg);
  });

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  clientRl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    // Strict raw JSON-RPC validation BEFORE JSON.parse (catches \uXXXX dup keys & lone surrogates!)
    const rpcCheck = pipeline.engines.validateJsonRpc(trimmed, pipeline.protocolVersion);
    if (rpcCheck.exitCode !== 0 || !rpcCheck.json?.ok) {
      if (trimmed.startsWith("[")) {
        pipeline.recordFinalReceipt({
          tool: "_batch",
          role: pipeline.resolveRole(role, null),
          argumentsJson: trimmed.slice(0, 512),
          responseJson: JSON.stringify({ error: "batch_not_supported" }),
          overrideDecision: "deny",
          overrideReason: "batch_not_supported",
          costMicroUsd: 0,
          countCall: false,
        });
      }
      writeMsg(process.stdout, {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: typeof rpcCheck.json?.code === "number" ? rpcCheck.json.code : -32600,
          message: `Invalid JSON-RPC rejected by blood-mcp-http: ${rpcCheck.json?.detail || rpcCheck.json?.error || "invalid"}`,
        },
      });
      return;
    }

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      writeMsg(process.stdout, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    if (Array.isArray(msg) || !msg || typeof msg !== "object") {
      pipeline.recordFinalReceipt({
        tool: "_batch",
        role: pipeline.resolveRole(role, null),
        argumentsJson: trimmed.slice(0, 512),
        responseJson: JSON.stringify({ error: "batch_not_supported" }),
        overrideDecision: "deny",
        overrideReason: "batch_not_supported",
        costMicroUsd: 0,
        countCall: false,
      });
      writeMsg(process.stdout, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC batch arrays are not permitted through blood-gateway" },
      });
      return;
    }

    if (msg.method === "tools/call") {
      const callRole = pipeline.resolveRole(role, msg.params?._meta?.role || null);
      if (
        !msg.params ||
        typeof msg.params !== "object" ||
        Array.isArray(msg.params) ||
        typeof msg.params.name !== "string" ||
        !msg.params.name.trim()
      ) {
        pipeline.recordFinalReceipt({
          tool: "_malformed_tools_call",
          role: callRole,
          argumentsJson: JSON.stringify(msg.params ?? null),
          responseJson: JSON.stringify({ error: "malformed_tools_call" }),
          overrideDecision: "deny",
          overrideReason: "malformed_tools_call",
          costMicroUsd: 0,
          countCall: false,
        });
        if (msg.id !== undefined && msg.id !== null) {
          writeMsg(process.stdout, {
            jsonrpc: "2.0",
            id: msg.id,
            error: { code: -32602, message: "Invalid params: tools/call requires non-empty string params.name" },
          });
        }
        return;
      }

      const tool = msg.params.name;
      const toolArgs = msg.params.arguments ?? {};
      if (msg.id === undefined || msg.id === null) {
        pipeline.recordFinalReceipt({
          tool,
          role: callRole,
          argumentsJson: JSON.stringify(toolArgs),
          responseJson: JSON.stringify({ error: "missing_jsonrpc_id" }),
          overrideDecision: "deny",
          overrideReason: "missing_jsonrpc_id",
          costMicroUsd: 0,
          countCall: false,
        });
        process.stderr.write(`blood-gateway proxy: rejected id-less tools/call notification for '${tool}'\n`);
        return;
      }
      const idempotencyKey =
        msg.params._meta?.idempotency_key ||
        (typeof toolArgs.idempotency_key === "string" ? toolArgs.idempotency_key : null);

      const res = pipeline.evaluateInbound({
        tool,
        args: toolArgs,
        role: callRole,
        idempotencyKey,
      });

      if (!res.proceed) {
        if (res.decision === "deduplicate" && res.cachedResult) {
          writeMsg(process.stdout, { jsonrpc: "2.0", id: msg.id, result: res.cachedResult });
          return;
        }
        if (res.decision === "draft_staged") {
          writeMsg(process.stdout, {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    status: "draft_staged",
                    draft_id: res.draftId,
                    message: "Action staged as draft by draft_only policy; upstream tool not executed.",
                  }),
                },
              ],
            },
          });
          return;
        }
        writeMsg(
          process.stdout,
          makeToolError(msg.id, res.reason, `Tool call '${tool}' ${res.decision}`, {
            decision: res.decision,
            approval_id: res.approvalId || undefined,
            findings: res.findings,
            receipt_sha256: res.receipt?.receipt_sha256,
          }),
        );
        return;
      }

      const key = String(msg.id);
      pendingCalls.set(key, res);
      const forwarded = {
        ...msg,
        params: {
          ...msg.params,
          arguments: res.scrubbedArgs,
        },
      };
      writeMsg(child.stdin, forwarded);
      return;
    }

    // Pass initialize, notifications/initialized, tools/list, ping, etc. straight through
    writeMsg(child.stdin, msg);
  });

  clientRl.on("close", () => {
    try {
      child.stdin.end();
    } catch {
      // ignore
    }
  });

  return new Promise((resolve) => {
    child.on("close", (code) => {
      resolve(code ?? 0);
    });
  });
}
