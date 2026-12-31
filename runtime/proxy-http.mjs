// Loopback Streamable HTTP MCP reverse proxy backed by blood-mcp-http.wasm and the full pipeline.

import http from "node:http";
import { GATEWAY_VERSION } from "./version.mjs";

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const ALLOWED_LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

function parseHostname(headerVal) {
  if (!headerVal) return null;
  const raw = String(headerVal).trim().toLowerCase();
  try {
    if (raw.startsWith("http://") || raw.startsWith("https://")) {
      return new URL(raw).hostname.toLowerCase();
    }
    return new URL(`http://${raw}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function readBodyBounded(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("request body exceeds max size"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function scrubSseBody(pipeline, inboundCtx, rawSse) {
  const lines = rawSse.split(/\r?\n/);
  const out = [];
  let finalizedAny = false;

  for (const line of lines) {
    if (!line.startsWith("data:")) {
      out.push(line);
      continue;
    }
    const payload = line.slice(5).trimStart();
    if (!payload) {
      out.push(line);
      continue;
    }
    try {
      const obj = JSON.parse(payload);
      if (obj && typeof obj === "object" && obj.result !== undefined) {
        const finalized = pipeline.finalizeOutbound(inboundCtx, obj.result);
        obj.result = finalized.response;
        finalizedAny = true;
        out.push(`data: ${JSON.stringify(obj)}`);
        continue;
      }
      if (obj && typeof obj === "object" && obj.error !== undefined) {
        pipeline.recordFinalReceipt({
          tool: inboundCtx.tool,
          role: inboundCtx.role,
          argumentsJson: inboundCtx.argsJson,
          responseJson: JSON.stringify(obj.error),
          overrideDecision: "upstream_error",
          overrideReason: "upstream_rpc_error",
          costMicroUsd: 0,
          countCall: true,
        });
        finalizedAny = true;
        out.push(`data: ${JSON.stringify(obj)}`);
        continue;
      }
    } catch {
      // Non-JSON SSE data frame; scrub raw payload text
    }
    const scrubbed = pipeline.engines.scrubPayload(payload, {
      policy_id: `${pipeline.policy.policy_id || "default"}-outbound`,
      block_on_injection: true,
      block_on_secret: false,
    });
    if (scrubbed.json?.decision === "BLOCKED") {
      out.push('data: "[BLOCKED by blood-gateway: indirect prompt injection or disallowed content detected]"');
    } else if (scrubbed.json?.decision === "REDACTED" && typeof scrubbed.json.scrubbed_text === "string") {
      out.push(`data: ${scrubbed.json.scrubbed_text}`);
    } else {
      out.push(line);
    }
  }

  const body = out.join("\n");
  if (!finalizedAny) {
    pipeline.finalizeOutbound(inboundCtx, body);
  }
  return body;
}

/**
 * Start a Streamable HTTP MCP guardrail reverse proxy.
 *
 * @param {{
 *   pipeline: import('./pipeline.mjs').GuardrailPipeline,
 *   upstreamUrl: string,
 *   host?: string,
 *   port?: number,
 *   allowedOrigins?: string[],
 *   role?: string,
 * }} opts
 */
export function startHttpProxy({
  pipeline,
  upstreamUrl,
  host = "127.0.0.1",
  port = 8787,
  allowedOrigins = [],
  role = null,
}) {
  const originSet = new Set(allowedOrigins.map((o) => o.toLowerCase()));

  const server = http.createServer(async (req, res) => {
    // Health endpoint
    if (req.method === "GET" && req.url === "/health") {
      sendJson(res, 200, { ok: true, service: "blood-gateway", version: GATEWAY_VERSION });
      return;
    }

    // Anti-DNS-rebinding Host validation
    const reqHost = parseHostname(req.headers.host);
    if (!reqHost || (!ALLOWED_LOOPBACK_HOSTS.has(reqHost) && reqHost !== host.toLowerCase())) {
      sendJson(res, 403, { error: "forbidden_host", detail: "Host header rejected by anti-DNS-rebinding guard" });
      return;
    }

    // Origin validation (reject cross-site browser requests unless explicitly allowed)
    if (req.headers.origin) {
      const originLow = String(req.headers.origin).toLowerCase();
      const originHost = parseHostname(originLow);
      const loopbackOk = originHost && ALLOWED_LOOPBACK_HOSTS.has(originHost) && originSet.size === 0;
      if (!originSet.has(originLow) && !loopbackOk) {
        sendJson(res, 403, { error: "forbidden_origin", detail: "Origin header rejected by anti-DNS-rebinding guard" });
        return;
      }
    }

    if (req.method !== "POST") {
      sendJson(res, 405, { error: "method_not_allowed" });
      return;
    }

    let rawBody;
    try {
      rawBody = await readBodyBounded(req);
    } catch (err) {
      sendJson(res, 413, { error: "payload_too_large", detail: err.message });
      return;
    }

    // Strict raw JSON-RPC validation BEFORE JSON.parse (catches dup keys & lone surrogates!)
    const rpcCheck = pipeline.engines.validateJsonRpc(rawBody, pipeline.protocolVersion);
    if (rpcCheck.exitCode !== 0 || !rpcCheck.json?.ok) {
      if (rawBody.trim().startsWith("[")) {
        pipeline.recordFinalReceipt({
          tool: "_batch",
          role: pipeline.resolveRole(role, null),
          argumentsJson: rawBody.slice(0, 512),
          responseJson: JSON.stringify({ error: "batch_not_supported" }),
          overrideDecision: "deny",
          overrideReason: "batch_not_supported",
          costMicroUsd: 0,
          countCall: false,
        });
      }
      sendJson(res, 400, {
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
      msg = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }

    if (Array.isArray(msg) || !msg || typeof msg !== "object") {
      pipeline.recordFinalReceipt({
        tool: "_batch",
        role: pipeline.resolveRole(role, null),
        argumentsJson: rawBody.slice(0, 512),
        responseJson: JSON.stringify({ error: "batch_not_supported" }),
        overrideDecision: "deny",
        overrideReason: "batch_not_supported",
        costMicroUsd: 0,
        countCall: false,
      });
      sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC batch arrays are not permitted through blood-gateway" },
      });
      return;
    }

    let outboundBody = rawBody;
    let inboundCtx = null;

    if (msg.method === "tools/call") {
      const clientRole = req.headers["x-agent-role"] || msg.params?._meta?.role || null;
      const effRole = pipeline.resolveRole(role, clientRole ? String(clientRole) : null);

      if (
        !msg.params ||
        typeof msg.params !== "object" ||
        Array.isArray(msg.params) ||
        typeof msg.params.name !== "string" ||
        !msg.params.name.trim()
      ) {
        pipeline.recordFinalReceipt({
          tool: "_malformed_tools_call",
          role: effRole,
          argumentsJson: JSON.stringify(msg.params ?? null),
          responseJson: JSON.stringify({ error: "malformed_tools_call" }),
          overrideDecision: "deny",
          overrideReason: "malformed_tools_call",
          costMicroUsd: 0,
          countCall: false,
        });
        sendJson(res, 400, {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32602, message: "Invalid params: tools/call requires non-empty string params.name" },
        });
        return;
      }

      const tool = msg.params.name;
      const toolArgs = msg.params.arguments ?? {};

      if (msg.id === undefined || msg.id === null) {
        pipeline.recordFinalReceipt({
          tool,
          role: effRole,
          argumentsJson: JSON.stringify(toolArgs),
          responseJson: JSON.stringify({ error: "missing_jsonrpc_id" }),
          overrideDecision: "deny",
          overrideReason: "missing_jsonrpc_id",
          costMicroUsd: 0,
          countCall: false,
        });
        sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "tools/call notifications without a JSON-RPC id are rejected" },
        });
        return;
      }

      const idempotencyKey =
        req.headers["idempotency-key"] ||
        msg.params._meta?.idempotency_key ||
        (typeof toolArgs.idempotency_key === "string" ? toolArgs.idempotency_key : null);

      const gate = pipeline.evaluateInbound({
        tool,
        args: toolArgs,
        role: effRole,
        idempotencyKey: idempotencyKey ? String(idempotencyKey) : null,
      });

      if (!gate.proceed) {
        if (gate.decision === "deduplicate" && gate.cachedResult) {
          sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, result: gate.cachedResult });
          return;
        }
        sendJson(res, 200, {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            isError: gate.decision !== "draft_staged",
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  blocked_by: "blood-gateway",
                  decision: gate.decision,
                  reason: gate.reason,
                  approval_id: gate.approvalId || undefined,
                  draft_id: gate.draftId || undefined,
                  findings: gate.findings,
                  receipt_sha256: gate.receipt?.receipt_sha256,
                }),
              },
            ],
          },
        });
        return;
      }

      inboundCtx = gate;
      outboundBody = JSON.stringify({
        ...msg,
        params: {
          ...msg.params,
          arguments: gate.scrubbedArgs,
        },
      });
    }

    // Forward cleared request to upstream Streamable HTTP MCP server
    const headers = {
      "Content-Type": "application/json",
      Accept: req.headers.accept || "application/json, text/event-stream",
    };
    if (req.headers["mcp-session-id"]) headers["mcp-session-id"] = String(req.headers["mcp-session-id"]);
    if (req.headers["mcp-protocol-version"]) headers["mcp-protocol-version"] = String(req.headers["mcp-protocol-version"]);

    let upRes;
    try {
      upRes = await fetch(upstreamUrl, { method: "POST", headers, body: outboundBody });
    } catch (err) {
      if (inboundCtx) {
        pipeline.recordFinalReceipt({
          tool: inboundCtx.tool,
          role: inboundCtx.role,
          argumentsJson: inboundCtx.argsJson,
          responseJson: JSON.stringify({ error: err.message }),
          overrideDecision: "upstream_error",
          overrideReason: "upstream_unreachable",
          costMicroUsd: 0,
          countCall: true,
        });
      }
      sendJson(res, 502, { jsonrpc: "2.0", id: msg.id ?? null, error: { code: -32000, message: `Upstream unreachable: ${err.message}` } });
      return;
    }

    const upText = await upRes.text();
    const contentType = upRes.headers.get("content-type") || "application/json; charset=utf-8";
    const extraHeaders = {};
    const sid = upRes.headers.get("mcp-session-id");
    if (sid) extraHeaders["mcp-session-id"] = sid;

    if (inboundCtx && !upRes.ok) {
      pipeline.recordFinalReceipt({
        tool: inboundCtx.tool,
        role: inboundCtx.role,
        argumentsJson: inboundCtx.argsJson,
        responseJson: upText.slice(0, 1024),
        overrideDecision: "upstream_error",
        overrideReason: `upstream_http_${upRes.status}`,
        costMicroUsd: 0,
        countCall: true,
      });
    } else if (inboundCtx && upRes.ok) {
      if (contentType.toLowerCase().includes("text/event-stream")) {
        const scrubbedSse = scrubSseBody(pipeline, inboundCtx, upText);
        res.writeHead(upRes.status, {
          "Content-Type": contentType,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
          ...extraHeaders,
        });
        res.end(scrubbedSse);
        return;
      }
      try {
        const upObj = JSON.parse(upText);
        if (upObj && typeof upObj === "object" && upObj.result !== undefined) {
          const finalized = pipeline.finalizeOutbound(inboundCtx, upObj.result);
          upObj.result = finalized.response;
          sendJson(res, upRes.status, upObj, extraHeaders);
          return;
        }
        if (upObj && typeof upObj === "object" && upObj.error !== undefined) {
          pipeline.recordFinalReceipt({
            tool: inboundCtx.tool,
            role: inboundCtx.role,
            argumentsJson: inboundCtx.argsJson,
            responseJson: JSON.stringify(upObj.error),
            overrideDecision: "upstream_error",
            overrideReason: "upstream_rpc_error",
            costMicroUsd: 0,
            countCall: true,
          });
        }
      } catch {
        // Non-JSON response; pass scrubbed text through
        const scrubbed = pipeline.finalizeOutbound(inboundCtx, upText);
        res.writeHead(upRes.status, {
          "Content-Type": contentType || "text/plain; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          ...extraHeaders,
        });
        res.end(typeof scrubbed.response === "string" ? scrubbed.response : JSON.stringify(scrubbed.response));
        return;
      }
    }

    res.writeHead(upRes.status, {
      "Content-Type": contentType,
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    });
    res.end(upText);
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({ server, port: addr.port, host });
    });
  });
}
