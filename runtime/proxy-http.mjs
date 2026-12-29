// Loopback Streamable HTTP MCP reverse proxy backed by blood-mcp-http.wasm and the full pipeline.

import http from "node:http";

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
      sendJson(res, 200, { ok: true, service: "blood-gateway", version: "0.1.0" });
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
      sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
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

    let outboundBody = rawBody;
    let inboundCtx = null;

    if (msg.method === "tools/call" && msg.params && typeof msg.params.name === "string") {
      const tool = msg.params.name;
      const toolArgs = msg.params.arguments ?? {};
      const idempotencyKey =
        req.headers["idempotency-key"] ||
        msg.params._meta?.idempotency_key ||
        (typeof toolArgs.idempotency_key === "string" ? toolArgs.idempotency_key : null);
      const effRole = req.headers["x-agent-role"] || role || msg.params._meta?.role || null;

      const gate = pipeline.evaluateInbound({
        tool,
        args: toolArgs,
        role: effRole ? String(effRole) : null,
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
      sendJson(res, 502, { jsonrpc: "2.0", id: msg.id ?? null, error: { code: -32000, message: `Upstream unreachable: ${err.message}` } });
      return;
    }

    const upText = await upRes.text();
    const extraHeaders = {};
    const sid = upRes.headers.get("mcp-session-id");
    if (sid) extraHeaders["mcp-session-id"] = sid;

    if (inboundCtx && upRes.ok) {
      try {
        const upObj = JSON.parse(upText);
        if (upObj.result) {
          const finalized = pipeline.finalizeOutbound(inboundCtx, upObj.result);
          upObj.result = finalized.response;
          sendJson(res, upRes.status, upObj, extraHeaders);
          return;
        }
      } catch {
        // Non-JSON response; pass scrubbed text through
        const scrubbed = pipeline.finalizeOutbound(inboundCtx, upText);
        res.writeHead(upRes.status, {
          "Content-Type": upRes.headers.get("content-type") || "text/plain; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          ...extraHeaders,
        });
        res.end(typeof scrubbed.response === "string" ? scrubbed.response : JSON.stringify(scrubbed.response));
        return;
      }
    }

    res.writeHead(upRes.status, {
      "Content-Type": upRes.headers.get("content-type") || "application/json; charset=utf-8",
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
