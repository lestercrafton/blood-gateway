// Standalone stdio MCP server exposing the unified 9-engine blood-gateway toolkit
// with MCP 2025-11-25 read-only annotations.

import fs from "node:fs";
import readline from "node:readline";
import { GATEWAY_VERSION } from "./version.mjs";

const PROTOCOL_VERSION = "2025-11-25";
const SERVER_INFO = {
  name: "blood-gateway",
  version: GATEWAY_VERSION,
};

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const TOOLS = [
  {
    name: "gateway_evaluate",
    description: "Evaluate a proposed MCP tool call against a GatewayPolicy (RBAC, SSRF egress jail, path jail, SQL/shell guards, amount cap, LatchScribe approval modes, and FIPS 180-4 receipt hash).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["tool", "policy"],
      properties: {
        tool: { type: "string" },
        role: { type: "string" },
        arguments_json: { type: "string" },
        response_json: { type: "string" },
        approved: { type: "boolean" },
        duplicate: { type: "boolean" },
        conflict: { type: "boolean" },
        policy: { type: "object" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_scrub",
    description: "Scrub secrets, PII, Trojan-Source invisible Unicode, and OWASP LLM01 indirect prompt injections via blood-scrub.wasm.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["payload"],
      properties: {
        payload: { type: "string" },
        block_on_secret: { type: "boolean" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_verify_ledger",
    description: "Verify tamper-evident FIPS 180-4 SHA-256 hash chain integrity of an audit ledger (entries array or JSONL file path).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        entries: { type: "array" },
        ledger_path: { type: "string" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_route",
    description: "Offline deterministic intent routing check via blood-route.wasm (zero model calls).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text", "example", "label"],
      properties: {
        mode: { type: "string" },
        text: { type: "string" },
        example: { type: "string" },
        label: { type: "string" },
        scope: { type: "string" },
        reviewed: { type: "boolean" },
        fresh: { type: "boolean" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_preflight",
    description: "Audit Blood source code offline via blood-preflight.wasm (28 cross-language traps and 0.0.21-0.0.28 compatibility).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["source"],
      properties: {
        source: { type: "string" },
        file: { type: "string" },
        mode: { type: "string" },
        target_version: { type: "string" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_validate_schema",
    description: "Validate JSON instance against a JSON Schema Draft 2020-12 schema via blood-mcp-http.wasm (Thompson-NFA lookaheads and optional assert_formats).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["schema", "instance"],
      properties: {
        schema: {},
        instance: {},
        assert_formats: { type: "boolean" },
        external_schemas: { type: "object" },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_size",
    description: "Deterministically size GPU count, VRAM, wall hours, and lowest-cost fitting marketplace offer via blood-sizer.wasm (zero-alloc, overflow-safe integer math).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        op: { type: "string" },
        items: { type: "number" },
        sec_per_item: { type: "number" },
        available_hours: { type: "number" },
        needed_vram_gb: { type: "number" },
        offers: {
          type: "array",
          items: {
            type: "object",
            additionalProperties: false,
            properties: {
              gpus: { type: "number" },
              vram_gb: { type: "number" },
              price_millicents: { type: "number" },
            },
          },
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "gateway_doctor",
    description: "Report SHA-256 checksums, byte sizes, and WASI imports for all 9 loaded Blood 0.0.25 WASM engines.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
];

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

/**
 * Start the standalone blood-gateway MCP stdio server.
 * @param {import('./engines.mjs').BloodEngines} engines
 */
export function startMcpServer(engines) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    const valid = engines.validateJsonRpc(trimmed, PROTOCOL_VERSION);
    if (valid.exitCode !== 0 || !valid.json?.ok) {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON-RPC" } });
      return;
    }

    const msg = JSON.parse(trimmed);
    const id = msg.id;

    if (msg.method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      });
      return;
    }

    if (msg.method === "notifications/initialized") {
      return;
    }

    if (msg.method === "ping") {
      send({ jsonrpc: "2.0", id, result: {} });
      return;
    }

    if (msg.method === "tools/list") {
      send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      return;
    }

    if (msg.method === "tools/call") {
      const name = msg.params?.name;
      const args = msg.params?.arguments || {};
      try {
        let out;
        if (name === "gateway_evaluate") {
          out = engines.evalGate({
            role: args.role || "agent",
            tool: args.tool,
            arguments_json: args.arguments_json || "{}",
            response_json: args.response_json || "",
            approved: Boolean(args.approved),
            duplicate: Boolean(args.duplicate),
            conflict: Boolean(args.conflict),
            policy: args.policy,
          }).json;
        } else if (name === "gateway_scrub") {
          out = engines.scrubPayload(args.payload, {
            policy_id: "mcp-scrub",
            block_on_injection: true,
            block_on_secret: Boolean(args.block_on_secret),
          }).json;
        } else if (name === "gateway_verify_ledger") {
          let entries = args.entries || [];
          if (!Array.isArray(entries) || (entries.length === 0 && typeof args.ledger_path === "string")) {
            const raw = fs.readFileSync(args.ledger_path, "utf8");
            entries = raw
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter(Boolean)
              .map((l) => JSON.parse(l));
          }
          out = engines.verifyChain(entries).json;
        } else if (name === "gateway_route") {
          out = engines.routeIntent(args).json;
        } else if (name === "gateway_preflight") {
          out = engines.preflightBlood(
            args.source,
            args.file || "input.blood",
            args.mode || "compiler",
            args.target_version || "0.0.25",
          ).json;
        } else if (name === "gateway_validate_schema") {
          out = engines.validateSchema(args.schema, args.instance, {
            assertFormats: Boolean(args.assert_formats),
            externalSchemas: args.external_schemas ?? null,
          }).json;
        } else if (name === "gateway_size") {
          out = engines.sizeWorkload(args).json;
        } else if (name === "gateway_doctor") {
          out = { ok: true, engine_count: 9, engines: engines.report() };
        } else {
          send({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Unknown tool: ${name}` }] } });
          return;
        }
        send({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(out) }] },
        });
      } catch (err) {
        send({
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: err.message }] },
        });
      }
      return;
    }

    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${msg.method}` } });
  });
}
