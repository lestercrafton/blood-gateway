# blood-gateway

**One drop-in guardrail gateway for AI agent tool calls — composing 9 zero-capability Blood `0.0.25` WebAssembly engines into a single stdio & Streamable HTTP MCP proxy, CLI, and standalone MCP server.**

Zero npm dependencies. Zero ambient WASI capabilities (`[fd_read, fd_write, proc_exit]` only). SHA-256 verified before instantiation. Tamper-evident FIPS 180-4 hash-chained audit receipts.

---

## What Runs on Every MCP Tool Call

```
Agent ──► [0] blood-mcp-http.wasm   Strict RFC 7493 JSON-RPC + anti-DNS-rebinding Host/Origin guard
      ──► [1] blood-gateway.wasm    Default-deny RBAC, SSRF egress jail, path jail, SQL/shell guard, amount cap
      ──► [2] blood-route.wasm      Offline deterministic intent triage (optional, zero model calls)
      ──► [3] blood-scrub.wasm      Inbound secret/PII redaction, Trojan-Source Unicode, OWASP LLM01 firewall
      ──► [4] blood-meter.wasm      Overflow-safe micro-USD & call budget cap (BudgetTicket semantics)
      ──► [5] latchscribe-policy    Human approvals, draft-only staging & idempotency conflict blocking
      ──►     Upstream MCP Tool
      ──► [6] blood-scrub.wasm      Outbound response redaction & indirect prompt-injection blocking
      ──► [7] blood-gateway.wasm    FIPS 180-4 SHA-256 hash-chained ledger receipt + blood-cassette recording
```

*(Plus `blood-preflight.wasm` via `blood-gateway preflight` / `gateway_preflight` and `blood-sizer.wasm` via `blood-gateway size` / `gateway_size`.)*

### Compile-Time Guarantees (`core/`, `caps: []`)
- **Zero ambient capabilities**: `core/` has `caps: []` (verified by 5 negative compiler fixtures in `negative/`).
- **Linear type-state chain**: `UncheckedCall` → `AuthzPermit` → `AuthorizedCall` → `LatchPermit` → `EvaluatedCall` — calls cannot be dropped or bypass authorization without failing compilation.
- **Zero `unsafe`, zero `ffi`, zero `std.crypto`**: Pure-Blood FIPS 180-4 SHA-256 and RFC 7493 strict JSON validation (rejecting duplicate `\uXXXX` keys, lone UTF-16 surrogates, `NaN`/`Infinity`, and deep nesting).
- **Fixed in `v0.3.0`**: Id-less JSON-RPC `tools/call` notifications are now rejected in `runtime/proxy-stdio.mjs` with a hash-chained `deny` (`missing_jsonrpc_id`) receipt instead of being forwarded to the upstream child.

---

## Measured Performance (`darwin-arm64`, Node `v25.4.0`, `bench/results.json`)

Full 5-invocation WASM pipeline per call (`gateway` → `scrub in` → `meter` → `scrub out` → `gateway receipt`), each inside a fresh isolated WASI instance:

| Metric | Measured (`1,000` calls, `50` warmup) |
|---|---|
| Throughput | **`4,060.1 calls/sec`** |
| Latency p50 | **`0.166 ms`** |
| Latency p95 | **`0.875 ms`** |
| Latency p99 | **`1.156 ms`** |
| RSS (all WASM engines loaded) | **`65.71 MB`** |

*(See [`lestercrafton/blood-sizer`](https://github.com/lestercrafton/blood-sizer/blob/main/bench/PUBLIC_BENCHMARKS.md) for the standalone 3-generation `v0.1.0 -> v0.3.0 -> v0.3.0` GPU sizer benchmarks on `linux-x64`.)*

---

## Quickstart

### Install via Homebrew (zero Blood toolchain required)
```sh
brew tap lestercrafton/tap
brew install blood-gateway
blood-gateway doctor
```

### Or install from Release tarball (checksum-verified)
```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/lestercrafton/blood-gateway/main/scripts/install.sh
sh install.sh
blood-gateway doctor
```

Official MCP Registry name: `io.github.lestercrafton/blood-gateway` (`0.3.1`).

### Wrap any stdio MCP server (Claude Code, Cursor, Codex, etc.)
```sh
blood-gateway proxy \
  --policy examples/gateway.policy.json \
  --state .blood-gateway/state.json \
  --ledger .blood-gateway/ledger.jsonl \
  --cassette .blood-gateway/cassette.json \
  -- node my-mcp-server.mjs
```

### Wrap any Streamable HTTP MCP server
```sh
blood-gateway http \
  --policy examples/gateway.policy.json \
  --upstream http://127.0.0.1:3000/mcp \
  --host 127.0.0.1 --port 8787
```

### Standalone MCP server (7 read-only annotated tools)
```sh
blood-gateway mcp
```

### Operator approvals, sizing, audit verification & cassette replay
```sh
blood-gateway pending --state .blood-gateway/state.json
blood-gateway approve apr_<id> --state .blood-gateway/state.json
blood-gateway verify-ledger .blood-gateway/ledger.jsonl
blood-gateway replay cassette.json observed.json
blood-gateway eval --policy examples/gateway.policy.json --tool http_fetch --args '{"url":"http://169.254.169.254/"}'
blood-gateway size --items 73 --sec-per-item 3600 --hours 24 --vram 120 --offers '[{"gpus":8,"vram_gb":24,"price_millicents":100000},{"gpus":8,"vram_gb":80,"price_millicents":120000}]'
blood-gateway preflight path/to/file.blood
```

Approvals are single-use and bound to the exact request and idempotency key (or
its absence). Give every effectful operation a stable, unique idempotency key.
The gateway durably claims the approval before forwarding. An unresolved
upstream error or interrupted call remains reserved rather than automatically
retrying; reconcile the operation with the upstream service before arranging a
new action. A successful recorded result can be replayed without forwarding
again using the same key. Stop all gateway processes before upgrading; keep the
state file intact. Use the same canonical state path for every proxy and the
approval CLI, on a local filesystem that supports atomic directory creation
and rename. A leftover `.lock` directory after a process crash must only be
removed by an operator after confirming that no process is using that state.

---

## Suite Architecture (9 Engines)
- [`blood-gateway`](https://github.com/lestercrafton/blood-gateway) — RBAC, SSRF egress jail, path jail, SQL/shell guard, amount cap, LatchScribe modes & FIPS 180-4 audit chain (`caps: []`)
- [`blood-mcp-http`](https://github.com/lestercrafton/blood-mcp-http) — Strict JSON-RPC & anti-DNS-rebinding conformance
- [`blood-route`](https://github.com/lestercrafton/blood-route) — Offline deterministic intent routing
- [`blood-scrub`](https://github.com/lestercrafton/blood-scrub) — Secrets, PII, Trojan-Source Unicode & OWASP LLM01 firewall
- [`blood-meter`](https://github.com/lestercrafton/blood-meter) — Micro-USD/token budget ledger & step caps
- [`latchscribe`](https://github.com/lestercrafton/latchscribe) — Draft-only staging, human approvals & durable retry/conflict policy
- [`blood-cassette`](https://github.com/lestercrafton/blood-cassette) — Deterministic replay & fault-injection regression harness
- [`blood-preflight`](https://github.com/lestercrafton/blood-preflight) — Static Blood trap & capability auditor
- [`blood-sizer`](https://github.com/lestercrafton/blood-sizer) — Zero-alloc deterministic integer GPU throughput, VRAM & marketplace offer sizer (`120/120` conformance, `147.48 KiB` WASM, `132,393.6 lines/s` batched JSONL)

---

## Field Report: Real-World Ovanova Workloads

See [docs/FIELD-REPORT.md](docs/FIELD-REPORT.md) for a candid, sanitized writeup of how `blood-gateway` and its 9 Blood WASM engines ran across real Ovanova workloads—including supplier bill verification behind Touch ID, screening 151 live public MCP servers (catching 1 live trial API key leak), streaming 12 years of ORNL EAGLE-I county outage archives, active solar PV string-closure audits, battery dispatch / escrow replay, the December 30 GPU-sizing incident that created `blood-sizer` (`v0.1.0 -> v0.3.0 -> v0.3.0`), and six Cloudflare Worker & back-office integrations.

---

## License
Dual-licensed under `MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

## `v0.3.0` Security & Engine Updates

See [CHANGELOG.md](CHANGELOG.md) for raw wire JSON-RPC validation on stdio, batch/malformed/id-less `tools/call` blocking, authoritative RBAC role resolution, SSE scrubbing, hardened SSRF/path/shell/SQL/amount-cap guards, `gateway_validate_schema` (Draft 2020-12 lookaheads + opt-in `assert_formats`), `gateway_preflight` `target_version` (`0.0.25`–`0.0.28`), and `Dockerfile` + `glama.json`.
