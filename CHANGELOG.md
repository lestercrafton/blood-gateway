# Changelog

All notable changes to `blood-gateway` are documented here. Format follows Keep a Changelog; versioning follows SemVer (pre-alpha `0.x`).

## [0.3.1] — 2026-12-31

- Reserve each approval before forwarding, serialize durable state updates, and preserve uncertain outcomes instead of silently retrying.
- Add real-engine regression checks for concurrent dispatch, restart behavior, and result replay.

## [0.3.0] — 2026-12-30

### Security
- **Raw Wire JSON-RPC Validation on Stdio Proxy (`runtime/proxy-stdio.mjs`)**: Runs `blood-mcp-http.wasm` `validate_jsonrpc` on the raw wire line **before** `JSON.parse`, closing the `CWE-436` `\uXXXX` duplicate-key and lone-surrogate collapse bypass.
- **Batch Array & Malformed `tools/call` Rejection (`runtime/proxy-stdio.mjs`, `runtime/proxy-http.mjs`)**: Rejects JSON-RPC batch arrays (`-32600`, `batch_not_supported` receipt), malformed `tools/call` (`-32602`, `malformed_tools_call` receipt), and HTTP id-less `tools/call` notifications (HTTP `400`, `-32600`, `missing_jsonrpc_id` receipt) without forwarding upstream.
- **Authoritative RBAC Role Resolution (`runtime/pipeline.mjs`)**: Ignores untrusted client `X-Agent-Role` headers and `params._meta.role` unless `policy.trust_client_role === true`; precedence is CLI `--role` -> `policy.default_role` -> `"agent"`.
- **Hardened Amount Cap (`core/src/json_guard.blood`, `core/src/gate.blood`)**: Adds `inspect_amount_fields` covering `amount`, `amount_cents`, `cents`, `total_cents`, `price_cents`, `cost_cents`, `*_cents`, and `*_amount`; fails closed with `GATE_AMOUNT_INVALID` on negative, float/exponent, overflow, or non-numeric values (e.g., `"999999"` strings).
- **Hardened SSRF, Path Jail, Shell & SQL Guards (`core/src/gate.blood`)**:
  - SSRF: adds `*_url`/`*_uri` keys, `ws://`/`wss://`/`ssh://`/`sftp://`/`tftp://`/`//`, 1/2/3-part IPv4 shorthands (`127.1`, `127.0.1`, `169.254.43518`), multicast/reserved IPv4 (`>= 224`, `198.18.0.0/15`), IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`), expanded `0:0:0:0:0:ffff:` / unspecified / loopback, and DNS-rebinding suffixes (`*.nip.io`, `*.sslip.io`, `*.localtest.me`, `*.lvh.me`, `*.xip.io`).
  - Path: adds `*_path`/`*_file`/`*_dir`/`*_root` keys and 2-pass percent-decoding (`%252e`, `%252f`, `%5c`, `%00`) before checking traversal and sensitive roots.
  - Shell: blocks single `&`, `${`, `$'`, `\t`, and NUL byte.
  - SQL (read-only): adds `replace`, `merge`, `call`, `exec`, `execute`, `vacuum`, `reindex`, `load_extension`, and `into`.

### Fixed
- **HTTP Upstream Error Receipts & SSE Scrubbing (`runtime/proxy-http.mjs`)**: Records hash-chained `upstream_error` receipts on fetch failure (`502`, `upstream_unreachable`), non-2xx responses (`upstream_http_<status>`), and JSON-RPC `{ error }` (`upstream_rpc_error`); scrubs `text/event-stream` `data:` frames while preserving SSE framing and recording receipts.
- **Unified Version Constant (`runtime/version.mjs`)**: Eliminated stale `/health` `"0.1.0"` string; CLI, MCP server, and HTTP `/health` all report `"0.3.0"`.

### Added
- **Upgraded Bundled WASM Engines**: `blood-meter.wasm` `v0.5.0` (linear-time lookahead regexes + opt-in Draft 2020-12 format assertions), session-patched `blood-mcp-http.wasm` `v0.5.0` (`assert_formats` support), session-patched `blood-preflight.wasm` `v0.5.0` (Blood `0.0.26`/`0.0.28` compatibility rules).
- **8th MCP Tool `gateway_validate_schema` & `target_version` on `gateway_preflight`** (`runtime/mcp-server.mjs`, `runtime/engines.mjs`, `bin/blood-gateway.mjs preflight --target`).
- **Container & Glama Packaging**: Added `Dockerfile` (SHA-256 pinned `v0.3.0` WASM bundle, non-root `node` user, `doctor` verification), `.dockerignore`, `glama.json`, and `CHANGELOG.md`.

### Verified
- Dual-toolchain: `blood check` + `blood test` (`11/11`) pass on both `blood 0.0.25` and `blood 0.0.28` (`BLOOD_TOOLCHAIN=local`).
- `5/5` negative compiler proofs, all Node E2E stdio/HTTP/MCP regression tests, and `blood-scanner 0.17.0` `100/100 (A)`.

## [0.2.0] — 2026-12-30

### Added
- Bundled `blood-sizer.wasm` `v0.3.0` as the 9th zero-capability WASM engine and exposed `gateway_size` (`7` MCP tools total) plus `blood-gateway size` CLI.
- Fixed stdio proxy id-less `tools/call` notification bypass (`missing_jsonrpc_id` receipt).
- Published `0.2.0` to Official MCP Registry and Homebrew tap.

## [0.1.0] — 2026-12-29

### Added
- Initial pre-alpha release composing 8 zero-capability Blood `0.0.25` WASM engines (`blood-gateway`, `blood-scrub`, `blood-mcp-http`, `blood-meter`, `blood-cassette`, `blood-preflight`, `blood-route`, `latchscribe-policy`) with stdio/HTTP MCP proxies, standalone MCP server, FIPS 180-4 SHA-256 hash-chained audit ledger, and cassette replay.
