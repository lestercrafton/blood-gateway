# Security Policy

## Architecture & Capability Boundaries
- `core/` (`caps: []`): Zero ambient capabilities — no filesystem, network, clock, randomness, environment, or stdio. Linear type-state chain (`UncheckedCall -> AuthorizedCall -> EvaluatedCall`) enforced at compile time by Blood `0.0.25`.
- All 8 WebAssembly engines run inside fresh, isolated in-memory WASI sandboxes (`runtime/wasi.mjs`) exposing only `fd_read`, `fd_write`, and `proc_exit`.
- Every `.wasm` module is SHA-256 verified against `SHA256SUMS` before instantiation (fail-closed).
- Loopback HTTP proxy binds `127.0.0.1` by default and enforces strict `Host`/`Origin` anti-DNS-rebinding checks plus RFC 7493 JSON-RPC validation via `blood-mcp-http.wasm`.
- Pure-Blood FIPS 180-4 SHA-256 is used for the tamper-evident audit ledger (zero `std.crypto`, zero `unsafe`, zero `ffi`).

## Scope & Limitations
- Pre-alpha (`v0.1.0`). Rule-based pattern checks do not catch novel paraphrased prompt injections or unlisted secret formats.
- SSRF checks inspect parsed URL strings prior to upstream execution; DNS resolution rebinding at the upstream socket layer should still be prevented by the upstream network environment.
- Do not commit real credentials, production traces, or `.blood-gateway/` state directories.

## Reporting a Vulnerability
Please report security vulnerabilities privately via GitHub Security Advisories on `lestercrafton/blood-gateway`.
