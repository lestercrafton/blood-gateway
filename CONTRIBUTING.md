# Contributing

1. Keep `core/` zero-capability (`caps: []`), zero-`unsafe`, zero-`ffi`, and zero-`std.crypto`.
2. Never commit `.wasm` binaries, native executables, `.blood/`, `dist/`, or literal credential regexes in tests (assemble synthetic test tokens at runtime).
3. Run before opening a PR:
   - `make check lint test negative`
   - `make wasm test-e2e`
4. Keep all GitHub Actions pinned to full 40-character commit SHAs with `contents: read` and `persist-credentials: false`.
