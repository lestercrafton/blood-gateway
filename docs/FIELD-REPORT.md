# Field Report: Running `blood-gateway` and 8 Blood WASM Engines on Real Ovanova Workloads

**Date:** December 30, 2026  
**Scope:** [`blood-gateway v0.1.0`](https://github.com/lestercrafton/blood-gateway/releases/tag/v0.1.0) and its companion Blood `0.0.21` / `0.0.25` WebAssembly and native tools across real Ovanova solar, battery, compute, back-office, and public agent workloads.  
**Data handling:** All real supplier names, employee names, customer identifiers, street addresses, account/meter numbers, raw dollar figures, and private repository URLs are omitted. Only aggregate counts, public archives, and fictional demo fixtures (such as `"Valley Electric Supply"`) appear here.

> **Pre-alpha & cryptography note:** Blood (`0.0.21` / `0.0.25`, with `0.0.26` CI checks on companion crates) is pre-alpha software. Do not treat Blood or its ownership checker as a production-certified assurance boundary. None of these tools use unaudited `std.crypto` or `pkg/tls`: `blood-gateway` implements pure-Blood FIPS 180-4 SHA-256 for hash-chained audit receipts, `blood-scrub` uses non-cryptographic `fnv1a128-noncrypto` structural digests, and TLS terminates at Cloudflare or loopback.

---

## Why We Ran Blood WASM on Real Workflows

Ovanova builds and operates solar/battery microgrids in West Tennessee alongside distributed GPU compute and public agent endpoints at [aplaceforagents.com](https://aplaceforagents.com/tools/blood). In these systems, a silent agent error does not just print a bad chat reply—it can release a duplicate or altered supplier bill, leak an API key into a public directory, misstate a compliance check, or double-book hardware.

We wanted deterministic policy, redaction, schema, replay, and arithmetic gates that could run identically inside Node.js (`blood-gateway`), Cloudflare Workers (`CompiledWasm`), Python back-office scripts, and browser pages with **zero ambient authority**:

- Each `core/` package declares `caps: []` with zero `unsafe`, zero `ffi`, and zero `std.crypto`.
- All 8 compiled `wasm32-wasip1` engines in `blood-gateway v0.1.0` (`134 KB` to `1.15 MB` each) import **only** `wasi_snapshot_preview1.fd_read`, `wasi_snapshot_preview1.fd_write`, and `wasi_snapshot_preview1.proc_exit`—no filesystem, network, clock, or randomness.
- On Apple M3 Max (`darwin-arm64`, Node `v25.4.0`, `bench/results.json`), the 5-invocation WASM pipeline per call (`gateway` → `scrub in` → `meter` → `scrub out` → `gateway receipt`, fresh isolated WASI instance per stage) measured **`4,060.1 calls/sec`** (`0.166 ms` p50, `0.875 ms` p95, `1.156 ms` p99, `65.71 MB` RSS across `1,000` calls after `50` warmup). These numbers are author-reported on one machine.

---

## Summary Matrix

| Workload | Blood Tools Used | Real-Data Scope | Key Catch / Measured Outcome |
| --- | --- | --- | --- |
| **1. Supplier bill gate** (`ovanova-bill-gate`, private) | Full 8-engine `blood-gateway v0.1.0` stdio proxy + Touch ID ECDSA | `16` monthly statements (Supplier A) + `5` mixed bills (Supplier B) | `0/62` altered totals cleared; `14/14` stub alterations caught; surfaced real-paper letterhead false holds (`8/16 → 2/16`) & id-less JSON-RPC notification gap |
| **2. Live MCP directory screening & edge tools** ([aplaceforagents.com](https://aplaceforagents.com/tools/blood)) | `blood-mcp-http`, `blood-cassette`, `blood-scrub`, `blood-preflight`, `blood-planner` | `151` real public MCP servers (`2026-12-28T14:40:00Z`) + `6` live Worker endpoints | Caught **1 live trial API key leaked** in a tool response (`safety_flag: "secret_in_output"`); `0` false-positive Luhn card hits on GPU pricing decimals |
| **3. 12-year U.S. grid outage cruncher** ([aplaceforagents.com/outages](https://aplaceforagents.com/outages)) | `blood-outages` (native streaming Blood `0.0.21`) | `12` annual ORNL EAGLE-I CSV archives (`2014–2025`, Figshare `24237376`) | Streamed straight from HTTP into `3,113` county records without saving multi-GB raw CSVs; `<= 60` min cross-year gap stitching |
| **4. Solar PV string-closure audit & energy trial** ([`string-review/FIELD.md`](https://github.com/lestercrafton/latchscribe/blob/main/string-review/FIELD.md)) | `latchscribe` + Blood comparison rule (`comparison/main.blood`) | `69` active plant alert records → `17` verifiable closing snapshots | `17/17` agreement with decimal reference: `12` passes, `5` weak-evidence holds; rule drew **`80.25%–87%` less machine power** than 1 local 26B LLM call/reading |
| **5. Dispatch, escrow & spare-solar compute** ([latchscribe.com/power/](https://latchscribe.com/power/)) | `blood-planner`, `latchscribe` booking gate, replay checks | `8` battery dispatch records, `9` exchange releases, `21` job checkpoints | Caught historical threshold change (Record 1) & 6th-decimal rounding boundary (Record 4); `100,000/100,000` seeded booking/retry cases passed |
| **6. Six Worker & back-office guardrails** (private except [`itc-pwa-guide`](https://github.com/ovanova-solar/itc-pwa-guide)) | `blood-scrub`, `blood-mcp-http`, `blood-cassette`, `blood-outages`, `blood-planner` | Obligation ledger, OvaSign, voice-note booking, Scribe, B300 MCP/NERD, ITC PWA MCP | Blocked `\uXXXX` duplicate-key JSON smuggling (`CWE-436`), stripped invisible Unicode, redacted PII/keys before LLM summarization |

---

## 1. Supplier Bill Verification & Touch-ID Release Gate (`ovanova-bill-gate`)

**How `blood-gateway` sits in front of the tool:** Local agents never run `gate.py` directly. `start.sh` launches:

```sh
exec node blood-gateway/bin/blood-gateway.mjs proxy \
  --policy policy.json --role agent \
  --state "$D/state.json" --ledger "$D/ledger.jsonl" \
  -- python3 gate.py serve
```

`policy.json` sets `"default_deny": true` and permits only three tools for role `"agent"`: `check_bill`, `release_bill`, and `list_released` (with `budget` caps set to `0` / disabled and `block_on_inbound_secret: false` so bills containing account numbers still reach the local checker instead of being bounced silently). Every denied call (such as `raw_shell`) is stopped at Stage 1 (`GATE_DEFAULT_DENY`) and written into a FIPS 180-4 SHA-256 hash-chained `ledger.jsonl`.

Behind the proxy, a bill flagged as wrong records only domain-separated truncated SHA-256 marks (`sha256("bill-gate|" + parts)[:40]`) on a shared git `records` branch—never supplier names, dollar amounts, or PDFs. (Because a low-entropy hash is not a secret, someone who already knows a supplier, invoice number, and exact amount can test whether it is listed.) Releasing a flagged bill requires a hardware-backed Touch ID ECDSA signature matching a public key in `people/<handle>.pem`, and concurrent release pushes serialize through git non-fast-forward rejection so two Macs cannot release the same bill twice.

**What happened on real Ovanova supplier paperwork** (dual-reader arithmetic law engine behind the gate; supplier identities and dollar amounts omitted):

- **Supplier A (`16` real monthly statements; `8` older teachers + `8` newer statements, plus 16-way leave-one-out):** Cleared `14/16` PDFs, `14/16` computer-rendered scans, and `11/16` (v5.6; `12/16` in v5.5) phone-style photos. On `62` altered copies (one amount painted over with a false value), **`0/62` altered amounts were cleared for payment**, and **`14/14` altered payment-stub totals were pointed at** (up from `0/14` on photo/image stubs in v4.3). Note: this sample is not blind for v5 rules, and scans/photos were computer-rendered from real PDFs—no real phone camera photo of an unseen bill has been tested yet.
- **What real bills broke that `260` synthetic marks missed:** On real Supplier A statements, scraps of letterhead and misread fine print looked like handwritten notes to the stamp/note detector, falsely holding **`8/16` honest photos**. Synthetic adversarial marks generated by bots had never triggered this pattern. Comparing flagged regions spatially against earlier statements from the same sender dropped false holds from `8/16` to **`2/16`**.
- **Supplier B (`5` real mixed bills — 2 invoices, 2 statements, 1 cash sale; `108` numbers read, `100%` present in embedded PDF text):** **`0` cleared for payment** (and `0/30` altered copies cleared). Five heterogeneous bills could not establish `standing >= 2` arithmetic laws, so the gate failed closed as designed.
- **Honest gap:** On `260` synthetic stamps/handwritten notes (`130` bad, `130` harmless), version 5.6 held `118/130` (`91%`) bad marks and `27/130` (`21%`) harmless marks—meaning about 1 bad stamp/note in 10 can still slip past automated checking. A human glance stays required before paying.

**Bug caught in `blood-gateway v0.1.0` itself:** In the multi-account adversarial suite (`test_gate.py`, `38` assertions covering two accounts, key spoofing, tampered kept files, unreachable shared lists, deleted records, and `verify-ledger` tamper detection), sending a JSON-RPC notification (`tools/call` without an `"id"` member) bypassed receipt tracking in `runtime/proxy-stdio.mjs`:

```js
const key = msg.id !== undefined ? String(msg.id) : null;
if (key) {
  pendingCalls.set(key, res);
}
writeMsg(child.stdin, forwarded);
```

Because `key` is `null`, the request was forwarded to the upstream child without registering a pending receipt. `gate.py` defends against this locally (`if not isinstance(m, dict) or m.get("id") is None: continue`), and **`blood-gateway v0.1.1` will reject id-less `tools/call` notifications at Stage 0** instead of forwarding them unreceipted.

*(Note: `test_gate.py` calls macOS APFS `cp -cR` when cloning fixture memory directories; on Linux it needs a plain recursive copy to run outside macOS.)*

---

## 2. Live Public MCP Directory Screening & Cloudflare Worker Tools (`aplaceforagents.com`)

We wired `blood-mcp-http.wasm`, `blood-cassette.wasm`, and `blood-scrub.wasm` into the MCP directory screening pipeline on [aplaceforagents.com](https://aplaceforagents.com/tools/blood) and ran it across **`151` real public MCP server listings** (`BLOOD_SCREENED_AT = "2026-12-28T14:40:00Z"`):

- **Protocol validity (`blood-mcp-http.wasm`):** `126` valid, `24` non-MCP/unreachable (`none`), `1` invalid JSON-RPC.
- **Deterministic cassette replay (`blood-cassette.wasm`):** `98` `matched`, `18` `live_mismatch` (expected drift on live GPU inventory or ERCOT grid feeds vs static price sheets), `35` `skipped` (gated/offline).
- **Output safety (`blood-scrub.wasm`):** `150` `clean`, **`1` live secret leak caught in the wild**—a listed server returned a trial API key inside a tool output. Screening automatically demoted it to `tier: "safety"` (`safety_flag: "secret_in_output"`) without publishing the key. Long floating-point decimals in GPU offer search results produced **`0` false-positive Luhn credit-card hits**.
- **Directory tiers assigned:** `61` cream, `5` working, `35` thin, `7` stale, `1` safety, `5` broken, `31` gated, `6` referral.

We also deployed **6 live read-only Blood `0.0.21` WASM endpoints** inside Cloudflare Workers ([manifest](https://aplaceforagents.com/v1/hub/blood), [Streamable HTTP MCP](https://aplaceforagents.com/mcp/blood), [guide](https://aplaceforagents.com/tools/blood)): `blood_scrub`, `blood_scan`, `blood_mcp_validate`, `blood_cassette_gate`, `blood_preflight`, and `blood_plan_power`. Each call creates a fresh isolated in-memory WASI instance capped at `256 KiB` stdin / `512 KiB` stdout with zero ambient access.

---

## 3. Streaming 12 Years of Measured U.S. Grid Outage Archives (`blood-outages`)

Instead of downloading and storing multi-gigabyte raw CSVs on disk, `blood-outages` compiles a native Blood `0.0.21` streaming aggregator (`eaglei-cruncher`) and pipes all 12 annual ORNL EAGLE-I 15-minute county outage archives (`2014–2025`, Figshare article `24237376`) straight from HTTP into `stdout`. Cross-year episode boundaries are stitched with a `<= 60`-minute polling-gap limit (`+15` minutes per final observed interval), using `>= 50` customers out as the major tier and `>= 10` as a rural fallback.

- **Output:** **`3,113` U.S. counties** with `basis: "measured"` provenance, reused across [aplaceforagents.com/outages](https://aplaceforagents.com/outages), Ovanova's NERD pre-order Worker (`GET /api/county-outages?fips=XXXXX` and `lookupEnergyCommunity`), the distributed compute MCP, and Energy Studio battery autonomy sizing.
- **Public county examples from the generated table** (`[longest_min, longest_peak, longest_date, threshold, peak_all, peak_all_date, worst_year, worst_year_ch, total_ch]`):
  - **Baldwin County, AL (`01003`):** `[53775, 1544, "2020-03-04", 50, 126286, "2020-09-16", 2020, 12930299, 15482480]` (peak during Hurricane Sally, Sep 2020)
  - **Shelby County, TN (`47157`):** `[22860, 137794, "2022-02-03", 50, 155108, "2017-05-28", 2023, 17196380, 68829999]` (`22,860` min = `15.875` days during the Feb 2022 ice storm)

---

## 4. Active Solar Fleet PV String-Closure Replay & Energy Trial (`latchscribe`)

Full public writeup and aggregate counters live in [`latchscribe/string-review/FIELD.md`](https://github.com/lestercrafton/latchscribe/blob/main/string-review/FIELD.md).

We inspected **`69` real alert records** on active solar plants that showed an automatic PV string closure in the preceding 30 days:
- `51` had no observation retained at the exact closing timestamp (hourly rows can be overwritten).
- `1` had an exact observation but no identifiable input label.
- **`17` had an exact observation and usable input label** (de-identified offline before replay).

Replaying those `17` de-identified closing observations through a Blood comparison rule (`comparison/main.blood`) agreed `17/17` with a separate decimal reference:
- **`12` passes** and **`5` holds lacking adequate closure evidence**: `3` flagged for too little irradiance, `1` where only other inputs reported, and `1` where measured voltage exceeded the upper comparison limit despite a normal supplied verdict. (Five holds do not imply five broken plants; they indicate missing evidence at closure time.)
- A timestamp-sensitivity check moved `3` additional uncertain cases to holds (`9` passes / `8` holds), pointing to the single biggest operational fix: snapshot the exact comparison inputs when writing a closure.
- In an offline follow-up workflow drill using `latchscribe` draft policies and disposable SQLite stores, discarding responses after commit and retrying produced **`10/10`** and **`16/16`** exact ID recoveries with `0` duplicate calls, and every modified request under a reused key conflicted.

**Apple M3 Max component power trial (`17` de-identified cases × `2` passes, reversed order, 2-second slots, CPU+GPU+DRAM+ANE whole-machine sampler, unsubtracted background):**

| Method | Initial Mean Power / Slot | Initial Agreement | Repeat Mean Power / Slot | Repeat Agreement |
| --- | --- | --- | --- | --- |
| Deterministic JS rule | **`1.96 W` (`3.95 J`)** | **`34/34`** | **`2.34 W` (`4.71 J`)** | **`34/34`** |
| One local 26B LLM call / case | `15.04 W` (`30.23 J`) | `26/34` | `11.86 W` (`23.84 J`) | `26/34` |

Mean measured machine power was **`87%` lower** initially (`79%–92%` by pass) and **`80.25%` lower** on repeat (`80.1%–80.4%`). All 8 model disagreements were extra holds. Note: this timed the JavaScript control rule (not the Blood binary) against a hypothetical per-reading model call; the monitoring portal already uses code for this step, so this is a design benchmark rather than a live electricity-savings claim.

---

## 5. Battery Dispatch, Power-Exchange Escrow & Spare-Solar Compute Planning

Full logs live at [latchscribe.com/power/](https://latchscribe.com/power/), [latchscribe.com/notes/](https://latchscribe.com/notes/), and [`latchscribe/WORKLOG.md`](https://github.com/lestercrafton/latchscribe/blob/main/WORKLOG.md).

- **Battery dispatch replay:** Replayed all **`8` public records** in the [APFA dispatch snapshot](https://aplaceforagents.com/v1/hub/dispatch): reproduced all `6` settled kWh totals and labels (`5` met, `1` partial) plus both low-SoC refusals. Two replay catches mattered: Record 1 referenced an older, stricter minimum-charge threshold than the later rule, and Record 4 landed on an IEEE-754 binary floating-point 6th-decimal rounding boundary.
- **Power-exchange escrow:** Checked **`9` noncash share releases** across contracts `32–35` at 1 share/kWh; Contract 33's closing tolerance explained its settled status while leaving `0.000013` share in escrow.
- **Compute checkpoint replay:** Reproduced **`21/21` checkpoints** and the final output of a published Dec 18 compute run, rejecting altered checkpoints and outputs.
- **Spare-solar scheduling (`blood-planner`):** Compiled both natively and to `wasm32-wasip1` (`fd_read`, `fd_write`, `proc_exit` only); agreed with an independent enumerator across **`405` fixed scenarios and `10,000` generated jobs**. On the public fixed fixture, shifting a 20-minute `400 Wh` job by 50 minutes (`06:30 → 07:20 UTC`) cut modeled battery draw from `400 Wh` to `0 Wh`. (Comparison-only; live site controllers remain authoritative.)
- **Booking recovery under lost replies (`latchscribe`):** With `apfa-adapter.mjs` against real SQLite booking/cancellation logic (`100,000` seeded cases, `160,000` acceptance attempts, seed `1225`): direct submission passed `20,000/100,000`, keyed receipt cache passed `70,000/100,000`, and both Python- and Blood-guarded paths passed **`100,000/100,000`** with `160,000/160,000` replay parity. Separate `SIGKILL` mid-commit tests (`restart-check.mjs`) recovered ID `1` with zero duplicate bookings or debits.

---

## 6. Six Additional Worker & Back-Office Guardrail Integrations

All except [`itc-pwa-guide`](https://github.com/ovanova-solar/itc-pwa-guide) live in private Ovanova repositories and share the same `wasi-runner.js` / `fd_read, fd_write, proc_exit`-only sandbox:

| Internal System | Engines Integrated | Role | Verified Test Signal |
| --- | --- | --- | --- |
| **Office obligation ledger** | `blood-scrub.wasm` | Secondary Class-S guard stripping SSNs, cards, credentials, and invisible Unicode before text reaches ledger notes or assist payloads | `12/12` Vitest Worker checks |
| **OvaSign e-signature Worker** | `blood-scrub.wasm` (`CompiledWasm`) | Scrubs non-binding archive search snippets and logs without touching signed PDFs, W-9 records, signing links, or append-only audit hashes | `node --test` unit suite passing |
| **Voice-note booking Worker** | `blood-scrub.wasm` | Runs between Workers AI Whisper transcription and Llama summarization; redacts pasted secrets/SSNs/cards, strips zero-width/BiDi scalars, appends defensive system note on `INJ_*` without dropping benign bookings | `181/181` Vitest Workers-pool tests |
| **Scribe meeting recorder** | `blood-scrub` (native + WASM fallback) + `latchscribe`-style SQLite gate | Sanitizes meeting recaps in `email/render.py` before guest emails; deduplicates draft approvals by task ID with offline replay export | `2/2` guard integration checks |
| **Distributed B300 compute MCP & NERD Worker** | `blood-mcp-http.wasm`, `blood-cassette.wasm`, `blood-scrub.wasm`, `blood-planner.wasm`, `blood-outages` | Strict RFC 8259 / `\uXXXX` duplicate-key guard (`CWE-436`) in `mcp.mjs`, trace replay gate, shadow spare-power planner, and `GET /api/county-outages?fips=...` | `65/65` compute suite + `885/885` NERD tests |
| **IRS clean-energy PWA compliance MCP** ([`itc-pwa-guide`](https://github.com/ovanova-solar/itc-pwa-guide) + companion worker PR) | `blood-mcp-http.wasm`, `blood-scrub.wasm`, `blood-cassette.wasm` | CI validates `server.json` & `marketplace.json` under strict RFC 8259 / Draft 2020-12; strips Unicode smuggling on upstream SAM.gov / eCFR / Apprenticeship TN text without altering statutory citations or wage rates | GitHub Actions `blood-mcp-check.yml` |

---

## Compiler, Stdlib & WASI Notes for Blood Maintainers (`0.0.21` → `0.0.25` → `0.0.26`)

**What worked well:**
- **Linear type-state pipelines + `caps: []`:** Modeling `UncheckedCall` → `AuthzPermit` → `AuthorizedCall` → `LatchPermit` → `EvaluatedCall` (`blood-gateway`), `UntrustedPayload` → `ScrubbedPayload` (`blood-scrub`), `BudgetTicket` (`blood-meter`), and `CassetteSlot` (`blood-cassette`) turned skipped/duplicated guard steps into compile errors (`32+` negative compiler fixtures across the suite).
- **Single-source portability:** Pure-Blood cores compiled cleanly across native CLI, `wasm32-wasip1` in Node.js, Cloudflare Workers `CompiledWasm`, and browser pages with zero npm dependencies. In community CI checks (`monikalnbo/awesome-blood`), all six companion tools (`blood-cassette`, `blood-mcp-http`, `blood-meter`, `blood-preflight`, `blood-route`, `blood-scrub`) also passed `blood 0.0.26` `blood check` subdirectory probes.
- **Byte-scanning speed & small RSS:** Zero-copy `std.json.Cursor` and SIMD `std.bytes.find_*` primitives delivered sub-millisecond median decision latencies and `2.34 MB` RSS in `--session` sidecar mode (`blood-meter`).

**Sharp edges hit along the way:**
1. **`std.json.decode_bytes<T>` ignores unknown fields:** It rejects duplicate keys and `NaN`/`Infinity`, so strict MCP/JSON schemas needed a single-pass `std.json.Cursor` pre-pass (which also closed `smuggled_path` bypasses).
2. **`std.json.Cursor.opt_field("const")` treated explicit `"const": null` as absent:** Scanning `next_field()` directly resolved it (`55/56` → `56/56`, reaching `1,262/1,262` official Draft 2020-12 core compliance in `blood-meter` and `blood-mcp-http`).
3. **`Cursor.as_str` silently replaces lone UTF-16 surrogates with `U+FFFD`:** Strict RFC 7493 rejection required a SIMD-guarded raw-byte surrogate scan beforehand.
4. **Loop/literal ergonomics on `0.0.21`:** Rewrote triangular pair loops (`for i in 0..n { for j in (i+1)..n }`, `#4872`) as explicit `while` loops, escaped `$` as `$$` in JSON Schema keywords (`"$$ref"`, `"$$defs"`), and used `std.tape.fresh(seed)` inside tests for `--release` parity with `--engine vm`.
5. **Host boundary lesson (`blood-gateway v0.1.0`):** Pure Blood guards only protect calls that the host binds to a tracked ID and durable atomic state. The id-less `tools/call` notification gap in `proxy-stdio.mjs` (and an earlier timestamp-shift receipt bug in `latchscribe`) both happened in the *host glue*, not inside the Blood cores.

---

## Verify It Yourself (Zero Private Data)

### 1. Live Cloudflare Worker Blood WASM checks (no install, no auth)

```sh
# Redact synthetic secret + SSN + trailing zero-width U+200B via blood-scrub.wasm
# (assembled at runtime so static secret scanners do not flag the doc snippet)
DEMO_KEY="sk-""proj-1234567890abcdefghijklmnop"
curl -sS -X POST "https://aplaceforagents.com/v1/hub/blood/scrub" \
  -H "content-type: application/json" \
  -d "{\"payload\":\"Vendor note: key ${DEMO_KEY} and SSN 123-45-6789\\u200b\"}"

# Reject a \uXXXX duplicate-key JSON smuggling attempt (CWE-436) via blood-mcp-http.wasm
curl -sS -X POST "https://aplaceforagents.com/v1/hub/blood/mcp-validate" \
  -H "content-type: application/json" \
  -d '{"kind":"json","payload_json":"{\"amount_cents\":100,\"\\u0061mount_cents\":999999}"}'
```

Expected: the first call returns `"decision": "REDACTED"` with `secret_count: 1`, `pii_count: 1`, `unicode_count: 1`; the second returns `"valid": false` with `"duplicate JSON key: amount_cents"`.

### 2. Local `blood-gateway v0.1.0` check (8 WASM engines + fictional bill-gate policy + ledger tamper)

```sh
brew tap lestercrafton/tap && brew install blood-gateway
blood-gateway doctor   # checks SHA-256 and [fd_read, fd_write, proc_exit]-only imports on all 8 engines

cat > /tmp/bill-gate-demo.json <<'EOF'
{
  "policy_id": "ovanova-bill-gate-demo",
  "default_role": "agent",
  "tenant": "demo",
  "default_deny": true,
  "blocked_tools": [],
  "allowed_domains": [],
  "allowed_roots": [],
  "budget": { "cap_micro_usd": 0, "max_calls": 0 },
  "scrub": { "block_on_inbound_secret": false },
  "tools": [
    { "tool": "check_bill", "action": "allow", "allowed_roles": ["agent"] },
    { "tool": "release_bill", "action": "allow", "allowed_roles": ["agent"] },
    { "tool": "list_released", "action": "allow", "allowed_roles": ["agent"] }
  ]
}
EOF

# Denied (exit 1, GATE_DEFAULT_DENY)
blood-gateway eval --policy /tmp/bill-gate-demo.json --role agent --tool raw_shell --args '{"cmd":"ls"}'

# Allowed (exit 0, fictional demo supplier "Valley Electric Supply")
blood-gateway eval --policy /tmp/bill-gate-demo.json --role agent --tool check_bill \
  --args '{"supplier":"Valley Electric Supply","bill":"new-04.jpg","box":"TOTAL DUE"}'

# Verify a hash-chained ledger and confirm a 1-word "deny" -> "allow" edit fails (exit 1)
blood-gateway proxy --policy /tmp/bill-gate-demo.json --role agent \
  --state /tmp/bg-state.json --ledger /tmp/bg-ledger.jsonl -- node -e '
const rl = require("readline").createInterface({input: process.stdin});
rl.on("line", l => {
  const m = JSON.parse(l);
  if (m.method === "initialize") process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:{protocolVersion:"2025-06-18",capabilities:{tools:{}},serverInfo:{name:"demo",version:"1"}}})+"\n");
  else if (m.method === "tools/call") process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:{content:[{type:"text",text:"{\"answer\":\"YES\"}"}]}})+"\n");
});
' <<'EOF' > /tmp/bg-out.jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"raw_shell","arguments":{"cmd":"ls"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_bill","arguments":{"supplier":"Valley Electric Supply","bill":"new-04.jpg","box":"TOTAL DUE"}}}
EOF
blood-gateway verify-ledger /tmp/bg-ledger.jsonl
sed 's/"decision":"deny"/"decision":"allow"/' /tmp/bg-ledger.jsonl > /tmp/bg-tampered.jsonl
blood-gateway verify-ledger /tmp/bg-tampered.jsonl   # expects receipt_sha256_mismatch at seq 1 (exit 1)
```

### 3. Recompute the M3 Max solar string-closure power counters & run the retry harness

```sh
git clone https://github.com/lestercrafton/latchscribe.git
cd latchscribe
python3 -IB string-review/power/verify.py
python3 -IB string-review/power/verify.py repeat.json
node bench/check.mjs keyed 1000 1225 /tmp/keys.json    # exits 2 (flags 3 categories)
node bench/check.mjs python 1000 1225 /tmp/guarded.json # exits 0
```

### 4. Recompute the exhaustive 186,624-case bill-arithmetic cross-check (`blood-route`)

```sh
git clone https://github.com/lestercrafton/blood-route.git
cd blood-route
python3 -IB money/exhaustive.py
```

---

## 7. `blood-sizer`: Deterministic GPU Sizing & 3-Generation Benchmarks (Joined `blood-gateway v0.2.0`)

On December 30, 2026, the live GPU-rental estimator on [aplaceforagents.com](https://aplaceforagents.com/tools/blood) asked an LLM to size a job that needed about `2` GPUs and got back `18` GPUs and `$12,096`. We pulled all integer ceiling math, VRAM fitting, deadline checks, and marketplace offer selection into [`blood-sizer`](https://github.com/lestercrafton/blood-sizer) (exposed live at `POST /v1/hub/blood/size`, MCP `blood_size`, and now bundled as the **9th zero-capability WASM engine** inside `blood-gateway v0.2.0` via `blood-gateway size` and MCP `gateway_size`).

**Three-generation progression (`linux-x64`, Node `v22.23.5`, `120` deterministic vectors, `2,000` calls × `3` trials median):**

| Metric | `v0.1.0` (Baseline, `0.0.21`) | `v0.2.0` (Pass 1, `0.0.25`) | `v0.3.0` (Pass 2, `0.0.25`) |
| --- | ---: | ---: | ---: |
| 120-vector conformance | `76 / 120` (`63.3%`) | `120 / 120` (`100%`) | **`120 / 120` (`100%`)** |
| Discrete-ceiling trap (`73` GPU-h / `24h`, `120 GB`) | `4` GPUs (`9.12M`, +21.6%) | `5` GPUs (`7.50M`) | **`5` GPUs (`7.50M`)** |
| Unit / Negative compiler tests | `5/5` / none | `16/16` / `4/4` | **`22/22` / `4/4`** |
| `.wasm` size (`[fd_read, fd_write, proc_exit]` only) | `105.90 KiB` | `162.34 KiB` | **`147.48 KiB`** |
| Isolated WASI (8 / 64 offers) | `4,013.5` / `4,031.5 calls/s` | `3,771.0` / `2,834.0 calls/s` | **`4,285.6` / `3,749.9 calls/s`** |
| Isolated WASI p50 (8 / 64 offers) | `0.060` / `0.070 ms` | `0.077` / `0.154 ms` | **`0.069` / `0.101 ms`** |
| Batched JSONL WASI (8 / 64 offers, 1k lines) | 1 line only | `42,680.8` / `7,861.4 lines/s` | **`132,393.6` / `23,222.2 lines/s`** |
| Native CLI (8 / 64 offers, 1k lines) | 1 line only | `40,310.4` / `9,625.0 lines/s` | **`75,421.6` / `17,625.4 lines/s`** |
| Peak RSS | `58.62 MB` | `92.46 MB` | **`73.18 MB`** |

- **What Pass 1 (`v0.2.0`) fixed:** Added compile-time linear `ValidatedWorkload`, true batch-completion cost ranking `(total_cost_millicents, hourly_cost_millicents, gpus, -vram_gb)` (eliminating a `+21.6%` discrete-ceiling overpayment trap), `incomplete_batch_spec` validation, additive `wall_hours` / `fleet_gpus` / `utilization_bps` telemetry, strict RFC 8259 / 7493 JSON validation, and multi-line JSONL streaming (`MAX_OFFERS = 256`).
- **What Pass 2 (`v0.3.0`) optimized:** Replaced `Vec<str>` + `decode_bytes` + `Vec<OfferSpec>` + `std.json.encode` with a single-pass `std.json.Cursor` parser (`u32` seen-key bitmasks), zero-alloc inline `OfferFold` streaming, direct `Bytes` JSON serialization (`push_u64`), and a `4096`B stdin buffer (`3.10x` batched JSONL throughput, `+32.3%` isolated 64-offer throughput, `-20.9%` RSS).
- **Linear-ownership catch on Blood `0.0.25`:** Moving `ValidatedWorkload` across `offers_cur.next_elem()?` triggered `[access] rejected linear_not_consumed` because `?` can early-return `std.json.Bad`; unpacking into validated scalars on entry to `.Ready(w)` closed every exit path.
- **`blood-gateway v0.2.0` fix:** The `v0.1.0` `runtime/proxy-stdio.mjs` id-less `tools/call` notification gap noted in Section 1 is **fixed in `v0.2.0`**: id-less `tools/call` frames now write a hash-chained `deny` (`missing_jsonrpc_id`) receipt and are never forwarded to the upstream child.

---

## Companion Public Links

- **Gateway & suite:** [`blood-gateway`](https://github.com/lestercrafton/blood-gateway) · [`blood-sizer`](https://github.com/lestercrafton/blood-sizer) · [`blood-scrub`](https://github.com/lestercrafton/blood-scrub) · [`blood-mcp-http`](https://github.com/lestercrafton/blood-mcp-http) · [`blood-meter`](https://github.com/lestercrafton/blood-meter) · [`blood-cassette`](https://github.com/lestercrafton/blood-cassette) · [`blood-preflight`](https://github.com/lestercrafton/blood-preflight) · [`blood-route`](https://github.com/lestercrafton/blood-route) · [`latchscribe`](https://github.com/lestercrafton/latchscribe)
- **Live read-only endpoints:** [aplaceforagents.com/tools/blood/field-report](https://aplaceforagents.com/tools/blood/field-report) · [aplaceforagents.com/v1/hub/blood/field-report](https://aplaceforagents.com/v1/hub/blood/field-report) · [aplaceforagents.com/tools/blood](https://aplaceforagents.com/tools/blood) · [aplaceforagents.com/outages](https://aplaceforagents.com/outages) · [aplaceforagents.com/power](https://aplaceforagents.com/power) · [latchscribe.com/power/](https://latchscribe.com/power/) · [latchscribe.com/notes/](https://latchscribe.com/notes/) · [latchscribe.com/benchmark/](https://latchscribe.com/benchmark/) · `https://latchscribe.com/mcp` (POST)
- **Public Ovanova repo:** [`ovanova-solar/itc-pwa-guide`](https://github.com/ovanova-solar/itc-pwa-guide)

## 8. Community Feedback & Red-Team Hardening (`v0.3.0` / Suite `v0.5.0`)

Following community issues and a suite-wide red-team audit:

- **`blood-meter v0.5.0` & `blood-mcp-http v0.5.0`**: Added linear-time Thompson-NFA lookahead assertions (`(?=...)` / `(?!...)`, `MAX_LOOKAROUNDS = 32`) with accurate fail-closed diagnostics for unsupported `(?...)` constructs, plus opt-in Draft 2020-12 format assertions (`uuid`, `date-time`, `date`, `time`, `ipv4`, `ipv6`, `email`, `hostname`, `uri`, `uri-reference`, `json-pointer`, `regex`) via `$vocabulary` or `assert_formats: true` (`1,262/1,262` core cases preserved).
- **`blood-preflight v0.5.0`**: Added Blood `0.0.26`/`0.0.28` compatibility rules (`COMPAT_026_SHORTHAND_CONST_PATTERN`, `COMPAT_026_BYTES_WRITER_REMOVED`, `COMPAT_028_OPENSSL_PKG_REMOVED`) and version-aware `COMPAT_OLD_TOOLCHAIN_PIN` with `0` `COMPAT_02x` false positives across `58` `.blood` files.
- **`blood-gateway v0.3.0`**: Hardened stdio raw JSON-RPC validation prior to `JSON.parse`, rejected batch arrays and malformed/id-less `tools/call`, enforced authoritative RBAC role resolution, added HTTP upstream error receipts and `text/event-stream` SSE scrubbing, hardened SSRF/path/shell/SQL/amount-cap rules, added `gateway_validate_schema` (8 MCP tools total), and shipped `Dockerfile` + `glama.json` + `CHANGELOG.md`.
- **Blood `0.0.28` Forward-Compatibility**: All 8 pure-Blood repositories passed `blood check` and `core` tests on `blood 0.0.28` (`BLOOD_TOOLCHAIN=local`).
