# Etherscan Resilience Layer + Non-Blocking History Annotation

**Date:** 2026-05-25
**Branch:** java
**Status:** Approved — proceeding to plan & implement

## Problem

The extension fetches contract ABIs from Etherscan with **no rate limiting**. A new
"history annotation" feature (labeling Proxy/HTTP history rows with the decoded
function name) will fan out many ABI lookups — especially for multicalls, where a
single request resolves N inner-contract ABIs. Etherscan's free tier allows only
**5 calls/sec** (shared across all chains for a v2 key), so unthrottled annotation
would hit the limit constantly.

Today every lookup failure also collapses to `null`, so a missing API key, a
rate-limit response, and a genuinely unverified contract all look identical to the
user ("ABI not found"). There is no way to tell *why* a decode failed.

## Goals

1. **Throttle** all Etherscan calls to ≤5/sec, globally.
2. **Retry** briefly when rate-limited, then fail gracefully.
3. **Surface the real reason** for lookup failures (missing key / rate-limited /
   not verified) in the decoded output *and* the Burp log.
4. **Annotate history rows** with decoded function names, without ever blocking
   live traffic — for multicalls, show the **inner** calls, not the wrapper.

## Key facts (verified)

- Etherscan free tier: **5 calls/second**, shared across chains for a v2 key
  (docs.etherscan.io/resources/rate-limits). The ~100k/day cap is **out of scope**
  (mitigated by the persistent ABI cache).
- `montoya-api 2026.4`: `Annotations` is **mutable** (`setNotes`, `setHighlightColor`)
  and `HttpHandler` sees traffic from all tools. This mutability is what makes
  background re-labeling possible.
- One ABI lookup today can be up to 3 HTTP calls: `/v2/chainlist` probe (statically
  cached), `getabi` v2, then a legacy-explorer fallback.
- A fresh `AbiProvider`/`EtherscanAbiProvider` is created per request, so the rate
  limiter must be **static/process-wide**.
- `Web3RequestContextDecoder` already resolves chain id via a per-URL-cached
  `eth_chainId` probe and builds per-chain decoders with cache-first ABI lookup.
  Annotation reuses this rather than reinventing it.

## Decisions

| Item | Decision |
|------|----------|
| Rate limit | 5/sec global (tunable constant) |
| Retry policy | Few quick retries: ≤2 retries, ~1s fixed wait, then report `RATE_LIMITED` |
| Error surfacing | In decoded output (`abiLookupNote`) **and** Burp log |
| Annotation execution | Non-blocking background-warm |
| Multicall note | List **inner leaf** functions (e.g. `transfer, approve`), never the `aggregate3` wrapper |
| Annotation toggle | Checkbox in Web3 tab, **default ON** |
| Highlight color | **Yellow** for `eth_sendRawTransaction` rows only; `eth_call` rows = notes, no color |

## Components

### 1. `EtherscanRateLimiter` (new, process-wide singleton)
Thread-safe global gate enforcing ≤5 calls/sec (min-interval / token bucket, ~one
permit per 200 ms). Blocking `acquire()`. Scoped to **Etherscan-family hosts** only
(`api.etherscan.io` v2 + configured legacy explorer hosts). The `eth_chainId` and
`eth_getStorageAt` probes hit the target RPC, not Etherscan, and stay outside it.
Limit is a tunable constant (default 5).

### 2. `EtherscanAbiProvider` (modified)
- Route every Etherscan HTTP call through `EtherscanRateLimiter.acquire()`.
- **Rate-limit detection:** HTTP 429, or `200` + `status:"0"` + result/message
  matching `"rate limit"` / `"Max calls per sec"` / `"Max rate limit reached"`.
  On hit → ≤2 retries with ~1s wait, then `RATE_LIMITED`.
- **Missing-key short-circuit:** the v2 path requires a key; if the resolved key is
  blank, return `MISSING_API_KEY` **without** spending a call.
- Return a small result object `EtherscanLookupResult { Status status; String abi;
  String message }` instead of bare `String`/`null`.
  `Status ∈ {FOUND, NOT_VERIFIED, MISSING_API_KEY, RATE_LIMITED, UNSUPPORTED_CHAIN,
  HTTP_ERROR, ERROR}`.

### 3. `AbiProvider` (modified)
Propagate the reason via `getLastLookupStatus()` / `getLastLookupMessage()`,
mirroring the existing `getLastAbiSource()`. Happy path still returns the ABI string
and caches it.

### 4. `Web3DataDecoder` (modified — error surfacing)
When no ABI resolves, read the status/message and:
- Add `abiLookupStatus` + human `abiLookupNote` to the decoded output map
  (e.g. *"Etherscan API key not set for chain 1 — add it under Web3 → Chains"*,
  *"Rate limited by Etherscan; try again shortly"*).
- If it then succeeds via 4byte, keep the note explaining why Etherscan was skipped.
- On total failure, the thrown exception message carries the specific reason.
- Log the reason to Burp's error/event log.

### 5. `Web3HistoryAnnotator implements HttpHandler` (new)
Registered in `Web3DecoderExtension.initialize`.
- **Filtering:** skip `toolSource == EXTENSIONS` and Etherscan/4byte hosts (no
  feedback loop, no annotating our own traffic); cheap body check for `eth_call` /
  `eth_sendRawTransaction` (incl. batch arrays) before parsing.
- **Sync phase** (`handleHttpRequestToBeSent`): reuse `Web3RequestContextDecoder`
  in a **cache-only mode** (no Etherscan fetch) to get instant function name(s).
  Set `notes`. Apply **yellow highlight only for `eth_sendRawTransaction`**. For
  uncached, set a placeholder note (`web3: 0x<selector> …`), capture the mutable
  `Annotations` ref, and enqueue a background job.
- **Background worker:** a bounded single-thread executor that does the full decode
  (Etherscan fetch via the limiter + retries), then mutates the captured
  `Annotations` (`setNotes`, and `setHighlightColor` for raw tx) to the resolved
  label. The persistent ABI cache is populated as a side effect.

#### Note formatting
- Plain call: `web3: transfer`
- Multicall: list **inner leaf** functions, never the wrapper. Inner selectors are
  readable straight from each inner `callData` even without an ABI.
  - Sync (cache-only): `web3 mc: transfer, approve, 0x1a2b3c…`
  - Background re-label: `web3 mc: transfer, approve, swap`
- Nested multicalls (depth ≤3) flatten to leaf functions, in order.
- Truncate long lists: `web3 mc: transfer, approve, swap, mint (+3 more)`.
- `mc:` marker indicates it was a multicall without naming `aggregate3`. (Drop if
  undesired — cosmetic.)

### 6. `Web3RequestContextDecoder` (modified — reuse)
Add a **cache-only decode path** (decode from cached/builtin ABI only, no network
ABI fetch) so the annotator's sync phase never blocks on Etherscan. Chain resolution
(`eth_chainId`, already URL-cached) is reused as-is. Multicall inner-call flattening
for annotation reuses `MulticallRecursiveDecoder`.

### 7. Config toggle
An **"Annotate Web3 traffic in history"** checkbox in the Web3 suite tab, persisted
in Preferences, **default ON**. The annotator no-ops when disabled.

## Risk / spike (do first)
Background-warm depended on **mutating a retained `Annotations` reference
re-rendering an already-recorded history row** in Montoya 2026.4.

> **OUTCOME (2026-05-25): the spike FAILED.** Burp snapshots a row's annotations when
> the HTTP handler returns and does not retain the returned `Annotations` object, so
> the background thread's `setNotes()` never reached the recorded row — every row
> stayed on the `web3: …` placeholder. **Resolution:** the annotator now decodes
> **synchronously** inside the handler and returns the final note via `continueWith`
> (the same synchronous path that made the placeholder appear). A per-request note
> cache plus the persistent ABI cache keep this affordable: only the first call to a
> new contract pays a network round-trip; repeats and other calls to the same
> contract resolve from cache. Tradeoff: that first call's request is briefly held
> (cache hit = instant; miss = one rate-limited Etherscan fetch). The toggle disables
> it. A future non-blocking variant could decode cache/builtin-only synchronously and
> show selectors until a background warm caches the ABI.

## Testing
JUnit 5 + Mockito:
- Rate limiter: enforces ≤5/sec; `acquire()` blocks correctly.
- Rate-limit detection + backoff exhaustion → `RATE_LIMITED`.
- Missing-key short-circuit: no HTTP call made when key blank.
- Status → `abiLookupNote` propagation through `AbiProvider` → `Web3DataDecoder`.
- Annotator filtering (skips own/non-web3 traffic) and note formatting with a mocked
  decoder, including multicall inner-call flattening and truncation.

## Out of scope
- Etherscan ~100k/day cap handling (mitigated by cache).
- Risk-based highlighting / security auditing of decoded calls (a separate future
  direction).
- Re-signing edited `eth_sendRawTransaction` (remains read-only).
