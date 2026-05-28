# Design: Passive ABI detection from web app responses

**Date:** 2026-05-28
**Status:** Approved
**Scope:** Detect Solidity contract ABIs embedded in HTTP responses (JS bundles, JSON endpoints), surface them as Burp Scanner issues, and use them transparently as an ABI source during decode — alongside the existing `cache`/`builtin`/`etherscan`/`4byte` chain.

## Problem

Today the extension can only decode calldata when the target contract's ABI is either (a) already in the local cache, (b) shipped as a builtin, or (c) verified on Etherscan. When none of these holds, it falls back to 4byte signature guessing, which is noisy and often wrong.

Dapp frontends nearly always **embed the ABIs of every contract they interact with** directly in their JS bundles. Those ABIs are sitting in the proxy history already — we just don't look. Extracting them gives us a high-quality ABI source for the exact contracts the user is actually testing, including unverified contracts that Etherscan can't help with.

The concrete shape seen in real dapps (e.g. `thehive.sc.nccgroup.com`'s `auth.svelte.*.js`) is a **JavaScript object literal**, not JSON:

```js
const W=[{type:"constructor",inputs:[],stateMutability:"nonpayable"},
{type:"function",name:"BountyAddress",inputs:[],outputs:[{name:"",
type:"address",internalType:"contract Bounty"}],stateMutability:"view"}, …]
```

Unquoted keys, double-quoted string values, assigned to a minified identifier. A single response may contain several such ABIs (Hive's `auth.svelte` carries five). The detector must handle this form plus plain JSON, with low false positives and zero impact on decode performance.

## Goals

- Passively scan **HTTP responses** that pass through Burp's proxy, detect embedded ABIs, and parse them into the same JSON shape the rest of the pipeline expects.
- Raise a Burp Scanner **informational issue** per response that carries one or more newly discovered ABIs. Identical ABIs already seen are not reported again.
- Persist detected ABIs in a separate, address-less pool keyed by a content fingerprint, with each function's 4-byte selector indexed for fast lookup.
- During decode, when the existing `cache → builtin → etherscan` chain returns no ABI, **try the detected pool by selector match before falling back to 4byte**. When a detected ABI is used, tag `decodeSource = "detected"`.
- Handle both JS-object-literal and strict-JSON shapes. Truffle/Hardhat artifact wrappers (`{abi: [...], bytecode: ...}`) are explicitly **out of scope** — Truffle is rarely used in modern dapps; if a real example surfaces we add it in a follow-up.

## Non-goals

- Binding a detected ABI to a specific contract address automatically. Address ↔ ABI is left as a manual association the user can perform later from the Web3 tab if desired (out of scope for v1 — selector matching is enough to make decoding work).
- Ethers.js human-readable string fragments (`"function transfer(address,uint256)"`). Different parsing problem; deferred.
- Detection inside encoded/compressed bodies the Burp proxy didn't already decompress. We use the body Burp gives us.
- Editing or re-uploading detected ABIs. They live in the detected pool; the user can copy one into the regular cache via the existing manual-add flow if they want a permanent address binding.
- Active scanning (sending probe traffic). Strictly passive.

## Approach

Four small, decoupled units:

1. **`AbiTokenScanner`** — finds candidate ABI start positions in a response body via fixed needle strings (`stateMutability:"`, `internalType:"`, `"stateMutability":"`, `"internalType":"`). No regex; no parsing. Returns byte offsets.
2. **`AbiBoundaryExtractor`** — given a hit offset, walks left to the enclosing `[{` and right via string-aware bracket balancing to the matching `]`. Returns the candidate substring or fails fast.
3. **`AbiNormalizer`** — converts a JS-object-literal slice into strict JSON by quoting bare keys via a small state-machine (string-aware, escape-aware). Re-runs `JSONParser` on the result; success means we have a usable ABI candidate.
4. **`AbiValidator`** — confirms the parsed value is an array whose every element has a `type` from `{function, constructor, event, fallback, receive, error}` and function entries have `inputs`/`outputs` arrays. Computes a SHA-256 of the canonicalised JSON as a **content fingerprint** and a list of function selectors (`keccak256(canonicalSignature)[:4]`) using the existing `ABIInputDecoder` helpers.

These plug into two glue layers:

5. **`DetectedAbiStore`** — persists validated ABIs in a new `PersistedObject` (`"detected_ABIs"`), keyed by the content fingerprint, holding `{ json, selectors[], firstSeenUrl, firstSeenAt }`. Maintains an in-memory **selector → fingerprint** index for O(1) lookup. Loads from `PersistedObject` once at startup.
6. **`AbiDetectionScanCheck`** — Burp `ScanCheck` (passive only) registered alongside the existing `HttpHandler`. For each response: run the pipeline, store any new ABIs, raise one `AuditIssue` per response listing the fingerprints found (an issue describes a *response*, not an ABI — so a multi-ABI response yields one issue with N items in its detail). If every ABI in the response is already known, no issue is raised. Severity: information.

Decode integration:

7. In `Web3DataDecoder.decodeInput`, between the `abiProvider.getAbi(...)` returning null and the 4byte fallback, look up the 4-byte selector of the incoming calldata in `DetectedAbiStore`'s selector index. If a single ABI matches, use it and set `decodeSource = "detected"`. If multiple match (selector collisions are rare but possible) we iterate and take the first that successfully decodes via `ABIInputDecoder` — same first-success-wins pattern as the existing 4byte candidate loop. If none match, proceed to 4byte as today.

The ordering `cache → builtin → etherscan → detected → 4byte` mirrors the current chain with one insertion. (User note: we can revisit putting `detected` before `etherscan` later — that's a one-line change once the pool is populated.)

### Why this shape

- The token-search/bracket-walk approach reads each response **once**, sequentially, with no full-body regex evaluation. Cost on the hot path is bounded by `O(body length)`.
- Each unit has one job and a tight contract — testable in isolation with raw strings, no Montoya mocks needed for the first four.
- Storage is **fingerprint-keyed** so dedup is free: hash collision = exact same ABI; if a dapp serves the same ABI from twelve chunked bundles, we see it once.
- The selector index is the load-bearing piece for decode integration: it's what makes the detected pool *useful* without needing address binding.
- No coupling to the existing `CachedAbis` schema means we can change detected-ABI storage independently and the user can clear the detected pool without nuking their manually-curated cache.

## Components

```
HTTP response
     │
     ▼
AbiDetectionScanCheck (passive ScanCheck)
     │  body string
     ▼
AbiTokenScanner ── offsets ──▶ AbiBoundaryExtractor ── candidate ──▶ AbiNormalizer ── JSON ──▶ AbiValidator
                                                                                                │
                                                                                  validated ABI │
                                                                                                ▼
                                                                                    DetectedAbiStore
                                                                                     (fingerprint-keyed,
                                                                                      selector-indexed)
                                                                                                │
                                                          new ABI(s)? ────────────── yes ──▶ AuditIssue
                                                                                                │
                                                                                                ▼
                                                                                          decode time
                                                                                                │
                                       Web3DataDecoder: cache → builtin → etherscan → [detected by selector] → 4byte
```

## Data flow

**Detection (per response):**

1. `AbiDetectionScanCheck.passiveAudit(response)` extracts the body as a string. If the body is short (< 64 bytes) or content-type rules out source/JSON (binary image, font), skip.
2. `AbiTokenScanner.find(body)` returns a list of offsets where any needle matches.
3. For each offset, `AbiBoundaryExtractor.extract(body, offset)` returns either `Optional<String>` of the candidate, or empty (boundaries not found or unbalanced).
4. `AbiNormalizer.toJson(candidate)` either returns strict JSON or throws.
5. `AbiValidator.validate(json)` returns `Optional<DetectedAbi>` carrying `{fingerprint, selectors, json}`.
6. Each new fingerprint is stored. Duplicates inside the same response collapse to one entry.
7. If at least one fingerprint was new, raise one `AuditIssue` summarising what was found.

**Decode-time lookup (per `decodeInput`):**

1. Existing `abiProvider.getAbi(address)` returns null.
2. Compute selector `inputData[0..10]`.
3. `DetectedAbiStore.findBySelector(selector)` returns `List<DetectedAbi>` (usually 0 or 1).
4. If empty, fall through to 4byte unchanged.
5. If non-empty, try each in order: build an `ABIInputDecoder.decodeInput(detectedAbi.json, inputData)` — first one that decodes without throwing wins. Set `decodeSource = "detected"`.

## Error handling

- Detector failures (boundary unbalanced, JSON malformed after normalisation, validation rejected) are **silent** at INFO log level; a passive scanner that screams on malformed JS would be unusable.
- Decode-time fallback failures (selector matches but `ABIInputDecoder` throws) fall through to the next candidate, then to 4byte. The user gets the same final outcome they get today; the detected pool is purely additive.
- `DetectedAbiStore` persistence errors (Burp `PersistedObject` corruption) log to error and fall back to an empty in-memory pool — decode continues to work, no ABIs are detected until restart.
- A pool size limit (default: 1024 entries) guards against pathological response bodies that contain thousands of distinct ABI fragments. Oldest-first eviction.

## Testing

JUnit 5 + Mockito, matching the existing `Web3DataDecoderTest` / `ABIInputDecoderTest` patterns.

- **Unit:** `AbiTokenScannerTest`, `AbiBoundaryExtractorTest`, `AbiNormalizerTest`, `AbiValidatorTest` — each with hand-crafted fixtures including (a) the Hive `auth.svelte.*.js` shape (JS object literal), (b) strict JSON, (c) deliberately malformed inputs that must be rejected silently, (d) string-aware bracket-balance edge cases (a `]` inside a string).
- **Integration:** `DetectedAbiStoreTest` — round-trips via Burp `PersistedObject` (mocked), confirms fingerprint dedup, confirms selector index built from stored entries on load.
- **End-to-end:** `Web3DataDecoderTest` gains a case that mocks `abiProvider.getAbi` to return null, pre-populates the detected store with a known ABI for a known selector (e.g. ERC-20 `balanceOf`), runs `decodeInput`, asserts `decodeSource == "detected"` and the decoded args match.
- **Scanner:** `AbiDetectionScanCheckTest` — mocks a Burp response, asserts that two responses with the same ABI produce one issue total, and that a response with no ABIs produces no issue.
- **Fixture:** the `auth.svelte.sU-yz64l.js` excerpts (trimmed) live in `src/test/resources/abi-detection/`, so we can guarantee the Hive case parses end-to-end as part of CI.

## Open questions deferred to implementation

- **Detected-before-etherscan?** User flagged this as a possible reorder. Defer until the pool actually has interesting entries — trivial one-line change in `Web3DataDecoder`.
- **UI surfacing of detected pool?** Not in v1. Scanner issues are enough. A future panel could show the detected pool with selector previews, and a "promote to cache" action.
