# Features

A catalogue of what Web3 Decoder does, with pointers to where each capability is
implemented. For how they fit together see [ARCHITECTURE.md](ARCHITECTURE.md).

## Feature map

```mermaid
mindmap
  root((Web3 Decoder))
    Burp integration
      Web3 Request tab
      Web3 Response tab
      Web3 suite tab
    Decoding
      eth_call calldata
      JSON-RPC results
      Single + batch
      Multicall recursion
    ABI resolution
      Local cache
      Bundled ABIs
      Etherscan v2 + legacy
      Passive detection
      4byte fallback
    Proxy awareness
      ERC1967
      ZeppelinOS legacy
    Editing
      Re-encode args
      Standalone codec
    Management UI
      Chains + API keys
      Cached ABIs
      Detected ABIs
      ABI editor
```

## 1. Burp integration

Three surfaces are added to Burp:

- **Web3 Request** editor tab — decoded view of JSON-RPC `eth_call` calldata, editable.
- **Web3 Response** editor tab — decoded view of the matching JSON-RPC `result`.
- **Web3** suite tab — a dashboard for chains, API keys, cached ABIs, and a standalone
  calldata codec.

*Implemented in:* `Web3DecoderExtension`, `Web3EditorTabProvider`, `Web3RequestEditor`,
`Web3ResponseEditor`, `ui/MainChainsPanel`.

The editor tabs only enable themselves for relevant traffic: the request tab requires a
JSON-RPC method; the response tab requires a decodable `eth_call` request **and** a
`result` in the response (`isEnabledFor` in each editor).

## 2. JSON-RPC request decoding

- Decodes `eth_call` `params[0].data` into a `function` signature plus typed `args`,
  resolving the target from `params[0].to`.
- Handles **single** JSON-RPC objects and **batch** arrays in one pass.
- Each batch entry reports a `status` — `decoded`, `skipped`, or `error` — with a
  `reason` when it isn't decoded (e.g. *"Method is not eth_call."*).
- Output includes the resolved `decodeSource` (`cache` / `builtin` / `etherscan` /
  `detected` / `4byte`) and proxy metadata when applicable.

*Implemented in:* `Web3RequestContextDecoder.decodeAndStore`, `Web3DataDecoder.decodeInput`,
`ABIInputDecoder.decodeInput`.

### Supported Solidity types

`ABIInputDecoder` maps the full common type surface to web3j types:

- `address`, `bool`, `string`
- `uint8…uint256`, `int8…int256` (8/16/32/64/128/256), with bare `uint`/`int` → 256
- `bytes`, and fixed `bytes1…bytes32`
- dynamic (`T[]`) and fixed (`T[n]`) arrays, including arrays of tuples
- nested **structs/tuples** (static and dynamic), rendered as ordered, named maps when
  component names are present (positional lists otherwise)

## 3. JSON-RPC response decoding

- Decodes the `result` for a previously decoded `eth_call`, using the function/ABI
  recovered from the request via `RequestContextStore`.
- Supports single and batch responses, matching entries to their request by JSON-RPC
  `id` first, then by positional index, then a legacy single-entry fallback.
- **Self-sufficient after one send:** if the Web3 Request tab was never opened, the
  response editor decodes the request on demand (off the EDT) to rebuild the context.

*Implemented in:* `Web3ResponseEditor.decodeResponseAsync` / `decodeBatchResponse` /
`resolveContextWithKey`, `ABIInputDecoder.decodeOutput`.

## 4. Re-encoding & edit workflow

- Edit the decoded `args` in the Web3 Request tab and, on send, the extension
  re-encodes them into valid calldata and writes it back to `params[0].data`.
- Works for single requests and per-entry across batches (only `decoded` entries are
  re-encoded).
- The **standalone Calldata Codec** (Web3 suite tab) decodes and re-encodes calldata
  outside of request history, given a chain id + contract address.

*Implemented in:* `Web3RequestEditor.getRequest` → `applySingleEdit` / `applyBatchEdits`,
`ABIInputDecoder.encodeInput`, `ui/CalldataCodecPanel`.

## 5. ABI resolution & caching

Resolution priority (see the flowchart in [ARCHITECTURE.md](ARCHITECTURE.md#3-abi-resolution-priority)):

1. **Local cache** (`CachedAbiProvider` → `CachedAbis`).
2. **Bundled ABIs** (`BuiltinAbiProvider`) — e.g. Multicall3 at its canonical
   cross-chain address.
3. **Block explorer** (`EtherscanAbiProvider`) — Etherscan **v2** multichain endpoint
   (`api.etherscan.io/v2/api?chainid=…`), falling back to the chain's legacy `/api`
   host when v2 doesn't support the chain. Explorer hits are cached automatically.
4. **Detected ABI pool** (`DetectedAbiStore` via `Web3DataDecoder`) — see §6.
5. **4byte fallback** — see §7.

Steps 1–3 are chain-scoped; steps 4–5 are chain-agnostic. When `eth_chainId` can't be
determined, `Web3RequestContextDecoder` builds a decoder with no `AbiProvider` and goes
straight to steps 4–5 rather than refusing to decode.

The source that produced an ABI is tracked and surfaced as `decodeSource`.

*Implemented in:* `abi/AbiProvider` and its `IAbiProvider` implementations.

## 6. Passive ABI detection

A Burp **PassiveScanCheck** (`AbiDetectionScanCheck`, registered as
`ScanCheckType.PER_REQUEST`) inspects every audited HTTP response body and extracts
embedded Solidity ABIs. The pipeline has four stages, each unit-tested in isolation:

1. **Token scan** — fixed-needle search for `stateMutability:"` / `internalType:"` (plus
   the strict-JSON `"stateMutability":"` / `"internalType":"` shapes) returns candidate
   offsets. No regex, O(N) per body.
2. **Boundary extraction** — string-aware, depth-tracking walk left from each hit to the
   **outermost** enclosing `[{...}]` array. Walks past inner sub-arrays
   (`inputs:[{...}]`, `components:[{...}]`) using bracket-depth so we don't lock onto
   them by accident.
3. **Normalization** — Jackson lenient parse (`ALLOW_UNQUOTED_FIELD_NAMES`,
   `ALLOW_SINGLE_QUOTES`, `ALLOW_TRAILING_COMMA`) with a preprocess pass that translates
   minified `!0` / `!1` to JSON `true` / `false`. Re-serialises with sorted keys so two
   logically-equal ABIs produce byte-identical canonical strings.
4. **Validation** — array of objects, every entry has a `type` from the closed vocabulary
   (`function|constructor|event|fallback|receive|error`), and for `function` entries the
   4-byte selector is computed via `AbiSelectorBuilder`. The canonical JSON's SHA-256
   becomes the **fingerprint** used for dedup.

Validated ABIs are persisted in **`DetectedAbiStore`** (under `extensionData()`, so the
pool is **project-scoped** like `CachedAbis`). The store keeps an in-memory
`selector → fingerprint` index for O(1) decode-time lookups, enforces a 1024-entry
capacity cap with FIFO eviction, and exposes `snapshot()` / `remove(fingerprint)` for the
UI to read and edit.

When a response introduces at least one previously-unknown ABI, an informational
**audit issue** is raised — `"Solidity contract ABI detected"` — whose detail lists every
function with its canonical signature and 4-byte selector, plus the events and errors:

```
ABI 1 — 24 functions, 7 events, 3 errors
  Fingerprint: a1b2c3d4e5f6…
  Functions
    balanceOf(address)            → 0x70a08231
    transfer(address,uint256)     → 0xa9059cbb
    ...
```

The decoder consults the pool **after** the chain-scoped providers (cache → builtin →
etherscan) and **before** the 4byte fallback. Hits are tagged `decodeSource: "detected"`.

*Implemented in:* `detection/AbiDetectionScanCheck`, `detection/AbiDetectionPipeline`,
`detection/AbiTokenScanner`, `detection/AbiBoundaryExtractor`, `detection/AbiNormalizer`,
`detection/AbiValidator`, `detection/DetectedAbiStore`, `detection/AbiSelectorBuilder`.

## 7. 4byte fallback decoding

When no ABI can be found, the selector is looked up against
`api.4byte.sourcify.dev`. Candidate signatures are ordered with
verified-contract matches first, a **synthetic ABI** is generated from each candidate
(including nested tuple parsing), and decode/re-encode proceed against it.

*Implemented in:* `abi/FourByteSignatureProvider`, `Web3DataDecoder.decodeWithFourByte`.

## 8. Proxy-aware decoding

For delegating proxies, the extension reads the implementation address from a known
storage slot via `eth_getStorageAt` and decodes against the **implementation's** ABI
(falling back to an ABI cached under the proxy address if the implementation's is
unavailable). Results are cached per `rpcUrl|address`.

Supported detectors:

- **ERC-1967** implementation slot (`0x360894…bbc`).
- **Legacy ZeppelinOS / OpenZeppelin** `UpgradeabilityProxy` slot (`0x7050c9…8c3`).

Decoded output is annotated with `isProxy`, `proxyTarget`, `implementationAddress`, and
`decodedUsing`.

*Implemented in:* `proxies/ProxyDetector`, `ERC1967ProxyDetector`,
`ZeppelinOSProxyDetector`; consumed by `Web3DataDecoder`.

## 9. Multicall recursive decoding

Recognizes the six common Multicall3 aggregate variants and recursively decodes the
inner calls they bundle:

`aggregate`, `tryAggregate`, `aggregate3`, `aggregate3Value`, `blockAndAggregate`,
`tryBlockAndAggregate`.

- Each nested call is decoded to its own function/args, with per-node `status`, a
  `depth` field, and `allowFailure`/`value` where the variant carries them.
- Recursion is **depth-limited** (max depth 3) to bound runaway nesting.
- On the response side, each inner `returnData` is decoded against the per-call context
  stored during request decoding — including nested multicalls — so aggregated results
  are fully expanded.

*Implemented in:* `decoder/MulticallRecursiveDecoder`,
`Web3ResponseEditor.enrichMulticallReturnData`.

## 10. Chain & explorer management UI

- Add / edit / remove chain definitions (chain id, name, explorer host).
- Per-chain explorer API key, plus a **shared Etherscan-family key** used when a chain
  has no explicit key (color-coded status: Set / Overridden / Not Set / N/A).
- Default chains load from `chains.json` and customizations persist in Burp Preferences.
- **Deprecated chain migration:** persisted legacy ids are remapped to current ones
  (e.g. Ropsten/Rinkeby/Goerli/Kovan `3/4/5/42 → 11155111` Sepolia; `17000 → 560048`).

*Implemented in:* `ui/ChainsListPanel`, `persistence/ExtensionConfig`,
`persistence/ChainInfo`.

## 11. Cached & Detected ABI management UI

The bottom-left slot of the **Web3** suite tab is split into two side-by-side lists.

**Cached ABIs** (left):

- Add a cached ABI manually (paste JSON, validated) or fetch it from the configured
  explorer (async, off-EDT).
- Remove cached entries.
- Open a cached ABI in the editor, validate it, and save updates back to the cache.

**Detected ABIs** (right):

- Every entry the passive scanner has accumulated, with a short fingerprint, function
  count, and the URL the ABI was first seen at.
- Click a row to view the ABI JSON read-only in the shared ABI editor. The editor header
  reads `Detected ABI: <short-fingerprint> (from <first-seen-url>)` and the Save button
  stays disabled — detected ABIs aren't tied to a chain+address pair.
- Remove unwanted entries from the pool (e.g. obvious false positives).

*Implemented in:* `ui/CachedAbisListPanel`, `ui/DetectedAbisListPanel`,
`ui/AbiEditorPanel` (`setAbi` / `setDetectedAbi`), `persistence/CachedAbis`,
`detection/DetectedAbiStore`.

## 12. Standalone Calldata Codec panel

- Decode calldata given chain id + contract address context.
- Optional RPC URL enables proxy-aware decoding in the standalone tool.
- Renders nested multicall decode details, and re-encodes edited JSON back to calldata.

*Implemented in:* `ui/CalldataCodecPanel`.

## 13. Raw transaction decoding (`eth_sendRawTransaction`)

Decodes the single signed-transaction hex carried in `eth_sendRawTransaction`
`params[0]`. The Web3 Request tab shows a `transaction` envelope — `txType`
(legacy / eip1559 / eip2930 / eip4844 / eip7702), embedded `chainId`, the
EC-recovered `from` (best-effort), `to`, `nonce`, `value`, and the type-appropriate
gas fields — alongside the decoded inner `function` and `args`, which run through the
same ABI pipeline as `eth_call` (proxy detection, 4byte fallback, multicall recursion).

- The chain id **embedded in the signed transaction** is authoritative and is used to
  pick the ABI source, so decoding works in Repeater without an `eth_chainId` probe.
  Only pre-EIP-155 legacy transactions (which carry no chain id) fall back to the probe.
- Contract-creation (`to` absent) and plain value transfers (no calldata) render the
  envelope only.
- Read-only: a signed transaction is not re-encoded on send (re-signing is future work).
- Single and batch requests are supported, mixed freely with `eth_call` entries.

*Implemented in:* `decoder/RawTransactionDecoder`,
`Web3RequestContextDecoder.decodeRawTransactionInto`, `Web3RequestEditor`.
