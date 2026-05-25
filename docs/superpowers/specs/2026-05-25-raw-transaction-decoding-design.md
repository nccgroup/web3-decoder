# Design: Decode `eth_sendRawTransaction` raw transactions

**Date:** 2026-05-25
**Status:** Approved
**Scope:** Decode-only (read-only). Re-signing edited transactions is explicitly out of scope for this iteration.

## Problem

The extension decodes `eth_call` calldata into named functions and typed arguments, but
`eth_sendRawTransaction` traffic is opaque: its `params[0]` is a single RLP-encoded,
signed transaction hex string. Analysts watching wallet/dApp traffic (e.g. MetaMask →
Infura) see only the raw blob. We want to make these readable in the existing **Web3
Request** tab: show the transaction envelope (sender, target, value, gas, nonce, chain,
type) and decode the **inner** calldata into a function + arguments, reusing the existing
ABI pipeline.

This is item 1 of the README/FEATURES roadmap ("Decoding `eth_sendRawTransaction` calls
and their inner functions"). Item 2 (re-signing) remains future work.

## Goals

- Decode single and batch `eth_sendRawTransaction` requests in the Web3 Request tab.
- Surface the transaction envelope and the recovered signer address.
- Decode the inner calldata through the **existing** `Web3DataDecoder` path so ABI
  resolution, proxy detection, multicall recursion, and 4byte fallback all apply
  unchanged.
- Support legacy and typed transactions (EIP-1559 / 2930 / 4844 / 7702) as exposed by
  web3j 5.0.2's `TransactionDecoder`.

## Non-goals

- Editing args and re-signing (needs a private key) — future phase.
- Re-encoding an unsigned transaction.
- Decoding the `eth_sendRawTransaction` response (it returns a tx hash, not ABI output).

## Approach

**Extend the existing orchestrator** (`Web3RequestContextDecoder`) rather than build a
parallel path or a new editor tab. The only genuinely new logic is RLP/transaction
parsing; everything downstream (ABI resolution, proxy detection, multicall recursion,
4byte fallback, batch handling, the editor tab) is reused as-is.

Rejected alternatives:
- **Dedicated "Raw Tx" tab + own orchestrator** — duplicates the entire ABI/multicall/
  batch machinery and creates two tabs competing for the same request.
- **Rewrite raw tx into a synthetic `eth_call` upstream** — discards the envelope
  (from/value/gas/nonce) and is surprising/hacky.

## Components

### New: `decoder/RawTransactionDecoder`

A small, isolated, unit-testable helper wrapping web3j's
`org.web3j.crypto.TransactionDecoder`. Mirrors the existing focused-decoder pattern
(`MulticallRecursiveDecoder`, `ABIInputDecoder`).

**Responsibility:** turn a raw signed-transaction hex string into a clean envelope map,
plus best-effort signer recovery. It does **not** resolve ABIs or decode calldata — that
stays in the existing pipeline.

**Output map fields:**

| Field | Source | Notes |
|-------|--------|-------|
| `txType` | `RawTransaction.getType()` | `legacy` / `eip1559` / `eip2930` / `eip4844` / `eip7702` |
| `chainId` | embedded (typed tx field, or EIP-155 `v` via `SignedRawTransaction.getChainId()`) | `null` for pre-EIP-155 legacy |
| `from` | `SignedRawTransaction.getFrom()` (EC recovery) | best-effort; omitted with a `fromError`/flag note if recovery throws |
| `to` | `getTo()` | `null` for contract-creation |
| `nonce` | `getNonce()` | decimal |
| `value` | `getValue()` | wei, decimal string |
| `gasLimit` | `getGasLimit()` | decimal |
| `gasPrice` | `getGasPrice()` | legacy/2930 only |
| `maxFeePerGas`, `maxPriorityFeePerGas` | typed-tx getters via `getTransaction()` | 1559/4844/7702 |
| `data` | `getData()` | raw inner calldata hex (consumed internally, not necessarily rendered) |

`BigInteger` values render as decimal strings to avoid precision/format surprises.

### Changed: `Web3RequestContextDecoder`

- `RpcBatchItem` gains a `rawTxHex` field and an `isSendRawTransaction()` predicate.
- `buildRpcItem` recognizes `method == "eth_sendRawTransaction"` and captures
  `params[0]` (a hex **string**, not an object) into `rawTxHex`.
- `decodeAndStore`:
  - For a send item, RLP-decode the envelope via `RawTransactionDecoder`.
  - Put the envelope on the row under a `transaction` key.
  - Run the existing `decoder.decodeInput(envelope.to, envelope.data)` to populate the
    inner `function`, `args`, `decodeSource`, `proxy`, and `nestedCalls` (multicall
    recursion) — identical to the `eth_call` branch.
  - **Chain ID:** prefer the tx's embedded `chainId`; fall back to the `eth_chainId`
    probe only when the tx carries none (pre-EIP-155 legacy). The resolved chain id
    drives the `AbiProvider`/explorer selection exactly as today.
  - **Edge cases:** `to == null` (contract creation) or empty `data` (plain transfer) →
    render the envelope only, no inner function; row status stays `decoded`.

The existing status model (`decoded` / `skipped` / `error`) and per-item reasons are
reused. A send with an unparseable raw tx → `error` with the decoder message.

### Editors

- **`Web3RequestEditor`** — `isEnabledFor` already keys off the presence of any JSON-RPC
  method, so the tab lights up for sends with no change. On send, `getRequest()` must
  **not** attempt to re-encode a raw-tx entry (there is no signature to reproduce); it
  returns that entry's original bytes untouched. Single and batch edit paths skip
  raw-tx entries when writing back.
- **`Web3ResponseEditor`** — unchanged. `eth_sendRawTransaction` returns a tx hash, not
  ABI-encoded output, so the response tab does not enable for it.

## Data flow

```
eth_sendRawTransaction request
  → collectRpcItems / buildRpcItem  (captures rawTxHex)
  → RawTransactionDecoder.decode(rawTxHex)  → envelope {from,to,value,gas,nonce,chainId,type,data}
  → chainId := envelope.chainId ?? eth_chainId probe
  → Web3DataDecoder.decodeInput(envelope.to, envelope.data)   [existing pipeline]
       → AbiProvider / ProxyDetector / 4byte / MulticallRecursiveDecoder
  → row = { to, transaction:{envelope}, function, args, decodeSource, proxy?, nestedCalls? }
```

## Output shape (example — EIP-1559 Uniswap swap)

```json
{
  "to": "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",
  "transaction": {
    "txType": "eip1559",
    "chainId": 1,
    "from": "0x2105eaa660ff62b14a5e093fc348e13ab63af2e6",
    "nonce": 0,
    "value": "1000000000000000000",
    "maxFeePerGas": "60000000000",
    "maxPriorityFeePerGas": "1500000000",
    "gasLimit": "300000"
  },
  "function": "swapExactETHForTokens(uint256,address[],address,uint256)",
  "args": { "...": "..." },
  "decodeSource": "etherscan"
}
```

## Error handling

- Unparseable raw tx → row `status: error`, `reason` = decoder message; batch continues.
- Signer recovery failure → envelope still rendered; `from` omitted, a short note flags it.
- Inner ABI resolution failure → same behavior as `eth_call` today (4byte fallback, then
  an `error` row if that fails too).
- Chain id unresolved (no embedded id and probe fails) → existing
  `REASON_CHAIN_ID_UNRESOLVED` message on the row.

## Testing

New tests under `web3-decoder/src/test/java/.../decoder/`:

- `RawTransactionDecoderTest` — decode both real sample transactions (one EIP-1559
  `0x02…`, one legacy `0xf9…` from the task examples); assert `txType`, `chainId`, `to`,
  `value`, `nonce`, gas fields, and the recovered `from`. Add a contract-creation /
  empty-data case for envelope-only behavior, and a malformed-hex case for the error path.
- An end-to-end style assertion that the inner calldata decodes to
  `swapExactETHForTokens(...)` through the existing `ABIInputDecoder` (using a static
  Uniswap V2 Router ABI fixture, consistent with how existing decoder tests supply ABIs).

## Risks / notes

- web3j 5.0.2 returns `SignedRawTransaction` for signed input; `getFrom()` performs EC
  recovery and can throw `SignatureException` — caught and downgraded to best-effort.
- `getChainId()` derives chain id from EIP-155 `v` for legacy txs and is `null` for
  pre-155; typed txs carry chainId directly. The fallback to `eth_chainId` covers the
  null case.
- No new dependency: `org.web3j:core:5.0.2` already pulls in `org.web3j:crypto` which
  contains `TransactionDecoder` / `RawTransaction` / `SignedRawTransaction`.
