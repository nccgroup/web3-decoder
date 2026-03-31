# Web3 Decoder

Web3 Decoder is a Burp Suite Extension that helps to analyze what is going on
with the operations involving smart contracts of the web3. This is mainly JSON-RPC calls to Ethereum Nodes,
and nodes of other compatible networks (like Polygon, Arbitrum, BSC...)

## Block explorers API Keys

Most block explorers supported, like [etherscan.io](https://etherscan.io) require an API key to allow more than 1 request each 5 seconds.

The new interface allows you to manage the chains, block explorers and API keys

## Manually adding a contract's ABI

The extension caches the downloaded ABIs from the block explorers like etherscan. You can also add them directly from the Web3 tab, obtaining them automatically from the block explorer, or adding them manually.

## Implemented Features

- Burp integration
  - `Web3 Request` editor tab for JSON-RPC requests.
  - `Web3 Response` editor tab for matching JSON-RPC responses.
  - Dedicated `Web3` suite tab with chain/ABI/calldata tools.
- JSON-RPC request decoding
  - Decodes `eth_call` calldata into `function` + typed `args`.
  - Supports single-request and batch JSON-RPC payloads.
  - For batch payloads, each item is reported with status (`decoded`, `skipped`, `error`) and reason when skipped/failed.
- JSON-RPC response decoding
  - Decodes `result` for previously decoded `eth_call` requests.
  - Supports single and batch responses, matching entries by JSON-RPC `id` (or by index fallback).
- Re-encoding and edit workflow
  - You can edit decoded arguments in the request editor and write them back to encoded calldata.
  - Standalone calldata tool can decode and re-encode outside request history.
- ABI resolution and caching
  - ABI lookup priority: cached ABI first, then block explorer API (Etherscan-compatible).
  - Downloaded ABIs are cached automatically for future decodes.
  - ABI source is tracked (`cache`, `etherscan`, or `4byte`) in decoded output.
- 4byte fallback decoding
  - If ABI lookup fails, function selector lookup is performed against `api.4byte.sourcify.dev`.
  - Synthetic ABI definitions are generated from candidate signatures and used for decode/re-encode flows.
- Proxy-aware decoding
  - Detects implementation contracts for delegate proxy patterns and decodes against implementation ABI.
  - Implemented proxy detectors: `ERC1967` slot and legacy ZeppelinOS/OpenZeppelin slot.
- Multicall recursive decoding
  - Decodes nested calls for common Multicall variants:
    `aggregate`, `tryAggregate`, `aggregate3`, `aggregate3Value`, `blockAndAggregate`, `tryBlockAndAggregate`.
  - Recursively decodes nested calls with depth limiting and per-node status.
- Chain and explorer management UI
  - Add/edit/remove chain definitions (chain ID, name, explorer).
  - Per-chain explorer API key management.
  - Shared Etherscan-family API key support with per-chain override.
  - Loads default chains from `chains.json` and persists customizations in Burp preferences.
  - Includes migration of deprecated chain IDs to modern replacements (for persisted configs).
- Cached ABI management UI
  - Add cached ABI manually (paste JSON) or fetch from configured explorer.
  - Remove cached ABI entries.
  - Open cached ABIs in editor, validate JSON, and save updates.
- Calldata Decode / Re-encode panel
  - Decode calldata using chain ID + contract address context.
  - Optional RPC URL support for proxy-aware decoding in the standalone tool.
  - Displays nested multicall decode details when applicable.

## Remaining TODOs

- Decode of `eth_sendRawTransaction` JSON-RPC calls (and their inner functions)
- Support for re-signing a modified decoded raw transaction (requires private key input)

## Chains Supported so far

All supported chains can be found in the chains.json file. However, the interface allows you directly to add your own chains.
These are chains that have a block explorer with the same APIs as etherscan.

* Ethereum Mainnet
* Holesky
* Ropsten
* Rinkeby
* Goerli
* Optimism
* Cronos
* Kovan
* BSC
* Huobi ECO
* Polygon
* Fantom
* Arbitrum
* Sepolia
* Aurora
* Avalanche


## How it works

eth_chainId JSON-RPC request to the node in use to detect which chain we are working on, and depending on the chain, 
selects a block explorer API, by searching in the chains.json file.

As an example of use, to decode function calls, we need the ABI (Application Binary Interface) of the contract, 
which contains all functions that can be called in the contract and their inputs and outputs. For now, it works with 
verified contracts in the block explorer, or by manually adding the ABI. In future releases, we will explore 
the possibility of automatically generating an ABI by searching the function selectors in public databases.
