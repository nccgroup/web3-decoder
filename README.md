# Web3 Decoder

Web3 Decoder is a Burp Suite Extension that helps to analyze what is going on
with the operations involving smart contracts of the web3. This is mainly JSON-RPC calls to Ethereum Nodes,
and nodes of other compatible networks (like Polygon, Arbitrum, BSC...)

## Block explorers API Keys

Most block explorers supported, like [etherscan.io](https://etherscan.io) require an API key to allow more than 1 request each 5 seconds.

The new interface allows you to manage the chains, block explorers and API keys

## Manually adding a contract's ABI

The extension caches the downloaded ABIs from the block explorers like etherscan. You can also add them directly from the Web3 tab, obtaining them automatically from the block explorer, or adding them manually.

## Features and TODOs

- [x] Burp EditorTab added to compatible Requests
- [x] Burp EditorTab added to compatible Responses
- [x] Decode of `eth_call` JSON-RPC calls
- [x] Decode of response results from `eth_call`
- [x] Support for re-encoding of `eth_call` decoded functions
- [x] Automatic download of the smart contract ABI called from etherscan APIs (if the contract is verified)
- [x] Decode of function inputs that uses "Delegate Proxy" contracts
  - [x] ERC1967
- [x] Manual addition of contract ABIs for contracts that are not verified in etherscan through Burp's interface
- [x] Support for EVM compatible networks (Polygon, Arbitrum, Fantom, BSC, etc.)
- [ ] Decode of function inputs called via "Multicall" contracts
- [ ] Decode of `eth_sendRawTransaction` JSON-RPC calls (and their inner functions)
- [ ] Support for re-signing a modified decoded rawTransaction (requires input of privateKey)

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