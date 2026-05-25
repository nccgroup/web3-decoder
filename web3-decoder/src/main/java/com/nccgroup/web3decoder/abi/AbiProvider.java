package com.nccgroup.web3decoder.abi;

import com.nccgroup.web3decoder.persistence.CachedAbis;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;

/*
 * CachingAbiProvider is an implementation of AbiProvider that fetches the ABI from the cache if available,
 * using both EtherscanAbiProvider and CachedAbiProvider.
 */
public class AbiProvider implements IAbiProvider {

    private final IAbiProvider cachedAbiProvider;
    private final IAbiProvider builtinAbiProvider;
    private final IAbiProvider etherscanAbiProvider;
    private final CachedAbis cachedAbis;
    private final int chainId;
    private final Logging logging;
    private final String blockExplorer;
    private String lastAbiSource;

    public AbiProvider(MontoyaApi api, int chainId, String blockExplorer, String apiKey) {
        this.cachedAbis = new CachedAbis(api);
        this.chainId = chainId;
        this.logging = api.logging();
        this.blockExplorer = blockExplorer == null ? "" : blockExplorer.trim();
        this.cachedAbiProvider = new CachedAbiProvider(api, chainId);
        this.builtinAbiProvider = new BuiltinAbiProvider();
        this.etherscanAbiProvider = new EtherscanAbiProvider(api, chainId, blockExplorer, apiKey);
    }

    @Override
    public String getAbi(String contractAddress) throws Exception {
        lastAbiSource = null;
        // First, try to get the ABI from the cache
        String cachedAbi = cachedAbiProvider.getAbi(contractAddress);
        if (cachedAbi != null) {
            lastAbiSource = "cache";
            //logging.logToOutput("ABI retrieved from cache for contract: " + contractAddress);
            return cachedAbi;
        }

        // Next, try bundled ABIs (e.g. Multicall3 at its canonical cross-chain address)
        String builtinAbi = builtinAbiProvider.getAbi(contractAddress);
        if (builtinAbi != null) {
            lastAbiSource = "builtin";
            return builtinAbi;
        }

        if (blockExplorer.isEmpty()) {
            logging.logToOutput("No explorer configured for chain ID " + chainId + ". Explorer ABI fetch skipped.");
            return null;
        }

        // If not cached, fetch ABI from Etherscan
        String etherscanAbi = etherscanAbiProvider.getAbi(contractAddress);
        if (etherscanAbi != null) {;
            // Save ABI to cache for future use
            cachedAbis.saveAbi(chainId, contractAddress, etherscanAbi);
            lastAbiSource = "etherscan";
            logging.logToOutput("ABI fetched from Etherscan and cached for contract: " + contractAddress);
            return etherscanAbi;
        } else {
            logging.logToOutput("ABI not found for contract: " + contractAddress);
            return null;
        }
    }

    public String getLastAbiSource() {
        return lastAbiSource;
    }
}
