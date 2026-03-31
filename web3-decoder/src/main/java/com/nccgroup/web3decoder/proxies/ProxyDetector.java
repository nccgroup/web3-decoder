package com.nccgroup.web3decoder.proxies;

import burp.api.montoya.MontoyaApi;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ProxyDetector {

    private final MontoyaApi api;
    private final String jsonRpcUrl;
    private final List<IProxyDetector> detectors = new ArrayList<>();
    private static final Map<String, String> implementationCache = new ConcurrentHashMap<>(); // Shared cache

    public ProxyDetector(MontoyaApi api, String jsonRpcUrl) {
        this.api = api;
        this.jsonRpcUrl = jsonRpcUrl == null ? "" : jsonRpcUrl.trim().toLowerCase();
        // Register the ERC1967ProxyDetector
        registerDetector(new ERC1967ProxyDetector(api, jsonRpcUrl));
        // Register legacy ZeppelinOS/OpenZeppelin UpgradeabilityProxy slot detector
        registerDetector(new ZeppelinOSProxyDetector(api, jsonRpcUrl));
    }

    public void registerDetector(IProxyDetector detector) {
        detectors.add(detector);
    }

    /**
     * Attempts to get the implementation address of a proxy contract.
     * Returns null if not a proxy or implementation address is 0x0 or null.
     * Caches the result to avoid redundant network calls.
     *
     * @param contractAddress The address of the contract to check.
     * @return The implementation address or null if not found.
     */
    public String getImplementationAddress(String contractAddress) {
        String normalizedContractAddress = contractAddress == null ? null : contractAddress.toLowerCase();
        if (normalizedContractAddress == null) {
            return null;
        }
        String cacheKey = cacheKey(normalizedContractAddress);

        // First, check if the implementation address is already cached
        if (implementationCache.containsKey(cacheKey)) {
            String cachedAddress = implementationCache.get(cacheKey);
            return cachedAddress.equals("0x0") ? null : cachedAddress;
        }

        // If not cached, proceed with detectors
        for (IProxyDetector detector : detectors) {
            try {
                String implementationAddress = detector.getImplementationAddress(normalizedContractAddress);
                if (implementationAddress != null && !implementationAddress.matches("0x0*")) {
                    // Cache the implementation address
                    implementationCache.put(cacheKey, implementationAddress);
                    return implementationAddress;
                }
            } catch (Exception e) {
                // Log or handle exception as needed
                api.logging().logToError("Error getting implementation address for contract " + normalizedContractAddress + ": " + e.getMessage());
                // Continue to the next detector
            }
        }

        // Cache the result (null) to avoid future attempts
        implementationCache.put(cacheKey, "0x0");

        // Return null if no implementation address found
        return null;
    }

    private String cacheKey(String contractAddress) {
        return jsonRpcUrl + "|" + contractAddress;
    }
}
