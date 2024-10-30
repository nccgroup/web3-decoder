package com.nccgroup.web3decoder.proxies;

import burp.api.montoya.MontoyaApi;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ProxyDetector {

    private final MontoyaApi api;
    private final List<IProxyDetector> detectors = new ArrayList<>();
    private static final Map<String, String> implementationCache = new ConcurrentHashMap<>(); // Shared cache

    public ProxyDetector(MontoyaApi api, String jsonRpcUrl) {
        this.api = api;
        // Register the ERC1967ProxyDetector
        registerDetector(new ERC1967ProxyDetector(api, jsonRpcUrl));
        // You can register other detectors here if needed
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
        // First, check if the implementation address is already cached
        if (implementationCache.containsKey(contractAddress)) {
            return implementationCache.get(contractAddress);
        }

        // If not cached, proceed with detectors
        for (IProxyDetector detector : detectors) {
            try {
                String implementationAddress = detector.getImplementationAddress(contractAddress);
                if (implementationAddress != null && !implementationAddress.matches("0x0*")) {
                    // Cache the implementation address
                    api.logging().logToOutput("Implementation address for Proxy contract " + contractAddress + ": " + implementationAddress);
                    implementationCache.put(contractAddress, implementationAddress);
                    return implementationAddress;
                }
            } catch (Exception e) {
                // Log or handle exception as needed
                api.logging().logToError("Error getting implementation address for contract " + contractAddress + ": " + e.getMessage());
                // Continue to the next detector
            }
        }

        // Cache the result (null) to avoid future attempts
        implementationCache.put(contractAddress, null);

        // Return null if no implementation address found
        return null;
    }
}
