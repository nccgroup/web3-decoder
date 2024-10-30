package com.nccgroup.web3decoder.proxies;

public interface IProxyDetector {
    // boolean isProxy(String contractAddress);

    /**
     * Attempts to get the implementation address of a proxy contract.
     * Returns null if not a proxy or implementation address is 0x0 or null.
     *
     * @param contractAddress The address of the contract to check.
     * @return The implementation address or null if not found.
     * @throws Exception If an error occurs during the detection process.
     */
    String getImplementationAddress(String contractAddress) throws Exception;
}