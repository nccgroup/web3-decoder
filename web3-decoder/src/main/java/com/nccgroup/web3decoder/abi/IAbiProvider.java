package com.nccgroup.web3decoder.abi;

public interface IAbiProvider {
    /*
     * Fetches the ABI for a given contract address.
     * 
     * @param contractAddress The address of the contract.
     * @return The ABI as a JSON string.
     * @throws Exception If an error occurs during the retrieval process.
     */
    String getAbi(String contractAddress) throws Exception;
}
