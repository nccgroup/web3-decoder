// File: InputDataDecoder.java
package com.nccgroup.web3decoder.decoder;

import com.nccgroup.web3decoder.abi.AbiProvider;
import com.nccgroup.web3decoder.proxies.ProxyDetector;

import burp.api.montoya.logging.Logging;

import java.util.Map;

public class Web3DataDecoder {

    private final ProxyDetector proxyDetector;
    private final AbiProvider abiProvider;
    private String lastAbiJson;
    private final Logging logging;

    public Web3DataDecoder(ProxyDetector proxyDetector, AbiProvider abiProvider, Logging logging) {
        this.proxyDetector = proxyDetector;
        this.abiProvider = abiProvider;
        this.logging = logging;
    }

    /**
     * Decodes the input data for a given contract address.
     * If the contract is a proxy, it retrieves the implementation address and ABI.
     *
     * @param contractAddress The address of the contract.
     * @param inputData       The input data to decode.
     * @return A map containing the decoded function name and arguments.
     * @throws Exception If an error occurs during decoding.
     */
    public Map<String, Object> decodeInput(String contractAddress, String inputData) throws Exception {
        // Attempt to get the implementation address via ProxyDetector
        String implementationAddress = proxyDetector.getImplementationAddress(contractAddress);
        boolean proxyDetected = implementationAddress != null;
        String decodedUsingAddress = contractAddress;

        if (proxyDetected) {
            
            // Fetch the ABI for the implementation contract
            String abi = abiProvider.getAbi(implementationAddress);
            if (abi != null) {
                lastAbiJson = abi;
                decodedUsingAddress = implementationAddress;
            } else {
                throw new Exception("Failed to retrieve ABI for implementation contract at " + implementationAddress);
            }
        } else {
            // Fetch the ABI for the original contract
            String abi = abiProvider.getAbi(contractAddress);
            if (abi != null) {
                lastAbiJson = abi;
            } else {
                throw new Exception("Failed to retrieve ABI for contract at " + contractAddress);
            }
        }

        // Use the ABIInputDecoder to decode the input data
        Map<String, Object> decoded = ABIInputDecoder.decodeInput(lastAbiJson, inputData);
        decoded.put("isProxy", proxyDetected);
        decoded.put("proxyTarget", contractAddress);
        decoded.put("decodedUsing", decodedUsingAddress);
        if (proxyDetected) {
            decoded.put("implementationAddress", implementationAddress);
        }
        return decoded;
    }

    public Map<String, Object> decodeOutput(String functionSignature, String outputData) throws Exception {
        if (lastAbiJson == null) {
            throw new Exception("No ABI JSON available for decoding output.");
        }
        return ABIInputDecoder.decodeOutput(lastAbiJson, functionSignature, outputData);
    }

    public String getLastAbi() {
        return lastAbiJson;
    }

    public void setLastAbiJson(String abiJson) {
        this.lastAbiJson = abiJson;
    }
}
