package com.nccgroup.web3decoder;

import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

public class RequestContextStore {
    private static final Map<String, String> functionSignatureMap = new ConcurrentHashMap<>();
    private static final Map<String, String> abiJsonMap = new ConcurrentHashMap<>();

    public static void storeFunctionSignature(String requestKey, String functionSignature) {
        functionSignatureMap.put(requestKey, functionSignature);
    }

    public static String getFunctionSignature(String requestKey) {
        return functionSignatureMap.get(requestKey);
    }

    public static void storeAbiJson(String requestKey, String abiJson) {
        abiJsonMap.put(requestKey, abiJson);
    }

    public static String getAbiJson(String requestKey) {
        return abiJsonMap.get(requestKey);
    }
}
