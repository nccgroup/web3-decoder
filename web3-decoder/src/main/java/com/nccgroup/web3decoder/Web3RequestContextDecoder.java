package com.nccgroup.web3decoder;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nccgroup.web3decoder.abi.AbiProvider;
import com.nccgroup.web3decoder.abi.FourByteSignatureProvider;
import com.nccgroup.web3decoder.decoder.MulticallRecursiveDecoder;
import com.nccgroup.web3decoder.decoder.Web3DataDecoder;
import com.nccgroup.web3decoder.persistence.ChainInfo;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import com.nccgroup.web3decoder.proxies.ProxyDetector;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Headless decoding of a JSON-RPC request's {@code eth_call} entries into the
 * shared {@link RequestContextStore}. Both the Web3 Request and Web3 Response
 * editors funnel through this so the response side can decode after a single
 * send without first opening the request tab. Decoding is the only way to learn
 * which function/ABI a response's {@code result} bytes belong to — that identity
 * lives in the request, not the response.
 *
 * <p>The decode performs network I/O (chain id lookup, ABI fetch) and must run
 * off the EDT.
 */
public class Web3RequestContextDecoder {
    private static final int MULTICALL_MAX_DEPTH = 3;
    private static final String STATUS_DECODED = "decoded";
    private static final String STATUS_SKIPPED = "skipped";
    private static final String STATUS_ERROR = "error";

    // Actionable reasons surfaced when the decoder can't be initialized, kept here
    // so the distinct causes don't collapse into one opaque message.
    static final String REASON_CHAIN_ID_UNRESOLVED =
            "Could not determine the chain ID for this endpoint. The eth_chainId probe failed or returned an "
                    + "unexpected result — verify the URL is a reachable JSON-RPC endpoint. See the Web3 "
                    + "Decoder error log for details.";

    static String chainNotConfiguredReason(int chainId) {
        return "Chain ID " + chainId + " is not in your configured chains. Add it under the \"Web3\" tab → "
                + "\"Chains Management\" to enable ABI-based decoding.";
    }

    // URL -> chainId, shared across editor instances to avoid redundant lookups.
    private static final Map<String, Integer> chainIdCache = new ConcurrentHashMap<>();

    private final MontoyaApi api;
    private final ExtensionConfig config;
    private final Logging logging;
    private final ObjectMapper objectMapper;

    public Web3RequestContextDecoder(MontoyaApi api, ExtensionConfig config, Logging logging) {
        this.api = api;
        this.config = config;
        this.logging = logging;
        this.objectMapper = new ObjectMapper();
    }

    static final class RpcBatchItem {
        final int index;
        final JsonNode rpcItem;
        final String itemKey;
        final String method;
        final String id;
        final String contractAddress;
        final String inputData;

        private RpcBatchItem(int index, JsonNode rpcItem, String itemKey, String method, String id,
                             String contractAddress, String inputData) {
            this.index = index;
            this.rpcItem = rpcItem;
            this.itemKey = itemKey;
            this.method = method;
            this.id = id;
            this.contractAddress = contractAddress;
            this.inputData = inputData;
        }

        boolean isEthCall() {
            return "eth_call".equals(method);
        }

        boolean hasDecodeInputs() {
            return contractAddress != null && !contractAddress.isEmpty() && inputData != null && !inputData.isEmpty();
        }
    }

    /** Stable per-request key shared by both editors (URL + body hash). */
    public static String requestKey(HttpRequest request) {
        if (request == null) {
            return null;
        }
        String keyData = request.url() + request.bodyToString();
        return Integer.toString(keyData.hashCode());
    }

    static List<RpcBatchItem> collectRpcItems(JsonNode requestRoot) {
        List<RpcBatchItem> items = new ArrayList<>();
        if (requestRoot == null) {
            return items;
        }
        if (requestRoot.isObject()) {
            items.add(buildRpcItem(0, requestRoot));
            return items;
        }
        if (requestRoot.isArray()) {
            int index = 0;
            for (JsonNode item : requestRoot) {
                items.add(buildRpcItem(index, item));
                index++;
            }
        }
        return items;
    }

    private static RpcBatchItem buildRpcItem(int index, JsonNode rpcItem) {
        if (rpcItem == null || !rpcItem.isObject()) {
            return new RpcBatchItem(index, rpcItem, "index:" + index, null, null, null, null);
        }

        String id = rpcItem.has("id") && !rpcItem.get("id").isNull() ? rpcItem.get("id").asText() : null;
        String method = rpcItem.has("method") && !rpcItem.get("method").isNull() ? rpcItem.get("method").asText() : null;

        String to = null;
        String data = null;
        JsonNode params = rpcItem.get("params");
        if (params != null && params.isArray() && params.size() > 0) {
            JsonNode first = params.get(0);
            if (first != null && first.isObject()) {
                to = first.has("to") && !first.get("to").isNull() ? first.get("to").asText() : null;
                data = first.has("data") && !first.get("data").isNull() ? first.get("data").asText() : null;
            }
        }

        return new RpcBatchItem(index, rpcItem, buildItemKey(rpcItem, index), method, id, to, data);
    }

    static String buildItemKey(JsonNode rpcItem, int index) {
        if (rpcItem != null && rpcItem.isObject() && rpcItem.has("id") && !rpcItem.get("id").isNull()) {
            return "id:" + rpcItem.get("id").asText();
        }
        return "index:" + index;
    }

    /**
     * Decodes each {@code eth_call} in the request and stores its
     * function/ABI (and any nested multicall context) in {@link RequestContextStore}
     * under {@code requestKey}. Returns one display row per JSON-RPC entry (used by
     * the request editor; the response editor calls this only for its side effect).
     */
    public List<Map<String, Object>> decodeAndStore(HttpRequestResponse requestResponse, String requestKey) {
        List<Map<String, Object>> output = new ArrayList<>();

        JsonNode requestRoot;
        try {
            requestRoot = objectMapper.readTree(requestResponse.request().bodyToString());
        } catch (Exception e) {
            return output;
        }

        List<RpcBatchItem> items = collectRpcItems(requestRoot);
        if (items.isEmpty()) {
            return output;
        }

        boolean hasEthCallWithInputs = items.stream().anyMatch(item -> item.isEthCall() && item.hasDecodeInputs());
        int chainId = hasEthCallWithInputs ? chainId(requestResponse) : -1;
        Web3DataDecoder decoder = null;
        // When the decoder can't be built, this carries the specific, actionable
        // reason shown on each eth_call's error row (set in the branches below).
        String decoderUnavailableReason = null;

        if (hasEthCallWithInputs) {
            if (chainId == -1) {
                decoderUnavailableReason = REASON_CHAIN_ID_UNRESOLVED;
            } else {
                ChainInfo chainInfo = config.getChain(chainId);
                if (chainInfo == null) {
                    logging.logToError("No chain configuration found for chainId " + chainId);
                    decoderUnavailableReason = chainNotConfiguredReason(chainId);
                } else {
                    AbiProvider abiProvider = new AbiProvider(api, chainId, chainInfo.getExplorer(), config.resolveExplorerAPIKey(chainInfo));
                    ProxyDetector proxyDetector = new ProxyDetector(api, requestResponse.request().url());
                    decoder = new Web3DataDecoder(proxyDetector, abiProvider, logging, new FourByteSignatureProvider(api));
                }
            }
        }

        for (RpcBatchItem item : items) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("index", item.index);
            if (item.id != null) {
                row.put("id", item.id);
            }
            row.put("method", item.method);

            if (item.rpcItem == null || !item.rpcItem.isObject()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Entry is not a JSON object.");
                output.add(row);
                continue;
            }

            if (!item.isEthCall()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Method is not eth_call.");
                output.add(row);
                continue;
            }

            if (!item.hasDecodeInputs()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Missing eth_call params[0].to or params[0].data.");
                output.add(row);
                continue;
            }

            if (decoder == null) {
                row.put("status", STATUS_ERROR);
                row.put("reason", decoderUnavailableReason != null
                        ? decoderUnavailableReason
                        : "Failed to initialize decoder context (chain/ABI provider).");
                output.add(row);
                continue;
            }

            try {
                Map<String, Object> decodedData = decoder.decodeInput(item.contractAddress, item.inputData);
                String decodedFunction = (String) decodedData.get("function");
                String decodedAbi = decoder.getLastAbi();
                if (decodedFunction != null && decodedAbi != null) {
                    RequestContextStore.storeContext(requestKey, item.itemKey, decodedFunction, decodedAbi);
                }

                row.put("status", STATUS_DECODED);
                row.put("to", item.contractAddress);
                row.put("function", decodedFunction);
                row.put("args", decodedData.get("args"));
                if (decodedData.get("decodeSource") != null) {
                    row.put("decodeSource", decodedData.get("decodeSource"));
                }
                if (Boolean.TRUE.equals(decodedData.get("isProxy"))) {
                    Map<String, Object> proxyInfo = new LinkedHashMap<>();
                    proxyInfo.put("isProxy", true);
                    proxyInfo.put("proxyTarget", decodedData.get("proxyTarget"));
                    proxyInfo.put("implementationAddress", decodedData.get("implementationAddress"));
                    proxyInfo.put("decodedUsing", decodedData.get("decodedUsing"));
                    row.put("proxy", proxyInfo);
                }

                @SuppressWarnings("unchecked")
                Map<String, Object> decodedArgs = (Map<String, Object>) decodedData.get("args");
                if (decodedFunction != null && decodedArgs != null) {
                    final Web3DataDecoder nestedDecoderRef = decoder;
                    MulticallRecursiveDecoder.NestedCallDecoder wrappedNestedDecoder = (target, callData) -> {
                        Map<String, Object> result = nestedDecoderRef.decodeInput(target, callData);
                        String innerAbi = nestedDecoderRef.getLastAbi();
                        if (result != null && innerAbi != null) {
                            result.put(MulticallRecursiveDecoder.ABI_STASH_KEY, innerAbi);
                        }
                        return result;
                    };
                    final String capturedRequestKey = requestKey;
                    MulticallRecursiveDecoder.NestedContextRecorder contextRecorder =
                            (path, fn, abi) -> RequestContextStore.storeContext(capturedRequestKey, path, fn, abi);
                    List<Map<String, Object>> nestedCalls = MulticallRecursiveDecoder.decodeNestedCalls(
                            item.contractAddress,
                            decodedFunction,
                            decodedArgs,
                            MULTICALL_MAX_DEPTH,
                            wrappedNestedDecoder,
                            item.itemKey,
                            contextRecorder
                    );
                    if (!nestedCalls.isEmpty()) {
                        row.put("nestedCalls", nestedCalls);
                    }
                }
            } catch (Exception e) {
                row.put("status", STATUS_ERROR);
                row.put("reason", e.getMessage());
            }

            output.add(row);
        }

        return output;
    }

    /**
     * Resolves the chain id for the endpoint via an {@code eth_chainId} call,
     * caching per URL.
     */
    private int chainId(HttpRequestResponse requestResponse) {
        HttpRequest request = requestResponse.request();
        String url = request.url();

        if (chainIdCache.containsKey(url)) {
            return chainIdCache.get(url);
        }

        HttpRequest chainRequest = request.withBody("{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\",\"id\":1}");

        HttpRequestResponse chainRequestResponse;
        try {
            chainRequestResponse = api.http().sendRequest(chainRequest);
        } catch (Exception e) {
            logging.logToError("Failed to send eth_chainId request for URL " + url + ": " + e.getMessage());
            return -1;
        }

        String responseBody = chainRequestResponse.response().bodyToString();

        JsonNode jsonResponse;
        try {
            jsonResponse = objectMapper.readTree(responseBody);
        } catch (Exception e) {
            logging.logToError("Invalid JSON-RPC response for URL " + url + ": " + e.getMessage());
            return -1;
        }

        if (jsonResponse.has("result")) {
            String hexChainId = jsonResponse.get("result").asText();
            try {
                if (hexChainId.length() < 3 || !hexChainId.startsWith("0x")) {
                    logging.logToError("Unexpected chain ID format for URL " + url + ": " + hexChainId);
                    return -1;
                }
                int chainId = Integer.parseInt(hexChainId.substring(2), 16);
                chainIdCache.put(url, chainId);
                return chainId;
            } catch (NumberFormatException | StringIndexOutOfBoundsException ex) {
                logging.logToError("Error parsing chain ID for URL " + url + ": " + ex.getMessage());
                return -1;
            }
        }

        logging.logToError("Chain ID not found in response for URL " + url + ": " + responseBody);
        return -1;
    }
}
