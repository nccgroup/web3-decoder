package com.nccgroup.web3decoder;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.logging.Logging;

import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.swing.SwingWorker;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nccgroup.web3decoder.abi.AbiProvider;
import com.nccgroup.web3decoder.abi.FourByteSignatureProvider;
import com.nccgroup.web3decoder.decoder.ABIInputDecoder;
import com.nccgroup.web3decoder.decoder.MulticallRecursiveDecoder;
import com.nccgroup.web3decoder.decoder.Web3DataDecoder;
import com.nccgroup.web3decoder.persistence.ChainInfo;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import com.nccgroup.web3decoder.proxies.ProxyDetector;

import static burp.api.montoya.core.ByteArray.byteArray;

public class Web3RequestEditor implements ExtensionProvidedHttpRequestEditor {
    private static final int MULTICALL_MAX_DEPTH = 3;
    private static final String STATUS_DECODED = "decoded";
    private static final String STATUS_SKIPPED = "skipped";
    private static final String STATUS_ERROR = "error";

    private final RawEditor requestEditor;
    private HttpRequestResponse requestResponse;
    private final MontoyaApi api;
    private final ExtensionConfig config;
    private final Logging logging;
    // Thread-safe cache to store URL -> chainId mappings
    private static final Map<String, Integer> chainIdCache = new ConcurrentHashMap<>();
    private final ObjectMapper objectMapper;
    private String abiJson;
    private String functionSignature;

    private static final class RpcBatchItem {
        private final int index;
        private final JsonNode rpcItem;
        private final String itemKey;
        private final String method;
        private final String id;
        private final String contractAddress;
        private final String inputData;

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

        private boolean isEthCall() {
            return "eth_call".equals(method);
        }

        private boolean hasDecodeInputs() {
            return contractAddress != null && !contractAddress.isEmpty() && inputData != null && !inputData.isEmpty();
        }
    }

    public Web3RequestEditor(MontoyaApi api, ExtensionConfig config, EditorCreationContext creationContext) {
        this.api = api;
        this.config = config;
        this.logging = api.logging();
        this.objectMapper = new ObjectMapper();

        if (creationContext.editorMode() == EditorMode.READ_ONLY) {
            requestEditor = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
        } else {
            requestEditor = api.userInterface().createRawEditor();
        }
    }

    @Override
    public HttpRequest getRequest() {
        if (requestResponse == null || requestResponse.request() == null) {
            return null;
        }

        if (!requestEditor.isModified()) {
            return requestResponse.request();
        }

        try {
            String editedContent = new String(requestEditor.getContents().getBytes()).trim();
            JsonNode editedRoot = objectMapper.readTree(editedContent);
            JsonNode originalRoot = objectMapper.readTree(requestResponse.request().bodyToString());

            if (editedRoot.isArray()) {
                String updatedRequestBody = applyBatchEdits((ArrayNode) editedRoot, originalRoot);
                return requestResponse.request().withBody(updatedRequestBody);
            }

            if (editedRoot.isObject()) {
                String updatedRequestBody = applySingleEdit(editedRoot, originalRoot);
                return requestResponse.request().withBody(updatedRequestBody);
            }
        } catch (Exception e) {
            logging.logToError("Error re-encoding function: " + e.getMessage());
            logging.logToError(e);
        }

        return requestResponse.request();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.requestResponse = requestResponse;

        if (requestResponse == null || requestResponse.request() == null) {
            requestEditor.setContents(byteArray("No request context available.".getBytes()));
            return;
        }

        JsonNode requestRoot;
        try {
            requestRoot = objectMapper.readTree(requestResponse.request().bodyToString());
        } catch (Exception e) {
            requestEditor.setContents(byteArray("Invalid JSON-RPC request.".getBytes()));
            return;
        }

        List<RpcBatchItem> items = collectRpcItems(requestRoot);
        if (items.isEmpty()) {
            requestEditor.setContents(byteArray("No JSON-RPC calls found.".getBytes()));
            return;
        }

        String requestKey = generateRequestKey(requestResponse.request());
        if (requestKey == null) {
            requestEditor.setContents(byteArray("Unable to build request context key.".getBytes()));
            return;
        }

        RequestContextStore.clearRequestContext(requestKey);
        boolean isBatch = requestRoot.isArray();
        decodeBatchAsync(requestResponse, items, isBatch, requestKey);
    }

    private String applySingleEdit(JsonNode editedRoot, JsonNode originalRoot) throws Exception {
        String function = editedRoot.path("function").asText(null);
        JsonNode argsNode = editedRoot.get("args");
        if (function == null || argsNode == null) {
            throw new Exception("Missing function/args in edited request payload.");
        }

        String requestKey = generateRequestKey(requestResponse.request());
        String itemKey = buildItemKey(resolveRpcObject(originalRoot, 0), 0);
        RequestContextStore.ContextEntry context = RequestContextStore.getContext(requestKey, itemKey);
        if (context == null || context.abiJson() == null) {
            throw new Exception("No ABI context available for single request edit.");
        }

        Map<String, Object> args = objectMapper.convertValue(argsNode, new TypeReference<Map<String, Object>>() {});
        String encodedFunction = ABIInputDecoder.encodeInput(context.abiJson(), function, args);

        ObjectNode rpcObject = resolveRpcObject(originalRoot, 0);
        ObjectNode callParams = getCallParamsObject(rpcObject);
        if (callParams == null) {
            throw new Exception("Single request does not contain eth_call params[0] object.");
        }
        callParams.put("data", encodedFunction);
        return objectMapper.writeValueAsString(originalRoot);
    }

    private String applyBatchEdits(ArrayNode editedArray, JsonNode originalRoot) throws Exception {
        String requestKey = generateRequestKey(requestResponse.request());
        if (requestKey == null) {
            throw new Exception("Unable to build request context key.");
        }

        int updated = 0;
        for (JsonNode editedNode : editedArray) {
            if (!editedNode.isObject()) {
                continue;
            }

            if (!STATUS_DECODED.equals(editedNode.path("status").asText())) {
                continue;
            }

            String function = editedNode.path("function").asText(null);
            JsonNode argsNode = editedNode.get("args");
            int index = editedNode.path("index").asInt(-1);
            if (function == null || argsNode == null || index < 0) {
                throw new Exception("Decoded batch entry is missing index/function/args.");
            }

            String itemKey = buildItemKeyFromEditedNode(editedNode, index);
            RequestContextStore.ContextEntry context = RequestContextStore.getContext(requestKey, itemKey);
            if (context == null || context.abiJson() == null) {
                context = RequestContextStore.getContext(requestKey, "index:" + index);
            }
            if (context == null || context.abiJson() == null) {
                throw new Exception("No ABI context available for batch entry " + index + ".");
            }

            Map<String, Object> args = objectMapper.convertValue(argsNode, new TypeReference<Map<String, Object>>() {});
            String encodedFunction = ABIInputDecoder.encodeInput(context.abiJson(), function, args);

            ObjectNode rpcObject = resolveRpcObject(originalRoot, index);
            ObjectNode callParams = getCallParamsObject(rpcObject);
            if (callParams == null) {
                throw new Exception("Batch entry " + index + " has no editable params[0] object.");
            }

            callParams.put("data", encodedFunction);
            updated++;
        }

        if (updated == 0) {
            throw new Exception("No decoded batch entries found to apply.");
        }

        return objectMapper.writeValueAsString(originalRoot);
    }

    private void decodeBatchAsync(HttpRequestResponse requestResponse, List<RpcBatchItem> items,
                                  boolean isBatch, String requestKey) {
        new SwingWorker<List<Map<String, Object>>, Void>() {
            @Override
            protected List<Map<String, Object>> doInBackground() throws Exception {
                List<Map<String, Object>> output = new ArrayList<>();

                boolean hasEthCallWithInputs = items.stream().anyMatch(item -> item.isEthCall() && item.hasDecodeInputs());
                int chainId = hasEthCallWithInputs ? getChainIdFromEndpoint(requestResponse) : -1;
                Web3DataDecoder decoder = null;

                if (hasEthCallWithInputs && chainId != -1) {
                    ChainInfo chainInfo = config.getChain(chainId);
                    if (chainInfo == null) {
                        logging.logToError("No chain configuration found for chainId " + chainId);
                    } else {
                        AbiProvider abiProvider = new AbiProvider(api, chainId, chainInfo.getExplorer(), config.resolveExplorerAPIKey(chainInfo));
                        ProxyDetector proxyDetector = new ProxyDetector(api, requestResponse.request().url());
                        decoder = new Web3DataDecoder(proxyDetector, abiProvider, logging, new FourByteSignatureProvider(api));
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
                        row.put("reason", "Failed to initialize decoder context (chain/ABI provider)." );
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

            @Override
            protected void done() {
                try {
                    List<Map<String, Object>> outputRows = get();
                    if (outputRows.isEmpty()) {
                        requestEditor.setContents(byteArray("No decodable eth_call entries found.".getBytes()));
                        return;
                    }

                    if (!isBatch && outputRows.size() == 1) {
                        Map<String, Object> single = outputRows.get(0);
                        if (STATUS_DECODED.equals(single.get("status"))) {
                            Map<String, Object> orderedOutput = new LinkedHashMap<>();
                            orderedOutput.put("to", single.get("to"));
                            orderedOutput.put("function", single.get("function"));
                            orderedOutput.put("args", single.get("args"));
                            if (single.get("decodeSource") != null) {
                                orderedOutput.put("decodeSource", single.get("decodeSource"));
                            }
                            if (single.get("proxy") != null) {
                                orderedOutput.put("proxy", single.get("proxy"));
                            }
                            if (single.get("nestedCalls") != null) {
                                orderedOutput.put("nestedCalls", single.get("nestedCalls"));
                            }

                            functionSignature = (String) single.get("function");
                            String requestKey = generateRequestKey(requestResponse.request());
                            RequestContextStore.ContextEntry context = RequestContextStore.getContext(requestKey, "index:0");
                            abiJson = context != null ? context.abiJson() : null;

                            String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(orderedOutput);
                            requestEditor.setContents(byteArray(jsonOutput.getBytes()));
                            return;
                        }

                        String reason = single.get("reason") != null ? single.get("reason").toString() : "No decoded output.";
                        requestEditor.setContents(byteArray(reason.getBytes()));
                        return;
                    }

                    String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(outputRows);
                    requestEditor.setContents(byteArray(jsonOutput.getBytes()));
                } catch (Exception e) {
                    logging.logToError("Error decoding input data: " + e.getMessage());
                    requestEditor.setContents(byteArray("Error decoding input data.".getBytes()));
                }
            }
        }.execute();
    }

    private List<RpcBatchItem> collectRpcItems(JsonNode requestRoot) {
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

    private RpcBatchItem buildRpcItem(int index, JsonNode rpcItem) {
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

    private String buildItemKey(JsonNode rpcItem, int index) {
        if (rpcItem != null && rpcItem.isObject() && rpcItem.has("id") && !rpcItem.get("id").isNull()) {
            return "id:" + rpcItem.get("id").asText();
        }
        return "index:" + index;
    }

    private String buildItemKeyFromEditedNode(JsonNode editedNode, int index) {
        if (editedNode.has("id") && !editedNode.get("id").isNull()) {
            return "id:" + editedNode.get("id").asText();
        }
        return "index:" + index;
    }

    private ObjectNode resolveRpcObject(JsonNode root, int index) throws Exception {
        JsonNode rpcNode;
        if (root.isArray()) {
            if (index < 0 || index >= root.size()) {
                throw new Exception("Invalid batch index: " + index);
            }
            rpcNode = root.get(index);
        } else {
            rpcNode = root;
        }

        if (rpcNode == null || !rpcNode.isObject()) {
            throw new Exception("JSON-RPC entry is not an object.");
        }

        return (ObjectNode) rpcNode;
    }

    private ObjectNode getCallParamsObject(ObjectNode rpcObject) {
        JsonNode params = rpcObject.get("params");
        if (params == null || !params.isArray() || params.size() == 0) {
            return null;
        }

        JsonNode first = params.get(0);
        if (first == null || !first.isObject()) {
            return null;
        }

        return (ObjectNode) first;
    }

    /**
     * Generates a unique key for the request based on its URL and body.
     */
    private String generateRequestKey(HttpRequest request) {
        if (request == null) {
            return null;
        }
        String keyData = request.url() + request.bodyToString();
        return Integer.toString(keyData.hashCode());
    }

    /**
     * Retrieves the chain ID for the given HttpRequestResponse.
     * Utilizes caching to avoid redundant network requests.
     */
    private int getChainIdFromEndpoint(HttpRequestResponse requestResponse) {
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

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        if (requestResponse == null || requestResponse.request() == null) {
            return false;
        }

        try {
            JsonNode root = objectMapper.readTree(requestResponse.request().bodyToString());
            return collectRpcItems(root).stream().anyMatch(item -> item.method != null && item.rpcItem != null && item.rpcItem.isObject());
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String caption() {
        return "Web3 Request";
    }

    @Override
    public Component uiComponent() {
        return requestEditor.uiComponent();
    }

    @Override
    public Selection selectedData() {
        return requestEditor.selection().orElse(null);
    }

    @Override
    public boolean isModified() {
        return requestEditor.isModified();
    }
}
