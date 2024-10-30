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
import burp.api.montoya.utilities.Base64Utils;
import burp.api.montoya.utilities.URLUtils;
import burp.api.montoya.logging.Logging;

import java.awt.*;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.concurrent.ConcurrentHashMap;

import javax.swing.SwingWorker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nccgroup.web3decoder.abi.AbiProvider;
import com.nccgroup.web3decoder.decoder.ABIInputDecoder;
import com.nccgroup.web3decoder.decoder.Web3DataDecoder;
import com.nccgroup.web3decoder.persistence.ChainInfo;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import com.nccgroup.web3decoder.proxies.ProxyDetector;

// Import RequestContextStore
import com.nccgroup.web3decoder.RequestContextStore;

import static burp.api.montoya.core.ByteArray.byteArray;
import com.fasterxml.jackson.core.type.TypeReference;

public class Web3RequestEditor implements ExtensionProvidedHttpRequestEditor
{
    private final RawEditor requestEditor;
    private final Base64Utils base64Utils;
    private final URLUtils urlUtils;
    private HttpRequestResponse requestResponse;
    private final MontoyaApi api;
    private final ExtensionConfig config;
    private final Logging logging;
    // Thread-safe cache to store URL -> chainId mappings
    private static final Map<String, Integer> chainIdCache = new ConcurrentHashMap<>();
    private final ObjectMapper objectMapper; // Jackson ObjectMapper
    private String abiJson; // Store the ABI JSON
    private String functionSignature; // Store the function signature
    private Web3DataDecoder web3DataDecoder; // Instance of Web3DataDecoder

    public Web3RequestEditor(MontoyaApi api, ExtensionConfig config, EditorCreationContext creationContext)
    {
        this.api = api;
        this.config = config;
        this.logging = api.logging();
        base64Utils = api.utilities().base64Utils();
        urlUtils = api.utilities().urlUtils();
        objectMapper = new ObjectMapper(); // Initialize Jackson ObjectMapper

        if (creationContext.editorMode() == EditorMode.READ_ONLY)
        {
            requestEditor = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
        }
        else {
            requestEditor = api.userInterface().createRawEditor();
        }

        // Initialize Web3DataDecoder as null; will be instantiated later
        this.web3DataDecoder = null;
    }

    @Override
    public HttpRequest getRequest()
    {
        HttpRequest request;

        if (requestEditor.isModified())
        {
            try {
                // Get the edited content from the editor
                String editedContent = new String(requestEditor.getContents().getBytes()).trim();

                // Parse the edited JSON content
                Map<String, Object> editedData = objectMapper.readValue(editedContent, new TypeReference<Map<String, Object>>() {});

                // Extract the function name and arguments
                String functionSignature = (String) editedData.get("function");
                Map<String, Object> args = (Map<String, Object>) editedData.get("args");

                // Re-encode the function call
                String encodedFunction = ABIInputDecoder.encodeInput(abiJson, functionSignature, args);

                // Update the "data" field in the JSON-RPC request
                String requestBody = requestResponse.request().bodyToString();
                Map<String, Object> jsonRequest = objectMapper.readValue(requestBody, new TypeReference<Map<String, Object>>() {});
                Map<String, Object> callParams = (Map<String, Object>) ((java.util.List<?>) jsonRequest.get("params")).get(0);
                callParams.put("data", encodedFunction);

                // Update the request body
                String updatedRequestBody = objectMapper.writeValueAsString(jsonRequest);
                request = requestResponse.request().withBody(updatedRequestBody);
            } catch (Exception e) {
                logging.logToError("Error re-encoding function: " + e.getMessage());
                logging.logToError(e);
                request = requestResponse.request();
            }
        }
        else
        {
            request = requestResponse.request();
        }

        return request;
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse)
    {
        this.requestResponse = requestResponse;

        // Parse the JSON-RPC request body
        String requestBody = requestResponse.request().bodyToString();
        JsonNode jsonRequest;

        try {
            jsonRequest = objectMapper.readTree(requestBody); // Parse JSON with Jackson
        } catch (Exception e) {
            logging.logToError("Invalid JSON-RPC request: " + e.getMessage());
            return;
        }

        // Check if the method is eth_call
        if (jsonRequest.has("method") && jsonRequest.get("method").asText().equals("eth_call")) {
            // Extract the "params" array and retrieve the "to" field (the contract address)
            JsonNode params = jsonRequest.get("params");
            if (params != null && params.isArray() && params.size() > 0) {
                JsonNode callParams = params.get(0);
                if (callParams.has("to")) {
                    String contractAddress = callParams.get("to").asText();
                    String inputData = callParams.has("data") ? callParams.get("data").asText() : null;

                    if (inputData != null && !inputData.isEmpty()) {
                        // Fetch the chain ID and then decode the input data
                        getChainAndDecodeInputAsync(requestResponse, contractAddress, inputData);
                    }
                }
            }
        }
    }

    /**
     * Asynchronously gets the chain ID with JSON-RPC call to the same host and then calls decodeInputAsync.
     */
    private void getChainAndDecodeInputAsync(HttpRequestResponse requestResponse, String contractAddress, String inputData) {
        new SwingWorker<Integer, Void>() {
            @Override
            protected Integer doInBackground() throws Exception {
                return getChainIdFromEndpoint(requestResponse);
            }

            @Override
            protected void done() {
                try {
                    int chainId = get();
                    if (chainId != -1) {
                        // Proceed to decode the input data
                        decodeInputAsync(chainId, contractAddress, inputData, requestResponse.request().url());
                    } else {
                        logging.logToError("Error fetching chain ID");
                    }
                } catch (Exception e) {
                    logging.logToError("Error fetching chain ID: " + e.getMessage());
                }
            }
        }.execute();
    }

    /**
     * Asynchronously decodes the input data using Web3DataDecoder.
     */
    private void decodeInputAsync(int chainId, String contractAddress, String inputData, String rpcUrl) {
        new SwingWorker<Map<String, Object>, Void>() {

            @Override
            protected Map<String, Object> doInBackground() throws Exception {
                // Get the chain info
                ChainInfo chainInfo = config.getChain(chainId);

                // Initialize the AbiProvider
                AbiProvider abiProvider = new AbiProvider(api, chainId, chainInfo.getExplorer(), chainInfo.getExplorerAPIKey());

                // Initialize the ProxyDetector
                ProxyDetector proxyDetector = new ProxyDetector(api, rpcUrl);

                logging.logToOutput("1. Decoding input data for contract: " + contractAddress);
                // Initialize the Web3DataDecoder
                web3DataDecoder = new Web3DataDecoder(proxyDetector, abiProvider, logging);
                logging.logToOutput("2. Decoding input data for contract: " + contractAddress);

                // Decode the input data
                Map<String, Object> decodedData = web3DataDecoder.decodeInput(contractAddress, inputData);
                logging.logToOutput("3. DecodedData: " + decodedData);

                // Store the ABI JSON for re-encoding
                abiJson = web3DataDecoder.getLastAbi();

                // Store the function signature
                functionSignature = (String) decodedData.get("function");

                return decodedData;
            }

            @Override
            protected void done() {
                try {
                    Map<String, Object> decodedData = get();

                    // Create a LinkedHashMap to maintain order of elements
                    Map<String, Object> orderedOutput = new LinkedHashMap<>();
                    orderedOutput.put("to", contractAddress); // Add 'to' first
                    orderedOutput.put("function", decodedData.get("function")); // Add 'function'
                    orderedOutput.put("args", decodedData.get("args")); // Add 'args'

                    // Convert the result to JSON and display it
                    String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(orderedOutput);
                    requestEditor.setContents(byteArray(jsonOutput.getBytes()));

                    // Generate a request key and store function signature and abiJson
                    String requestKey = generateRequestKey(requestResponse.request());
                    RequestContextStore.storeFunctionSignature(requestKey, functionSignature);
                    RequestContextStore.storeAbiJson(requestKey, abiJson);

                } catch (Exception e) {
                    logging.logToError("Error decoding input data: " + e.getMessage());
                    requestEditor.setContents(byteArray(("Error decoding input data for contract: " + contractAddress).getBytes()));
                }
            }
        }.execute();
    }

    /**
     * Generates a unique key for the request based on its URL and body.
     */
    private String generateRequestKey(HttpRequest request) {
        // Use the request's URL and body to generate a key
        String keyData = request.url() + request.bodyToString();
        return Integer.toString(keyData.hashCode());
    }

    /**
     * Retrieves the chain ID for the given HttpRequestResponse.
     * Utilizes caching to avoid redundant network requests.
     *
     * @param requestResponse The HttpRequestResponse object containing the request.
     * @return The chain ID if successful, or -1 if an error occurs.
     */
    private int getChainIdFromEndpoint(HttpRequestResponse requestResponse) {
        // Extract the request from the requestResponse
        HttpRequest request = requestResponse.request();

        // Obtain the full URL (including hostname and path) as the cache key
        String url = request.url();

        // Check if the chainId for this URL is already cached
        if (chainIdCache.containsKey(url)) {
            int cachedChainId = chainIdCache.get(url);
            return cachedChainId;
        }

        // If not cached, proceed to send the eth_chainId request
        HttpRequest chainRequest = request.withBody("{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\",\"id\":1}");

        // Send the request and get the response
        HttpRequestResponse chainRequestResponse;
        try {
            chainRequestResponse = api.http().sendRequest(chainRequest);
        } catch (Exception e) {
            logging.logToError("Failed to send eth_chainId request for URL " + url + ": " + e.getMessage());
            return -1;
        }

        String responseBody = chainRequestResponse.response().bodyToString();

        // Parse the JSON response
        JsonNode jsonResponse;
        try {
            jsonResponse = objectMapper.readTree(responseBody);
        } catch (Exception e) {
            logging.logToError("Invalid JSON-RPC response for URL " + url + ": " + e.getMessage());
            return -1;
        }

        // Check if the response contains the chain ID
        if (jsonResponse.has("result")) {
            String hexChainId = jsonResponse.get("result").asText(); // e.g., "0x1"
            try {
                if (hexChainId.length() < 3 || !hexChainId.startsWith("0x")) {
                    logging.logToError("Unexpected chain ID format for URL " + url + ": " + hexChainId);
                    return -1;
                }
                int chainId = Integer.parseInt(hexChainId.substring(2), 16); // Convert hex to decimal
                // Store the chainId in the cache
                chainIdCache.put(url, chainId);
                return chainId;
            } catch (NumberFormatException | StringIndexOutOfBoundsException ex) {
                logging.logToError("Error parsing chain ID for URL " + url + ": " + ex.getMessage());
                return -1;
            }
        } else {
            logging.logToError("Chain ID not found in response for URL " + url + ": " + responseBody);
            return -1;
        }
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse)
    {
        HttpRequest request = requestResponse.request();

        // Check if the body contains typical JSON-RPC fields
        boolean isJsonRpc = request.bodyToString().contains("\"jsonrpc\"")
                && request.bodyToString().contains("\"method\"");

        return isJsonRpc;
    }

    @Override
    public String caption()
    {
        return "Web3 Request";
    }

    @Override
    public Component uiComponent()
    {
        return requestEditor.uiComponent();
    }

    @Override
    public Selection selectedData()
    {
        return requestEditor.selection().orElse(null);
    }

    @Override
    public boolean isModified()
    {
        return requestEditor.isModified();
    }
}
