package com.nccgroup.web3decoder;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.EditorMode;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.utilities.Base64EncodingOptions;
import burp.api.montoya.utilities.Base64Utils;
import burp.api.montoya.utilities.URLUtils;
import burp.api.montoya.logging.Logging;

import java.awt.*;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Optional;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;


import javax.swing.SwingWorker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nccgroup.web3decoder.decoder.ABIInputDecoder;
import com.nccgroup.web3decoder.etherscan.EtherscanAPI;
import com.nccgroup.web3decoder.persistence.ChainInfo;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import static burp.api.montoya.core.ByteArray.byteArray;
import com.fasterxml.jackson.core.type.TypeReference;


import org.web3j.utils.Numeric;


class Web3Editor implements ExtensionProvidedHttpRequestEditor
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
    private ParsedHttpParameter parsedHttpParameter;
    private String abiJson; // Store the ABI JSON


    Web3Editor(MontoyaApi api, ExtensionConfig config, EditorCreationContext creationContext)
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
                ObjectMapper objectMapper = new ObjectMapper();
                Map<String, Object> editedData = objectMapper.readValue(editedContent, new TypeReference<Map<String, Object>>() {});

                // Extract the function name and arguments
                String functionSignature = (String) editedData.get("function");
                Map<String, Object> args = (Map<String, Object>) editedData.get("args");

                // Re-encode the function call
                String encodedFunction = ABIInputDecoder.encodeInput(abiJson, functionSignature, args);

                // Update the "data" field in the JSON-RPC request
                String requestBody = requestResponse.request().bodyToString();
                Map<String, Object> jsonRequest = objectMapper.readValue(requestBody, new TypeReference<Map<String, Object>>() {});
                Map<String, Object> callParams = (Map<String, Object>) ((List<?>) jsonRequest.get("params")).get(0);
                callParams.put("data", encodedFunction);

                // Update the request body
                String updatedRequestBody = objectMapper.writeValueAsString(jsonRequest);
                request = requestResponse.request().withBody(updatedRequestBody);
            } catch (Exception e) {
                logging.logToError("Error re-encoding function: " + e.getMessage());
                // logToError stack trace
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

                    // Fetch the ABI and decode the function call using the ABI
                    getChainAndDecodeFunctionFromAbiAsync(requestResponse, contractAddress, callParams);
                }
            }
        }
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
            //logging.logToOutput("Retrieved Chain ID from cache for URL: " + url + " -> Chain ID: " + cachedChainId);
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

        HttpResponse chainResponse = chainRequestResponse.response();

        // Parse the JSON response
        JsonNode jsonResponse;
        try {
            jsonResponse = objectMapper.readTree(chainResponse.bodyToString());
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
                logging.logToOutput("Cached Chain ID for URL: " + url + " -> Chain ID: " + chainId);
                return chainId;
            } catch (NumberFormatException | StringIndexOutOfBoundsException ex) {
                logging.logToError("Error parsing chain ID for URL " + url + ": " + ex.getMessage());
                return -1;
            }
        } else {
            logging.logToError("Chain ID not found in response for URL " + url + ": " + chainResponse.bodyToString());
            return -1;
        }
    }
 
    // Asynchronously gets the chain ID with json-rpc call to the same host and then call decodeFunctionFromAbiAsync
    private void getChainAndDecodeFunctionFromAbiAsync(HttpRequestResponse requestResponse, String contractAddress, JsonNode callParams) {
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
                        // Fetch the ABI and decode the function call using the ABI
                        decodeFunctionFromAbiAsync(chainId, contractAddress, callParams);
                    } else {
                        logging.logToError("Error fetching chain ID");
                    }
                } catch (Exception e) {
                    logging.logToError("Error fetching chain ID: " + e.getMessage());
                }
            }
        }.execute();
    }

    // Asynchronous ABI fetch and function decode
    private void decodeFunctionFromAbiAsync(int chainId, String contractAddress, JsonNode callParams) {

        // TODO: Get the chain ID with a json-rpc call

        ChainInfo chainInfo = config.getChain(chainId);

        EtherscanAPI etherscanApi = new EtherscanAPI(api, 
                                                     chainId, 
                                                     chainInfo.getExplorer(),
                                                     chainInfo.getExplorerAPIKey()); 
        new SwingWorker<Optional<String>, Void>() {

            @Override
            protected Optional<String> doInBackground() throws Exception {
                // Fetch ABI in the background
                return etherscanApi.getAbi(contractAddress);
            }

            @Override
            protected void done() {
                try {
                    // Once the ABI is fetched, decode the function call
                    Optional<String> abi = get();
                    if (abi.isPresent()) {
                        String inputData = callParams.get("data").asText();

                        abiJson = abi.get(); // Store the ABI JSON for re-encoding

                        // Decode the input data using ABIInputDecoder
                        Map<String, Object> decodedData = ABIInputDecoder.decodeInput(abiJson, inputData);

                        // Create a LinkedHashMap to maintain order of elements
                        Map<String, Object> orderedOutput = new LinkedHashMap<>();
                        orderedOutput.put("to", contractAddress); // Add 'to' first
                        orderedOutput.put("function", decodedData.get("function")); // Add 'function'
                        orderedOutput.put("args", decodedData.get("args")); // Add 'args'

                        // Convert the result to JSON and print it
                        String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(orderedOutput);
                        requestEditor.setContents(byteArray(jsonOutput.getBytes()));
                    } else {
                        requestEditor.setContents(byteArray(("ABI not found for contract: " + contractAddress).getBytes()));
                    }
                } catch (Exception e) {
                    logging.logToError("Error fetching or decoding ABI: " + e.getMessage());
                    requestEditor.setContents(byteArray(("Error decoding ABI for contract: " + contractAddress).getBytes()));
                }
            }
        }.execute();
    }


    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse)
    {
        HttpRequest request = requestResponse.request();

        // Check if the body contains typical JSON-RPC fields
        boolean isJsonRpc = request.hasParameter("jsonrpc", HttpParameterType.JSON)
                            && request.hasParameter("method", HttpParameterType.JSON);

        return isJsonRpc;
    }

    @Override
    public String caption()
    {
        return "Web3";
    }

    @Override
    public Component uiComponent()
    {
        return requestEditor.uiComponent();
    }

    @Override
    public Selection selectedData()
    {
        return requestEditor.selection().isPresent() ? requestEditor.selection().get() : null;
    }

    @Override
    public boolean isModified()
    {
        return requestEditor.isModified();
    }
}
