package com.nccgroup.web3decoder;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.logging.Logging;

import java.util.Map;
import java.awt.Component;
import javax.swing.SwingWorker;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.nccgroup.web3decoder.decoder.Web3DataDecoder;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import static burp.api.montoya.core.ByteArray.byteArray;

public class Web3ResponseEditor implements ExtensionProvidedHttpResponseEditor {
    private final RawEditor responseEditor;
    private final MontoyaApi api;
    private final ExtensionConfig config;
    private final Logging logging;
    private final ObjectMapper objectMapper;
    private HttpRequestResponse requestResponse;
    private String functionSignature; // Function signature obtained from request decoding
    private Web3DataDecoder web3DataDecoder;
    private String abiJson; // ABI JSON obtained from request decoding

    public Web3ResponseEditor(MontoyaApi api, ExtensionConfig config, EditorCreationContext creationContext) {
        this.api = api;
        this.config = config;
        this.logging = api.logging();
        this.objectMapper = new ObjectMapper();

        responseEditor = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
    }

    @Override
    public HttpResponse getResponse() {
        return requestResponse.response();
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.requestResponse = requestResponse;

        // Retrieve the function signature and ABI JSON from the RequestContextStore
        String requestKey = generateRequestKey(requestResponse.request());
        functionSignature = RequestContextStore.getFunctionSignature(requestKey);
        abiJson = RequestContextStore.getAbiJson(requestKey);

        if (functionSignature != null && abiJson != null) {
            web3DataDecoder = new Web3DataDecoder(null, null, logging); // No need for ProxyDetector and AbiProvider here
            web3DataDecoder.setLastAbiJson(abiJson); // Set the ABI JSON

            // Proceed to decode the response
            decodeResponseAsync();
        } else {
            responseEditor.setContents(byteArray("No function signature or ABI available for decoding.".getBytes()));
        }
    }

    private void decodeResponseAsync() {
        new SwingWorker<Map<String, Object>, Void>() {
            @Override
            protected Map<String, Object> doInBackground() throws Exception {
                String responseBody = requestResponse.response().bodyToString();
                JsonNode jsonResponse = objectMapper.readTree(responseBody);

                if (jsonResponse.has("result")) {
                    String resultData = jsonResponse.get("result").asText();
                    if (resultData != null && !resultData.isEmpty()) {
                        return web3DataDecoder.decodeOutput(functionSignature, resultData);
                    }
                }
                return null;
            }

            @Override
            protected void done() {
                try {
                    Map<String, Object> decodedOutput = get();
                    if (decodedOutput != null) {
                        String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(decodedOutput);
                        responseEditor.setContents(byteArray(jsonOutput.getBytes()));
                    } else {
                        responseEditor.setContents(byteArray("No result to decode.".getBytes()));
                    }
                } catch (Exception e) {
                    logging.logToError("Error decoding response: " + e.getMessage());
                    responseEditor.setContents(byteArray(("Error decoding response").getBytes()));
                }
            }
        }.execute();
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        // Determine if this editor should be enabled for the given response
        // Enable if the response has a "result" field and if the functionSignature and abiJson are available
        // HttpResponse response = requestResponse.response();

        // // Check if the body contains typical JSON-RPC fields
        // boolean isJsonRpc = response.bodyToString().contains("\"result\"");

        // return isJsonRpc;

        String requestKey = generateRequestKey(requestResponse.request());
        functionSignature = RequestContextStore.getFunctionSignature(requestKey);
        abiJson = RequestContextStore.getAbiJson(requestKey);

        // if (functionSignature == null || abiJson == null) {
        //     return false;
        // }

        try {
            String responseBody = requestResponse.response().bodyToString();
            JsonNode jsonResponse = objectMapper.readTree(responseBody);
            return jsonResponse.has("result");
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String caption() {
        return "Web3 Response";
    }

    @Override
    public Component uiComponent() {
        return responseEditor.uiComponent();
    }

    @Override
    public Selection selectedData() {
        return responseEditor.selection().orElse(null);
    }

    private String generateRequestKey(HttpRequest request) {
        // Use the request's URL and body to generate a key
        String keyData = request.url() + request.bodyToString();
        return Integer.toString(keyData.hashCode());
    }

    @Override
    public boolean isModified() {
        return responseEditor.isModified();
    }
}
