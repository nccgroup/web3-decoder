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

import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.swing.SwingWorker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nccgroup.web3decoder.decoder.Web3DataDecoder;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import static burp.api.montoya.core.ByteArray.byteArray;

public class Web3ResponseEditor implements ExtensionProvidedHttpResponseEditor {
    private static final String STATUS_DECODED = "decoded";
    private static final String STATUS_SKIPPED = "skipped";
    private static final String STATUS_ERROR = "error";

    private final RawEditor responseEditor;
    private final Logging logging;
    private final ObjectMapper objectMapper;
    private HttpRequestResponse requestResponse;

    public Web3ResponseEditor(MontoyaApi api, ExtensionConfig config, EditorCreationContext creationContext) {
        this.logging = api.logging();
        this.objectMapper = new ObjectMapper();
        this.responseEditor = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
    }

    @Override
    public HttpResponse getResponse() {
        return requestResponse != null ? requestResponse.response() : null;
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.requestResponse = requestResponse;

        if (requestResponse == null || requestResponse.request() == null || requestResponse.response() == null) {
            responseEditor.setContents(byteArray("No request/response context available for decoding.".getBytes()));
            return;
        }

        String requestKey = generateRequestKey(requestResponse.request());
        if (requestKey == null || !RequestContextStore.hasAnyContext(requestKey)) {
            responseEditor.setContents(byteArray("No function signature or ABI available for decoding.".getBytes()));
            return;
        }

        decodeResponseAsync(requestKey);
    }

    private void decodeResponseAsync(String requestKey) {
        new SwingWorker<Object, Void>() {
            @Override
            protected Object doInBackground() throws Exception {
                String responseBody = requestResponse.response().bodyToString();
                JsonNode responseRoot = objectMapper.readTree(responseBody);

                if (responseRoot == null) {
                    return null;
                }

                if (responseRoot.isArray()) {
                    return decodeBatchResponse(responseRoot, requestKey);
                }

                if (!responseRoot.isObject()) {
                    return null;
                }

                RequestContextStore.ContextEntry context = resolveContext(requestKey, responseRoot, 0);
                if (context == null || !responseRoot.has("result")) {
                    return null;
                }

                String resultData = responseRoot.get("result").asText();
                if (resultData == null || resultData.isEmpty()) {
                    return null;
                }

                Web3DataDecoder decoder = new Web3DataDecoder(null, null, logging);
                decoder.setLastAbiJson(context.abiJson());
                return decoder.decodeOutput(context.functionSignature(), resultData);
            }

            @Override
            protected void done() {
                try {
                    Object decoded = get();
                    if (decoded == null) {
                        responseEditor.setContents(byteArray("No result to decode.".getBytes()));
                        return;
                    }

                    String jsonOutput = objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(decoded);
                    responseEditor.setContents(byteArray(jsonOutput.getBytes()));
                } catch (Exception e) {
                    logging.logToError("Error decoding response: " + e.getMessage());
                    responseEditor.setContents(byteArray("Error decoding response".getBytes()));
                }
            }
        }.execute();
    }

    private List<Map<String, Object>> decodeBatchResponse(JsonNode responseArray, String requestKey) {
        List<Map<String, Object>> rows = new ArrayList<>();
        int index = 0;

        for (JsonNode item : responseArray) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("index", index);

            if (item != null && item.has("id") && !item.get("id").isNull()) {
                row.put("id", item.get("id").asText());
            }

            if (item == null || !item.isObject()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Entry is not a JSON object.");
                rows.add(row);
                index++;
                continue;
            }

            if (!item.has("result")) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "JSON-RPC response does not include result.");
                rows.add(row);
                index++;
                continue;
            }

            RequestContextStore.ContextEntry context = resolveContext(requestKey, item, index);
            if (context == null) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "No decode context found for this response item.");
                rows.add(row);
                index++;
                continue;
            }

            String resultData = item.get("result").asText();
            if (resultData == null || resultData.isEmpty()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Empty result field.");
                rows.add(row);
                index++;
                continue;
            }

            try {
                Web3DataDecoder decoder = new Web3DataDecoder(null, null, logging);
                decoder.setLastAbiJson(context.abiJson());
                Map<String, Object> decoded = decoder.decodeOutput(context.functionSignature(), resultData);
                row.put("status", STATUS_DECODED);
                row.put("function", context.functionSignature());
                row.put("output", decoded.get("output"));
            } catch (Exception e) {
                row.put("status", STATUS_ERROR);
                row.put("reason", e.getMessage());
            }

            rows.add(row);
            index++;
        }

        return rows;
    }

    private RequestContextStore.ContextEntry resolveContext(String requestKey, JsonNode responseItem, int index) {
        if (responseItem != null && responseItem.has("id") && !responseItem.get("id").isNull()) {
            RequestContextStore.ContextEntry byId = RequestContextStore.getContext(requestKey, "id:" + responseItem.get("id").asText());
            if (byId != null) {
                return byId;
            }
        }

        RequestContextStore.ContextEntry byIndex = RequestContextStore.getContext(requestKey, "index:" + index);
        if (byIndex != null) {
            return byIndex;
        }

        return RequestContextStore.getLegacyContext(requestKey);
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        if (requestResponse == null || requestResponse.request() == null || requestResponse.response() == null) {
            return false;
        }

        String requestKey = generateRequestKey(requestResponse.request());
        if (requestKey == null || !RequestContextStore.hasAnyContext(requestKey)) {
            return false;
        }

        try {
            JsonNode jsonResponse = objectMapper.readTree(requestResponse.response().bodyToString());
            if (jsonResponse == null) {
                return false;
            }

            if (jsonResponse.isObject()) {
                return jsonResponse.has("result") && resolveContext(requestKey, jsonResponse, 0) != null;
            }

            if (jsonResponse.isArray()) {
                int index = 0;
                for (JsonNode item : jsonResponse) {
                    if (item != null && item.isObject() && item.has("result") && resolveContext(requestKey, item, index) != null) {
                        return true;
                    }
                    index++;
                }
            }
        } catch (Exception e) {
            return false;
        }

        return false;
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
        if (request == null) {
            return null;
        }
        String keyData = request.url() + request.bodyToString();
        return Integer.toString(keyData.hashCode());
    }

    @Override
    public boolean isModified() {
        return responseEditor.isModified();
    }
}
