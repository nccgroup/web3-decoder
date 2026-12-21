package com.nccgroup.web3decoder.detection;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.logging.Logging;

import java.util.List;

/**
 * Runs ABI detection on every text-bearing HTTP response that passes through Burp,
 * independent of {@link AbiDetectionScanCheck}. Burp Pro's Live Audit deduplicates
 * identical requests and will skip the passive scan check on a JS asset it has
 * already seen, which means after the user manually deletes a detected ABI from the
 * panel, reloading the dApp would never re-populate the {@link DetectedAbiStore}.
 * This handler closes that gap by re-running detection on every response.
 *
 * <p>Issue reporting belongs to {@link AbiDetectionScanCheck} alone, so each response
 * produces at most one site-map issue. This handler only stores ABIs and annotates
 * the history row.
 *
 * <p>{@link ResponseScanFilter} runs first, so binary assets and oversized bodies
 * are rejected before the body is copied into a String.
 */
public final class AbiDetectionHttpHandler implements HttpHandler {

    private final DetectedAbiStore store;
    private final Logging logging;

    public AbiDetectionHttpHandler(MontoyaApi api, DetectedAbiStore store) {
        this.store = store;
        this.logging = api.logging();
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        return RequestToBeSentAction.continueWith(requestToBeSent);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        try {
            if (store == null
                    || responseReceived == null
                    || responseReceived.toolSource().isFromTool(ToolType.EXTENSIONS)
                    || !ResponseScanFilter.shouldScan(responseReceived)) {
                return ResponseReceivedAction.continueWith(responseReceived);
            }
            String body = responseReceived.bodyToString();
            if (body == null || body.isEmpty()) {
                return ResponseReceivedAction.continueWith(responseReceived);
            }
            List<DetectedAbi> found = AbiDetectionPipeline.detect(body);
            if (found.isEmpty()) {
                return ResponseReceivedAction.continueWith(responseReceived);
            }

            // Annotate the history row so the user can see at a glance which responses
            // carry ABIs. Annotate on every detection (even duplicates), since each
            // response is its own history row and the visual signal is per-row.
            Annotations annotations = responseReceived.annotations();
            String detectedNote = "web3: " + found.size() + " ABI" + (found.size() == 1 ? "" : "s") + " detected";
            String existing = annotations.notes();
            annotations.setNotes((existing == null || existing.isEmpty())
                    ? detectedNote
                    : existing + " | " + detectedNote);

            HttpRequest initiating = responseReceived.initiatingRequest();
            String url = initiating != null ? initiating.url() : "";
            int newlyAdded = 0;
            for (DetectedAbi abi : found) {
                if (store.saveIfNew(abi, url)) newlyAdded++;
            }
            if (newlyAdded > 0) {
                logging.logToOutput("Web3 Decoder: detected " + newlyAdded
                        + " new ABI(s) via HTTP handler from " + url);
            }

            return ResponseReceivedAction.continueWith(responseReceived, annotations);
        } catch (Exception e) {
            // Detection must never break the HTTP flow.
            logging.logToError("AbiDetectionHttpHandler error: " + e.getMessage());
        }
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
