package com.nccgroup.web3decoder.annotation;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;

import com.nccgroup.web3decoder.Web3RequestContextDecoder;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Non-blocking history annotation. The traffic-path method does only cheap string work:
 * it sets a placeholder note and enqueues a background job. A single background thread
 * runs the existing {@link Web3RequestContextDecoder} decode (which goes through the
 * Etherscan rate limiter) and rewrites the note via the mutable {@link Annotations}.
 */
public class Web3HistoryAnnotator implements HttpHandler {

    private final ExtensionConfig config;
    private final Logging logging;
    private final Web3RequestContextDecoder decoder;

    // One background worker => naturally serialized, so the rate limiter spaces calls.
    // Bounded queue with discard so a flood of traffic can never exhaust memory; dropped
    // rows simply keep their placeholder until seen again.
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(1000),
            r -> { Thread t = new Thread(r, "web3-annotator"); t.setDaemon(true); return t; },
            new ThreadPoolExecutor.DiscardPolicy());

    // Avoid decoding the same request twice while one is already queued/in-flight.
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config) {
        this.config = config;
        this.logging = api.logging();
        this.decoder = new Web3RequestContextDecoder(api, config, api.logging());
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        if (!config.isHistoryAnnotationEnabled()
                || requestToBeSent.toolSource().isFromTool(ToolType.EXTENSIONS)
                || !Web3RequestSniffer.isCandidate(requestToBeSent.bodyToString())) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }

        final HttpRequest request = requestToBeSent;
        final String key = Web3RequestContextDecoder.requestKey(request);
        final Annotations annotations = requestToBeSent.annotations();
        annotations.setNotes("web3: …"); // placeholder, replaced by the background job

        if (key != null && inFlight.add(key)) {
            executor.execute(() -> resolveAndAnnotate(request, key, annotations));
        }
        return RequestToBeSentAction.continueWith(requestToBeSent, annotations);
    }

    private void resolveAndAnnotate(HttpRequest request, String key, Annotations annotations) {
        try {
            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse());
            List<Map<String, Object>> rows = decoder.decodeAndStore(rr, key);
            AnnotationNoteBuilder.Result result = AnnotationNoteBuilder.build(rows);
            annotations.setNotes(result.notes());
            if (result.isRawTransaction()) {
                annotations.setHighlightColor(HighlightColor.YELLOW);
            }
        } catch (Exception e) {
            logging.logToError("Annotation decode failed: " + e.getMessage());
        } finally {
            inFlight.remove(key);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
