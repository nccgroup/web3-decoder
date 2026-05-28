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
import com.nccgroup.web3decoder.detection.DetectedAbiStore;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Annotates history rows with the decoded Web3 function name (a multicall's inner
 * calls, never the wrapper; a yellow highlight for raw transactions).
 *
 * <p><b>Why this is synchronous:</b> Burp snapshots a row's annotations at the moment
 * the handler returns and does <em>not</em> retain the returned {@link Annotations}
 * object, so mutating it later from a background thread has no effect on the recorded
 * row. The note must therefore be computed and applied before returning. To keep that
 * affordable, identical requests are served from {@link #noteCache}, and once a
 * contract's ABI is fetched it is cached by {@link Web3RequestContextDecoder} /
 * AbiProvider — so only the first call to a new contract pays a network round-trip,
 * and Etherscan calls remain throttled by the shared rate limiter.
 */
public class Web3HistoryAnnotator implements HttpHandler {

    private static final int NOTE_CACHE_LIMIT = 5000;

    private final ExtensionConfig config;
    private final Logging logging;
    private final Web3RequestContextDecoder decoder;
    private final Map<String, AnnotationNoteBuilder.Result> noteCache = new ConcurrentHashMap<>();

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config) {
        this(api, config, null);
    }

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config, DetectedAbiStore detectedAbiStore) {
        this.config = config;
        this.logging = api.logging();
        this.decoder = new Web3RequestContextDecoder(api, config, api.logging(), detectedAbiStore);
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        if (!config.isHistoryAnnotationEnabled()
                || requestToBeSent.toolSource().isFromTool(ToolType.EXTENSIONS)
                || !Web3RequestSniffer.isCandidate(requestToBeSent.bodyToString())) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }

        String key = Web3RequestContextDecoder.requestKey(requestToBeSent);
        AnnotationNoteBuilder.Result result = (key == null) ? null : noteCache.get(key);
        if (result == null) {
            result = decodeNote(requestToBeSent, key);
            if (key != null) {
                if (noteCache.size() >= NOTE_CACHE_LIMIT) {
                    noteCache.clear();
                }
                noteCache.put(key, result);
            }
        }

        Annotations annotations = requestToBeSent.annotations();
        annotations.setNotes(result.notes());
        if (result.isRawTransaction()) {
            annotations.setHighlightColor(HighlightColor.YELLOW);
        }
        return RequestToBeSentAction.continueWith(requestToBeSent, annotations);
    }

    private AnnotationNoteBuilder.Result decodeNote(HttpRequest request, String key) {
        try {
            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse());
            List<Map<String, Object>> rows = decoder.decodeAndStore(rr, key);
            return AnnotationNoteBuilder.build(rows);
        } catch (Exception e) {
            logging.logToError("Annotation decode failed: " + e.getMessage());
            return new AnnotationNoteBuilder.Result("web3: (decode error)", false);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
