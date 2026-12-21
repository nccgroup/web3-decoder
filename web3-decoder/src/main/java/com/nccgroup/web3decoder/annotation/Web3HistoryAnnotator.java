package com.nccgroup.web3decoder.annotation;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import com.nccgroup.web3decoder.Web3RequestContextDecoder;
import com.nccgroup.web3decoder.detection.DetectedAbiStore;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Annotates Proxy history rows with the decoded Web3 function name.
 *
 * <p>The proxy handler does no slow work: it records the proxy message ID and
 * hands the decode (which may hit the network for chain id, Etherscan ABI, 4byte
 * signature, or proxy implementation slots) to a background executor. A finished
 * decode is queued in {@link PendingHistoryAnnotations} under that message ID. One
 * resolver thread then writes every queued annotation onto its
 * {@link ProxyHttpRequestResponse} in a single cheap history pass, retrying on a
 * timer (never by sleeping in a worker) while a row has not appeared yet.
 *
 * <p>The key is the proxy handler's message ID, which is the proxy's own counter and
 * is expected to equal {@link ProxyHttpRequestResponse#id()}. Before writing, the
 * row's URL and body are compared with the decoded request, so if the two IDs ever
 * disagree the annotation is skipped (and logged once) rather than written to the
 * wrong row. {@code HttpResponseReceived.messageId()} from an {@code HttpHandler}
 * is not used: it is Burp's global counter, bumped by every tool, and drifts away
 * from history IDs.
 *
 * <p>Annotations returned via {@code continueWith(..., annotations)} are
 * snapshotted at handler return, which is why this class writes to the live
 * history row instead.
 */
public class Web3HistoryAnnotator implements ProxyResponseHandler {

    private static final int NOTE_CACHE_LIMIT = 5000;
    private static final int WORKER_QUEUE_CAPACITY = 1024;
    private static final int MAX_PENDING_ANNOTATIONS = 2048;
    private static final int MAX_RESOLVE_ATTEMPTS = 10;
    private static final long RESOLVE_DELAY_MS = 200L;
    private static final long IDLE_THREAD_KEEPALIVE_SECONDS = 30L;
    private static final long SHUTDOWN_TIMEOUT_SECONDS = 2L;

    private final ExtensionConfig config;
    private final Logging logging;
    private final Web3RequestContextDecoder decoder;
    private final Map<String, AnnotationNoteBuilder.Result> noteCache = new ConcurrentHashMap<>();
    private final ThreadPoolExecutor decodeExecutor;
    private final ScheduledThreadPoolExecutor resolveExecutor;
    private final PendingHistoryAnnotations pending;
    private final AtomicBoolean resolveScheduled = new AtomicBoolean();

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config) {
        this(api, config, null);
    }

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config, DetectedAbiStore detectedAbiStore) {
        this.config = config;
        this.logging = api.logging();
        this.decoder = new Web3RequestContextDecoder(api, config, api.logging(), detectedAbiStore);
        this.pending = new PendingHistoryAnnotations(
                filter -> api.proxy().history(filter),
                MAX_PENDING_ANNOTATIONS, MAX_RESOLVE_ATTEMPTS, logging::logToOutput);
        this.decodeExecutor = newDecodeExecutor();
        this.resolveExecutor = newResolveExecutor();
    }

    /**
     * Worker threads are non-daemon: the extension's unloading handler calls
     * {@link #shutdown()}, which lets in-flight tasks finish. Idle threads time out,
     * so nothing lingers between bursts.
     */
    private static ThreadFactory namedThreads(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(false);
            return t;
        };
    }

    private static ThreadPoolExecutor newDecodeExecutor() {
        ThreadPoolExecutor exec = new ThreadPoolExecutor(
                1, 2, IDLE_THREAD_KEEPALIVE_SECONDS, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(WORKER_QUEUE_CAPACITY),
                namedThreads("web3-decoder-annotator"),
                new ThreadPoolExecutor.DiscardOldestPolicy());
        exec.allowCoreThreadTimeOut(true);
        return exec;
    }

    private static ScheduledThreadPoolExecutor newResolveExecutor() {
        ScheduledThreadPoolExecutor exec =
                new ScheduledThreadPoolExecutor(1, namedThreads("web3-decoder-history-resolver"));
        exec.setKeepAliveTime(IDLE_THREAD_KEEPALIVE_SECONDS, TimeUnit.SECONDS);
        exec.allowCoreThreadTimeOut(true);
        exec.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
        exec.setRemoveOnCancelPolicy(true);
        return exec;
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse interceptedResponse) {
        try {
            if (config.isHistoryAnnotationEnabled()) {
                HttpRequest request = interceptedResponse.initiatingRequest();
                if (request != null && Web3RequestSniffer.isCandidate(request.bodyToString())) {
                    int messageId = interceptedResponse.messageId();
                    decodeExecutor.execute(() -> decode(messageId, request));
                }
            }
        } catch (RejectedExecutionException ignored) {
            // Executor shut down (extension unloading): drop this annotation request.
        } catch (Exception e) {
            logging.logToError("Web3 history annotation: " + e.getMessage());
        }
        return ProxyResponseReceivedAction.continueWith(interceptedResponse);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse interceptedResponse) {
        return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
    }

    private void decode(int messageId, HttpRequest request) {
        try {
            // Sniff the raw body up-front: if it unambiguously identifies the method as
            // eth_sendRawTransaction, the row deserves the yellow highlight regardless of
            // whether the JSON parse / RLP decode that follows produces a useful row. That
            // covers requests where decodeAndStore returns an empty list (malformed JSON,
            // unexpected envelope, decoder I/O failure) — without it the highlight silently
            // disappears even though the method is obvious from the body.
            String bodyText = request.bodyToString();
            boolean bodyMentionsRawTx = bodyText != null && bodyText.contains("eth_sendRawTransaction");

            String key = Web3RequestContextDecoder.requestKey(request);
            AnnotationNoteBuilder.Result result = (key == null) ? null : noteCache.get(key);
            if (result == null) {
                HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse());
                List<Map<String, Object>> rows = decoder.decodeAndStore(rr, key);
                result = AnnotationNoteBuilder.build(rows);
                if (key != null) {
                    if (noteCache.size() >= NOTE_CACHE_LIMIT) {
                        noteCache.clear();
                    }
                    noteCache.put(key, result);
                }
            }

            PendingHistoryAnnotations.Annotation annotation = new PendingHistoryAnnotations.Annotation(
                    request.url(),
                    bodyText == null ? "" : bodyText,
                    result.notes(),
                    result.isRawTransaction() || bodyMentionsRawTx);
            if (pending.add(messageId, annotation)) {
                scheduleResolve();
            }
        } catch (Exception e) {
            logging.logToError("Async annotation failed: " + e.getMessage());
        }
    }

    /** Arms one resolver pass, unless one is already waiting to run. */
    private void scheduleResolve() {
        if (!resolveScheduled.compareAndSet(false, true)) return;
        try {
            resolveExecutor.schedule(this::resolvePending, RESOLVE_DELAY_MS, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            resolveScheduled.set(false); // unloading
        }
    }

    private void resolvePending() {
        // Clear the flag first: anything queued during this pass arms the next one.
        resolveScheduled.set(false);
        try {
            pending.resolveOnce();
        } catch (Exception e) {
            logging.logToError("Web3 history annotation: " + e.getMessage());
        } finally {
            if (!pending.isEmpty()) {
                scheduleResolve();
            }
        }
    }

    /**
     * Called from the extension's unloading handler. Decodes that have not started
     * are dropped; tasks already running get a short grace period
     * ({@code SHUTDOWN_TIMEOUT_SECONDS}) to finish before they are interrupted.
     */
    public void shutdown() {
        decodeExecutor.shutdown();
        decodeExecutor.getQueue().clear();
        resolveExecutor.shutdown(); // cancels a waiting pass; a running pass completes
        awaitOrForce(decodeExecutor);
        awaitOrForce(resolveExecutor);
    }

    private static void awaitOrForce(ExecutorService executor) {
        try {
            if (!executor.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException ie) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
