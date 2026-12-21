package com.nccgroup.web3decoder.annotation;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Decoded annotations waiting to be written onto their Proxy history rows, keyed by
 * the proxy message ID captured when the response passed through the proxy.
 *
 * <p>{@link #resolveOnce()} makes a single pass over the history for every pending
 * entry at once. Its filter is an integer range check plus a map lookup, so rows
 * that are not pending cost no allocation. Rows are matched on
 * {@link ProxyHttpRequestResponse#id()}; the matched row's URL and body are then
 * compared with the decoded request, so an annotation never lands on a different
 * row. Entries whose row has not appeared yet stay for a bounded number of passes.
 *
 * <p>{@link #add} may be called from any thread; {@link #resolveOnce()} must be
 * called from one thread at a time.
 */
final class PendingHistoryAnnotations {

    /** What to write on the row, plus the request it was decoded from. */
    record Annotation(String url, String body, String notes, boolean highlight) {}

    private static final class Entry {
        final Annotation annotation;
        int attempts; // touched only by the resolving thread

        Entry(Annotation annotation) {
            this.annotation = annotation;
        }
    }

    private final Function<ProxyHistoryFilter, List<ProxyHttpRequestResponse>> history;
    private final int maxPending;
    private final int maxAttempts;
    private final Consumer<String> log;
    private final Map<Integer, Entry> pending = new ConcurrentHashMap<>();
    private final AtomicBoolean mismatchLogged = new AtomicBoolean();

    PendingHistoryAnnotations(Function<ProxyHistoryFilter, List<ProxyHttpRequestResponse>> history,
                              int maxPending, int maxAttempts, Consumer<String> log) {
        this.history = history;
        this.maxPending = maxPending;
        this.maxAttempts = maxAttempts;
        this.log = log;
    }

    /** @return false if the queue is full and the annotation was dropped. */
    boolean add(int historyId, Annotation annotation) {
        if (pending.size() >= maxPending) return false;
        pending.put(historyId, new Entry(annotation));
        return true;
    }

    boolean isEmpty() {
        return pending.isEmpty();
    }

    int size() {
        return pending.size();
    }

    /**
     * One history pass for every pending entry.
     *
     * @return the number of rows annotated
     */
    int resolveOnce() {
        if (pending.isEmpty()) return 0;

        int lo = Integer.MAX_VALUE;
        int hi = Integer.MIN_VALUE;
        for (int id : pending.keySet()) {
            if (id < lo) lo = id;
            if (id > hi) hi = id;
        }
        final int min = lo;
        final int max = hi;
        List<ProxyHttpRequestResponse> rows = history.apply(row -> {
            int id = row.id();
            return id >= min && id <= max && pending.containsKey(id);
        });

        int applied = 0;
        for (ProxyHttpRequestResponse row : rows) {
            Entry entry = pending.remove(row.id());
            if (entry == null) continue;
            if (holdsRequest(row, entry.annotation)) {
                row.annotations().setNotes(entry.annotation.notes());
                if (entry.annotation.highlight()) {
                    row.annotations().setHighlightColor(HighlightColor.YELLOW);
                }
                applied++;
            } else if (mismatchLogged.compareAndSet(false, true)) {
                log.accept("Web3 Decoder: proxy history row #" + row.id()
                        + " does not hold the request decoded for it; annotation skipped.");
            }
        }

        // Rows not found this pass get another try, up to maxAttempts.
        for (Iterator<Entry> it = pending.values().iterator(); it.hasNext(); ) {
            Entry entry = it.next();
            if (++entry.attempts >= maxAttempts) it.remove();
        }
        return applied;
    }

    private static boolean holdsRequest(ProxyHttpRequestResponse row, Annotation annotation) {
        return sameRequest(row.finalRequest(), annotation) || sameRequest(row.request(), annotation);
    }

    private static boolean sameRequest(HttpRequest request, Annotation annotation) {
        return request != null
                && annotation.url().equals(request.url())
                && annotation.body().equals(request.bodyToString());
    }
}
