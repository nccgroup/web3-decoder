package com.nccgroup.web3decoder.annotation;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class PendingHistoryAnnotationsTest {

    private static final String URL = "https://rpc.example/";
    private static final String BODY = "{\"method\":\"eth_call\"}";

    private final List<ProxyHttpRequestResponse> history = new ArrayList<>();
    private final AtomicInteger historyPasses = new AtomicInteger();
    private final List<String> logged = new ArrayList<>();

    private final Function<ProxyHistoryFilter, List<ProxyHttpRequestResponse>> query = filter -> {
        historyPasses.incrementAndGet();
        List<ProxyHttpRequestResponse> out = new ArrayList<>();
        for (ProxyHttpRequestResponse row : history) {
            if (filter.matches(row)) out.add(row);
        }
        return out;
    };

    private PendingHistoryAnnotations newQueue(int maxPending, int maxAttempts) {
        return new PendingHistoryAnnotations(query, maxPending, maxAttempts, logged::add);
    }

    @Test
    void writesNotesAndHighlightOnTheRowWithTheSameId() {
        ProxyHttpRequestResponse row = row(42, URL, BODY);
        history.add(row);
        PendingHistoryAnnotations queue = newQueue(16, 3);

        queue.add(42, new PendingHistoryAnnotations.Annotation(URL, BODY, "web3: transfer", true));
        assertEquals(1, queue.resolveOnce());

        verify(row.annotations()).setNotes("web3: transfer");
        verify(row.annotations()).setHighlightColor(HighlightColor.YELLOW);
        assertTrue(queue.isEmpty());
    }

    @Test
    void manyPendingEntriesShareOneHistoryPass() {
        for (int id = 1; id <= 50; id++) history.add(row(id, URL, BODY + id));
        PendingHistoryAnnotations queue = newQueue(64, 3);
        for (int id = 10; id <= 20; id++) {
            queue.add(id, new PendingHistoryAnnotations.Annotation(URL, BODY + id, "n" + id, false));
        }

        assertEquals(11, queue.resolveOnce());
        assertEquals(1, historyPasses.get());
        assertTrue(queue.isEmpty());
    }

    @Test
    void rowsOutsideThePendingRangeAreNotInspected() {
        ProxyHttpRequestResponse old = row(1, URL, BODY);
        ProxyHttpRequestResponse target = row(7, URL, BODY);
        history.add(old);
        history.add(target);
        PendingHistoryAnnotations queue = newQueue(16, 3);

        queue.add(7, new PendingHistoryAnnotations.Annotation(URL, BODY, "n", false));
        queue.resolveOnce();

        verify(old, never()).finalRequest();
        verify(old, never()).request();
        verifyNoInteractions(old.annotations());
    }

    @Test
    void rowWithDifferentRequestIsNotAnnotatedAndMismatchIsLoggedOnce() {
        ProxyHttpRequestResponse a = row(5, URL, "{\"other\":1}");
        ProxyHttpRequestResponse b = row(6, URL, "{\"other\":2}");
        history.add(a);
        history.add(b);
        PendingHistoryAnnotations queue = newQueue(16, 3);

        queue.add(5, new PendingHistoryAnnotations.Annotation(URL, BODY, "n", true));
        queue.add(6, new PendingHistoryAnnotations.Annotation(URL, BODY, "n", true));
        assertEquals(0, queue.resolveOnce());

        verifyNoInteractions(a.annotations());
        verifyNoInteractions(b.annotations());
        assertEquals(1, logged.size());
        assertTrue(queue.isEmpty(), "a mismatched row is final; it is not retried");
    }

    @Test
    void entryWaitsForItsRowThenIsDroppedAfterMaxAttempts() {
        PendingHistoryAnnotations queue = newQueue(16, 3);
        queue.add(9, new PendingHistoryAnnotations.Annotation(URL, BODY, "n", false));

        queue.resolveOnce();
        assertFalse(queue.isEmpty());

        // Row shows up before attempts run out: it gets annotated.
        ProxyHttpRequestResponse row = row(9, URL, BODY);
        history.add(row);
        assertEquals(1, queue.resolveOnce());
        verify(row.annotations()).setNotes("n");

        // A row that never shows up is dropped after maxAttempts passes.
        queue.add(10, new PendingHistoryAnnotations.Annotation(URL, BODY, "n", false));
        queue.resolveOnce();
        queue.resolveOnce();
        assertFalse(queue.isEmpty());
        queue.resolveOnce();
        assertTrue(queue.isEmpty());
    }

    @Test
    void queueRefusesEntriesBeyondItsCapacity() {
        PendingHistoryAnnotations queue = newQueue(2, 3);
        PendingHistoryAnnotations.Annotation a = new PendingHistoryAnnotations.Annotation(URL, BODY, "n", false);
        assertTrue(queue.add(1, a));
        assertTrue(queue.add(2, a));
        assertFalse(queue.add(3, a));
        assertEquals(2, queue.size());
    }

    private static ProxyHttpRequestResponse row(int id, String url, String body) {
        ProxyHttpRequestResponse row = mock(ProxyHttpRequestResponse.class);
        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn(url);
        when(request.bodyToString()).thenReturn(body);
        when(row.id()).thenReturn(id);
        when(row.finalRequest()).thenReturn(request);
        when(row.request()).thenReturn(request);
        when(row.annotations()).thenReturn(mock(Annotations.class));
        return row;
    }
}
