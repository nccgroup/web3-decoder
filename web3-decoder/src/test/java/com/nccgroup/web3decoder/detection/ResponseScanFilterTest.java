package com.nccgroup.web3decoder.detection;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.responses.HttpResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ResponseScanFilterTest {

    @Test
    void textBearingContentTypesAreAccepted() {
        for (String contentType : new String[] {
            "application/json",
            "application/json; charset=utf-8",
            "Application/JavaScript",
            "application/x-javascript",
            "application/ld+json",
            "application/ecmascript",
            "text/javascript",
            "text/html; charset=UTF-8",
            "text/plain",
            "text/x-component"
        }) {
            assertTrue(ResponseScanFilter.isTextBearingContentType(contentType), contentType);
        }
    }

    @Test
    void binaryAndNonScriptContentTypesAreRejected() {
        for (String contentType : new String[] {
            "image/png",
            "image/svg+xml",
            "font/woff2",
            "application/font-woff",
            "application/octet-stream",
            "application/wasm",
            "application/zip",
            "application/pdf",
            "video/mp4",
            "text/css"
        }) {
            assertFalse(ResponseScanFilter.isTextBearingContentType(contentType), contentType);
        }
    }

    @Test
    void imageResponseIsRejectedWithoutTouchingTheBody() {
        HttpResponse response = response("image/jpeg", null, 4096);
        assertFalse(ResponseScanFilter.shouldScan(response));
        verify(response, never()).body();
        verify(response, never()).bodyToString();
    }

    @Test
    void oversizedContentLengthIsRejectedWithoutTouchingTheBody() {
        HttpResponse response = response("application/javascript",
                String.valueOf(ResponseScanFilter.MAX_BODY_BYTES + 1L), 1);
        assertFalse(ResponseScanFilter.shouldScan(response));
        verify(response, never()).body();
    }

    @Test
    void oversizedBodyWithoutContentLengthIsRejected() {
        HttpResponse response = response("application/javascript", null,
                ResponseScanFilter.MAX_BODY_BYTES + 1);
        assertFalse(ResponseScanFilter.shouldScan(response));
    }

    @Test
    void tinyBodyIsRejected() {
        assertFalse(ResponseScanFilter.shouldScan(response("application/json", null, 4)));
    }

    @Test
    void normalScriptIsAccepted() {
        assertTrue(ResponseScanFilter.shouldScan(response("application/javascript", "2048", 2048)));
    }

    @Test
    void missingContentTypeFallsBackToInferredMimeType() {
        HttpResponse script = response(null, null, 2048);
        when(script.inferredMimeType()).thenReturn(MimeType.SCRIPT);
        assertTrue(ResponseScanFilter.shouldScan(script));

        HttpResponse image = response(null, null, 2048);
        when(image.inferredMimeType()).thenReturn(MimeType.IMAGE_PNG);
        assertFalse(ResponseScanFilter.shouldScan(image));
    }

    @Test
    void nullResponseIsRejected() {
        assertFalse(ResponseScanFilter.shouldScan(null));
    }

    private static HttpResponse response(String contentType, String contentLength, int bodyLength) {
        HttpResponse response = mock(HttpResponse.class);
        when(response.headerValue("Content-Type")).thenReturn(contentType);
        when(response.headerValue("Content-Length")).thenReturn(contentLength);
        ByteArray body = mock(ByteArray.class);
        when(body.length()).thenReturn(bodyLength);
        when(response.body()).thenReturn(body);
        return response;
    }
}
