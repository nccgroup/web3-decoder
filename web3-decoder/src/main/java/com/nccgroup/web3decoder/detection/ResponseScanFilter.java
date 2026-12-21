package com.nccgroup.web3decoder.detection;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.Locale;

/**
 * Cheap pre-check that decides whether a response is worth running
 * {@link AbiDetectionPipeline#detect(String)} on. It runs before the body is turned
 * into a String, so images, fonts, media, archives and oversized bodies never reach
 * the string copy, the token scan or the string-map allocation.
 *
 * <p>Only text-bearing responses can hold an ABI literal: JavaScript bundles, JSON
 * (including source maps and {@code +json} types), and text documents such as
 * HTML with inline scripts or React Server Component payloads.
 */
public final class ResponseScanFilter {

    /** Smallest body that could hold an ABI entry; matches the pipeline's own floor. */
    static final int MIN_BODY_BYTES = 16;

    /**
     * Largest body we scan. Large dApp bundles run to a few MB uncompressed;
     * anything beyond this is skipped rather than copied and scanned.
     */
    public static final int MAX_BODY_BYTES = 10 * 1024 * 1024;

    private ResponseScanFilter() {}

    public static boolean shouldScan(HttpResponse response) {
        if (response == null) return false;

        String contentType = response.headerValue("Content-Type");
        boolean textBearing = (contentType != null && !contentType.isBlank())
                ? isTextBearingContentType(contentType)
                : isTextBearingMimeType(response.inferredMimeType());
        if (!textBearing) return false;

        // Reject on Content-Length first when present, so an oversized body is never
        // materialised just to measure it.
        Long declared = parseContentLength(response.headerValue("Content-Length"));
        if (declared != null && declared > MAX_BODY_BYTES) return false;

        ByteArray body = response.body();
        int length = body == null ? 0 : body.length();
        return length >= MIN_BODY_BYTES && length <= MAX_BODY_BYTES;
    }

    /**
     * Content-Type allowlist: any {@code text/*} except CSS, plus {@code application/*}
     * types that carry JSON or JavaScript ({@code application/json},
     * {@code application/javascript}, {@code application/ld+json}, ...).
     */
    static boolean isTextBearingContentType(String contentType) {
        if (contentType == null) return false;
        String type = contentType;
        int semi = type.indexOf(';');
        if (semi >= 0) type = type.substring(0, semi);
        type = type.trim().toLowerCase(Locale.ROOT);
        if (type.startsWith("text/")) {
            return !type.equals("text/css");
        }
        if (type.startsWith("application/")) {
            return type.contains("json") || type.contains("javascript") || type.contains("ecmascript");
        }
        return false;
    }

    /** Fallback when the server sent no Content-Type: trust Burp's inferred type. */
    static boolean isTextBearingMimeType(MimeType mimeType) {
        if (mimeType == null) return false;
        return switch (mimeType) {
            case SCRIPT, JSON, HTML, PLAIN_TEXT -> true;
            default -> false;
        };
    }

    private static Long parseContentLength(String value) {
        if (value == null) return null;
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
