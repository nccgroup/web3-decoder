package com.nccgroup.web3decoder.detection;

import java.util.Optional;

/**
 * Given an offset somewhere inside a candidate ABI literal, find the smallest enclosing
 * "[ ... ]" range and return its contents. Bracket/brace counting is string-aware:
 * quotes inside the body do not affect the bracket depth, and backslash escapes within
 * strings are respected.
 */
public final class AbiBoundaryExtractor {

    /** Hard upper bound on how far we search outward from the hit. Keeps pathological
     *  bodies cheap. ABIs longer than this are rare and not worth the cost. */
    private static final int MAX_SCAN = 512 * 1024;

    private AbiBoundaryExtractor() {}

    public static Optional<String> extract(String body, int hitOffset) {
        if (body == null || hitOffset < 0 || hitOffset >= body.length()) return Optional.empty();

        int start = findEnclosingArrayStart(body, hitOffset);
        if (start < 0) return Optional.empty();

        int end = findMatchingClose(body, start);
        if (end < 0) return Optional.empty();

        return Optional.of(body.substring(start, end + 1));
    }

    /** Walk left from hit. Cheap heuristic: pick the nearest '[' to the left that has a
     *  '{' immediately after it (possibly with whitespace) — ABI arrays always start
     *  with [{ . */
    private static int findEnclosingArrayStart(String body, int hitOffset) {
        int limit = Math.max(0, hitOffset - MAX_SCAN);
        for (int i = hitOffset; i >= limit; i--) {
            if (body.charAt(i) == '[') {
                int j = i + 1;
                while (j < body.length() && Character.isWhitespace(body.charAt(j))) j++;
                if (j < body.length() && body.charAt(j) == '{') return i;
            }
        }
        return -1;
    }

    /** Forward-scan from {@code start} (which must point at '[') to its matching ']' —
     *  string-aware. Returns -1 if unbalanced within MAX_SCAN. */
    private static int findMatchingClose(String body, int start) {
        int depth = 0;
        int limit = Math.min(body.length(), start + MAX_SCAN);
        boolean inString = false;
        char stringQuote = 0;
        for (int i = start; i < limit; i++) {
            char c = body.charAt(i);
            if (inString) {
                if (c == '\\' && i + 1 < limit) { i++; continue; }
                if (c == stringQuote) inString = false;
                continue;
            }
            if (c == '"' || c == '\'') { inString = true; stringQuote = c; continue; }
            if (c == '[' || c == '{') depth++;
            else if (c == '}' ) depth--;
            else if (c == ']') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }
}
