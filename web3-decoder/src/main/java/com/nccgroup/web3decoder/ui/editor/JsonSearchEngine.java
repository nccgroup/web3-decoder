package com.nccgroup.web3decoder.ui.editor;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Computes match ranges for the search bar. No Swing. Keeps the last compiled regex
 * so re-running the same query (navigation, document edits, validity checks) does
 * not recompile it. Not thread-safe: one instance per search bar, used on the EDT.
 */
public final class JsonSearchEngine {

    private String cachedQuery;
    private int cachedFlags;
    private Pattern cachedPattern;      // null when cachedQuery is not a valid regex
    private boolean cacheValid;

    public List<Range> find(String text, String query, boolean caseSensitive, boolean regex) {
        List<Range> ranges = new ArrayList<>();
        if (text == null || text.isEmpty() || query == null || query.isEmpty()) {
            return ranges;
        }

        if (regex) {
            Pattern pattern = compile(query, caseSensitive);
            if (pattern == null) {
                return ranges; // invalid regex: no matches
            }
            Matcher m = pattern.matcher(text);
            // Matcher.find() advances past zero-width matches automatically, so this
            // cannot loop forever; we simply skip empty matches.
            while (m.find()) {
                if (m.end() > m.start()) {
                    ranges.add(new Range(m.start(), m.end()));
                }
            }
            return ranges;
        }

        String hay = caseSensitive ? text : text.toLowerCase();
        String needle = caseSensitive ? query : query.toLowerCase();
        int from = 0;
        int idx;
        while ((idx = hay.indexOf(needle, from)) >= 0) {
            ranges.add(new Range(idx, idx + needle.length()));
            from = idx + needle.length();
        }
        return ranges;
    }

    /** @return true if {@code query} compiles as a regex (uses the same cache as {@link #find}). */
    public boolean isValidRegex(String query, boolean caseSensitive) {
        return query == null || query.isEmpty() || compile(query, caseSensitive) != null;
    }

    /** @return the compiled pattern, or null if {@code query} is not a valid regex. */
    Pattern compile(String query, boolean caseSensitive) {
        int flags = caseSensitive ? 0 : (Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
        if (cacheValid && flags == cachedFlags && query.equals(cachedQuery)) {
            return cachedPattern;
        }
        Pattern pattern;
        try {
            pattern = Pattern.compile(query, flags);
        } catch (PatternSyntaxException e) {
            pattern = null;
        }
        cachedQuery = query;
        cachedFlags = flags;
        cachedPattern = pattern;
        cacheValid = true;
        return pattern;
    }
}
