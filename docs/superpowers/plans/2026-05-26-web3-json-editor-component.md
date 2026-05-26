# Web3 Highlighted JSON Editor — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Burp's stock `RawEditor` in the Web3 Request tab, Web3 Response tab, and the Calldata Codec panel with a custom, theme-matched, editable `JTextPane`-based component that does syntax + semantic JSON highlighting, a line-number gutter, current-line/bracket highlighting, live JSON-validity indication, and its own search bar.

**Architecture:** A new `com.nccgroup.web3decoder.ui.editor` package. Pure, Swing-free logic (`JsonStyleScanner`, `JsonSearchEngine`, `JsonValidator`, `BracketMatcher`) is unit-tested and carries the correctness weight; thin Swing wiring (`EditorTheme`, `LineNumberGutter`, `SearchBar`, `Web3JsonEditor`) composes it and is verified by build + manual smoke test. Highlighting is a single resilient text pass; Jackson is used only for the validity check. The component exposes the small surface (`setText`/`getText`/`isModified`/`setEditable`/`getSelectedText`/`selectionStart`/`getComponent`) the three call sites need.

**Tech Stack:** Java 21, Swing (`JTextPane`/`StyledDocument`/`Highlighter`), Jackson `databind` (already on classpath), Burp Montoya API, JUnit 5 (Jupiter), Gradle.

**Reference spec:** `docs/superpowers/specs/2026-05-26-web3-json-editor-component-design.md`

**Conventions:**
- New main sources under `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/`.
- New tests under `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/`.
- Build: `./gradlew :web3-decoder:test` (run from repo root `/home/mario/burp/web3_decoder_2`).
- Run a single test class: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.<ClassName>"`.
- Work on branch `java-json-editor` (already created).

---

## Task 1: StyleKind, StyleSpan, and the JSON tokenizer (`JsonStyleScanner`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/StyleKind.java`
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/StyleSpan.java`
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonStyleScanner.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonStyleScannerTest.java`

- [ ] **Step 1: Write the supporting types** (no test of their own; exercised by the scanner test)

`StyleKind.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

/** The kind of highlighting a span of editor text should receive. */
public enum StyleKind {
    KEY, STRING, NUMBER, BOOL_NULL, PUNCTUATION, FUNCTION, ERROR, ADDRESS, HEX, PLAIN
}
```

`StyleSpan.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import java.util.Objects;

/** A half-open [start, end) range of document text and the style it should get. */
public final class StyleSpan {
    public final int start;
    public final int end; // exclusive
    public final StyleKind kind;

    public StyleSpan(int start, int end, StyleKind kind) {
        this.start = start;
        this.end = end;
        this.kind = kind;
    }

    public int length() {
        return end - start;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof StyleSpan)) return false;
        StyleSpan s = (StyleSpan) o;
        return start == s.start && end == s.end && kind == s.kind;
    }

    @Override
    public int hashCode() {
        return Objects.hash(start, end, kind);
    }

    @Override
    public String toString() {
        return kind + "[" + start + "," + end + ")";
    }
}
```

- [ ] **Step 2: Write the failing test**

`JsonStyleScannerTest.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonStyleScannerTest {

    private final JsonStyleScanner scanner = new JsonStyleScanner();

    /** Returns the kind of the span that starts exactly at the given offset, or null. */
    private static StyleKind kindAt(List<StyleSpan> spans, int start) {
        for (StyleSpan s : spans) {
            if (s.start == start) return s.kind;
        }
        return null;
    }

    @Test
    void functionValueIsFunctionKind() {
        String json = "{\"function\":\"swap(uint256,bool)\"}";
        List<StyleSpan> spans = scanner.scan(json);
        assertEquals(StyleKind.KEY, kindAt(spans, json.indexOf("\"function\"")));
        assertEquals(StyleKind.FUNCTION, kindAt(spans, json.indexOf("\"swap")));
    }

    @Test
    void fortyHexValueIsAddress() {
        String json = "{\"to\":\"0x1f98431c8ad98523631ae4a59f267346ea31f984\"}";
        assertEquals(StyleKind.ADDRESS, kindAt(scanner.scan(json), json.indexOf("\"0x1f")));
    }

    @Test
    void otherHexValueIsHex() {
        String json = "{\"data\":\"0x12345678\"}";
        assertEquals(StyleKind.HEX, kindAt(scanner.scan(json), json.indexOf("\"0x12")));
    }

    @Test
    void errorStatusAndReasonAreErrorKind() {
        String json = "{\"status\":\"error\",\"reason\":\"ABI not found\"}";
        List<StyleSpan> spans = scanner.scan(json);
        assertEquals(StyleKind.ERROR, kindAt(spans, json.indexOf("\"error\"")));
        assertEquals(StyleKind.ERROR, kindAt(spans, json.indexOf("\"ABI")));
    }

    @Test
    void skippedStatusIsError() {
        String json = "{\"status\":\"skipped\"}";
        assertEquals(StyleKind.ERROR, kindAt(scanner.scan(json), json.indexOf("\"skipped\"")));
    }

    @Test
    void decodedStatusIsPlainString() {
        String json = "{\"status\":\"decoded\"}";
        assertEquals(StyleKind.STRING, kindAt(scanner.scan(json), json.indexOf("\"decoded\"")));
    }

    @Test
    void scalarsAndPunctuation() {
        String json = "{\"a\":1,\"b\":true,\"c\":null}";
        List<StyleSpan> spans = scanner.scan(json);
        assertEquals(StyleKind.PUNCTUATION, kindAt(spans, 0)); // '{'
        assertEquals(StyleKind.NUMBER, kindAt(spans, json.indexOf("1")));
        assertEquals(StyleKind.BOOL_NULL, kindAt(spans, json.indexOf("true")));
        assertEquals(StyleKind.BOOL_NULL, kindAt(spans, json.indexOf("null")));
        assertEquals(StyleKind.PUNCTUATION, kindAt(spans, json.indexOf(",")));
        assertEquals(StyleKind.PUNCTUATION, kindAt(spans, json.indexOf(":")));
    }

    @Test
    void arrayOfObjectsKeepsPerObjectContext() {
        String json = "[{\"function\":\"a()\"},{\"function\":\"b()\"}]";
        List<StyleSpan> spans = scanner.scan(json);
        assertEquals(StyleKind.FUNCTION, kindAt(spans, json.indexOf("\"a()\"")));
        assertEquals(StyleKind.FUNCTION, kindAt(spans, json.indexOf("\"b()\"")));
    }

    @Test
    void addressInsideArrayElementIsStillAddress() {
        String json = "{\"targets\":[\"0x1f98431c8ad98523631ae4a59f267346ea31f984\"]}";
        assertEquals(StyleKind.ADDRESS, kindAt(scanner.scan(json), json.indexOf("\"0x1f")));
    }

    @Test
    void unterminatedStringDoesNotThrow() {
        String json = "{\"a\":\"oops";
        List<StyleSpan> spans = scanner.scan(json); // must not throw
        assertFalse(spans.isEmpty());
    }

    @Test
    void nonJsonHexIsSinglePlainSpan() {
        String hex = "0xdeadbeef";
        List<StyleSpan> spans = scanner.scan(hex);
        assertEquals(1, spans.size());
        assertEquals(StyleKind.PLAIN, spans.get(0).kind);
        assertEquals(0, spans.get(0).start);
        assertEquals(hex.length(), spans.get(0).end);
    }

    @Test
    void plainMessageIsSinglePlainSpan() {
        List<StyleSpan> spans = scanner.scan("No result to decode.");
        assertEquals(1, spans.size());
        assertEquals(StyleKind.PLAIN, spans.get(0).kind);
    }

    @Test
    void emptyInputProducesNoSpans() {
        assertTrue(scanner.scan("").isEmpty());
    }
}
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonStyleScannerTest"`
Expected: FAIL — `JsonStyleScanner` does not exist (compilation error).

- [ ] **Step 4: Implement `JsonStyleScanner`**

`JsonStyleScanner.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A small, resilient single-pass JSON tokenizer that produces styled spans for
 * the editor. It never throws: incomplete/invalid input simply yields best-effort
 * spans. Validity is checked separately by {@link JsonValidator}.
 */
public final class JsonStyleScanner {

    private static final Pattern ADDRESS = Pattern.compile("^0x[0-9a-fA-F]{40}$");
    private static final Pattern HEX = Pattern.compile("^0x[0-9a-fA-F]+$");

    /** One container scope on the parse stack. */
    private static final class Frame {
        final boolean object;
        boolean expectKey;   // true when the next string in an object is a key
        String pendingKey;   // most recent key parsed in this object

        Frame(boolean object) {
            this.object = object;
            this.expectKey = object;
        }
    }

    public List<StyleSpan> scan(String text) {
        List<StyleSpan> spans = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return spans;
        }

        int n = text.length();
        int firstNonWs = 0;
        while (firstNonWs < n && Character.isWhitespace(text.charAt(firstNonWs))) {
            firstNonWs++;
        }
        // Only objects/arrays are treated as JSON; anything else (hex calldata, a plain
        // status message) renders as a single PLAIN span.
        if (firstNonWs >= n || (text.charAt(firstNonWs) != '{' && text.charAt(firstNonWs) != '[')) {
            spans.add(new StyleSpan(0, n, StyleKind.PLAIN));
            return spans;
        }

        Deque<Frame> stack = new ArrayDeque<>();
        int i = 0;
        while (i < n) {
            char c = text.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            switch (c) {
                case '{':
                    spans.add(new StyleSpan(i, i + 1, StyleKind.PUNCTUATION));
                    stack.push(new Frame(true));
                    i++;
                    break;
                case '[':
                    spans.add(new StyleSpan(i, i + 1, StyleKind.PUNCTUATION));
                    stack.push(new Frame(false));
                    i++;
                    break;
                case '}':
                case ']':
                    spans.add(new StyleSpan(i, i + 1, StyleKind.PUNCTUATION));
                    if (!stack.isEmpty()) stack.pop();
                    i++;
                    break;
                case ':':
                    spans.add(new StyleSpan(i, i + 1, StyleKind.PUNCTUATION));
                    if (!stack.isEmpty() && stack.peek().object) stack.peek().expectKey = false;
                    i++;
                    break;
                case ',':
                    spans.add(new StyleSpan(i, i + 1, StyleKind.PUNCTUATION));
                    if (!stack.isEmpty() && stack.peek().object) {
                        stack.peek().expectKey = true;
                        stack.peek().pendingKey = null;
                    }
                    i++;
                    break;
                case '"': {
                    int end = readString(text, i);
                    String content = text.substring(i + 1, Math.max(i + 1, end - 1));
                    Frame top = stack.peek();
                    boolean isKey = top != null && top.object && top.expectKey;
                    if (isKey) {
                        spans.add(new StyleSpan(i, end, StyleKind.KEY));
                        top.pendingKey = content;
                    } else {
                        spans.add(new StyleSpan(i, end, classifyValueString(top, content)));
                    }
                    i = end;
                    break;
                }
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        int end = readNumber(text, i);
                        spans.add(new StyleSpan(i, end, StyleKind.NUMBER));
                        i = end;
                    } else if (c == 't' || c == 'f' || c == 'n') {
                        int end = readWord(text, i);
                        spans.add(new StyleSpan(i, end, StyleKind.BOOL_NULL));
                        i = end;
                    } else {
                        i++; // unknown character: skip, stay resilient
                    }
            }
        }
        return spans;
    }

    private static StyleKind classifyValueString(Frame top, String content) {
        String key = top != null ? top.pendingKey : null;
        if ("function".equals(key)) return StyleKind.FUNCTION;
        if ("reason".equals(key)) return StyleKind.ERROR;
        if ("status".equals(key) && ("error".equals(content) || "skipped".equals(content))) {
            return StyleKind.ERROR;
        }
        if (ADDRESS.matcher(content).matches()) return StyleKind.ADDRESS;
        if (HEX.matcher(content).matches()) return StyleKind.HEX;
        return StyleKind.STRING;
    }

    /** Returns the index just past the closing quote, or text length if unterminated. */
    private static int readString(String text, int openQuote) {
        int n = text.length();
        int i = openQuote + 1;
        while (i < n) {
            char c = text.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == '"') return i + 1;
            i++;
        }
        return n;
    }

    private static int readNumber(String text, int start) {
        int n = text.length();
        int i = start;
        if (i < n && text.charAt(i) == '-') i++;
        while (i < n) {
            char c = text.charAt(i);
            if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                i++;
            } else {
                break;
            }
        }
        return i;
    }

    private static int readWord(String text, int start) {
        int n = text.length();
        int i = start;
        while (i < n && Character.isLetter(text.charAt(i))) i++;
        return i;
    }
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonStyleScannerTest"`
Expected: PASS (all 13 tests).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/StyleKind.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/StyleSpan.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonStyleScanner.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonStyleScannerTest.java
git commit -m "Add resilient JSON tokenizer with semantic span classification"
```

---

## Task 2: Search matching (`Range`, `JsonSearchEngine`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/Range.java`
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonSearchEngine.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonSearchEngineTest.java`

- [ ] **Step 1: Write `Range`**

`Range.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

/** A half-open [start, end) match range. */
public final class Range {
    public final int start;
    public final int end; // exclusive

    public Range(int start, int end) {
        this.start = start;
        this.end = end;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Range)) return false;
        Range r = (Range) o;
        return start == r.start && end == r.end;
    }

    @Override
    public int hashCode() {
        return 31 * start + end;
    }

    @Override
    public String toString() {
        return "[" + start + "," + end + ")";
    }
}
```

- [ ] **Step 2: Write the failing test**

`JsonSearchEngineTest.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonSearchEngineTest {

    private final JsonSearchEngine engine = new JsonSearchEngine();

    @Test
    void literalMatchesAllOccurrences() {
        List<Range> r = engine.find("aXaXa", "a", false, false);
        assertEquals(List.of(new Range(0, 1), new Range(2, 3), new Range(4, 5)), r);
    }

    @Test
    void caseInsensitiveByDefault() {
        List<Range> r = engine.find("Amount amount", "amount", false, false);
        assertEquals(List.of(new Range(0, 6), new Range(7, 13)), r);
    }

    @Test
    void caseSensitiveWhenRequested() {
        List<Range> r = engine.find("Amount amount", "amount", true, false);
        assertEquals(List.of(new Range(7, 13)), r);
    }

    @Test
    void regexMatchesAddress() {
        String text = "to=0x1f98431c8ad98523631ae4a59f267346ea31f984;";
        List<Range> r = engine.find(text, "0x[0-9a-f]{40}", false, true);
        assertEquals(1, r.size());
        assertEquals(text.indexOf("0x1f"), r.get(0).start);
    }

    @Test
    void emptyQueryYieldsNoMatches() {
        assertTrue(engine.find("anything", "", false, false).isEmpty());
    }

    @Test
    void invalidRegexYieldsNoMatchesAndNoThrow() {
        assertTrue(engine.find("anything", "[unclosed", false, true).isEmpty());
    }

    @Test
    void noMatchYieldsEmpty() {
        assertTrue(engine.find("hello", "zzz", false, false).isEmpty());
    }
}
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonSearchEngineTest"`
Expected: FAIL — `JsonSearchEngine` does not exist.

- [ ] **Step 4: Implement `JsonSearchEngine`**

`JsonSearchEngine.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Computes match ranges for the search bar. Pure; no Swing. */
public final class JsonSearchEngine {

    public List<Range> find(String text, String query, boolean caseSensitive, boolean regex) {
        List<Range> ranges = new ArrayList<>();
        if (text == null || text.isEmpty() || query == null || query.isEmpty()) {
            return ranges;
        }

        if (regex) {
            try {
                int flags = caseSensitive ? 0 : (Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                Matcher m = Pattern.compile(query, flags).matcher(text);
                // Matcher.find() advances past zero-width matches automatically, so this
                // cannot loop forever; we simply skip empty matches.
                while (m.find()) {
                    if (m.end() > m.start()) {
                        ranges.add(new Range(m.start(), m.end()));
                    }
                }
            } catch (PatternSyntaxException e) {
                return new ArrayList<>(); // invalid regex: no matches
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
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonSearchEngineTest"`
Expected: PASS (7 tests).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/Range.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonSearchEngine.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonSearchEngineTest.java
git commit -m "Add search engine with literal/case/regex matching"
```

---

## Task 3: Live validity (`JsonValidator`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonValidator.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonValidatorTest.java`

- [ ] **Step 1: Write the failing test**

`JsonValidatorTest.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonValidatorTest {

    private final JsonValidator validator = new JsonValidator();

    @Test
    void validObjectIsOk() {
        assertTrue(validator.validate("{\"a\":1}").isEmpty());
    }

    @Test
    void validArrayIsOk() {
        assertTrue(validator.validate("[1,2,3]").isEmpty());
    }

    @Test
    void invalidJsonReportsError() {
        Optional<JsonValidator.ParseError> err = validator.validate("{\"a\":}");
        assertTrue(err.isPresent());
        assertFalse(err.get().message.isBlank());
        assertTrue(err.get().offset <= "{\"a\":}".length());
    }

    @Test
    void truncatedJsonReportsError() {
        assertTrue(validator.validate("{\"a\":1").isPresent());
    }

    @Test
    void nonJsonHexIsNotValidated() {
        assertTrue(validator.validate("0xdeadbeef").isEmpty());
    }

    @Test
    void plainMessageIsNotValidated() {
        assertTrue(validator.validate("No result to decode.").isEmpty());
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonValidatorTest"`
Expected: FAIL — `JsonValidator` does not exist.

- [ ] **Step 3: Implement `JsonValidator`**

`JsonValidator.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.Optional;

/**
 * Authoritative JSON-validity check for the live error indicator. Only JSON
 * (objects/arrays) is validated; hex calldata and plain status messages are skipped,
 * mirroring {@link JsonStyleScanner}'s {@code { / [} gate.
 */
public final class JsonValidator {

    /** A parse error with a best-effort document offset (-1 if unavailable). */
    public static final class ParseError {
        public final int offset;
        public final String message;

        public ParseError(int offset, String message) {
            this.offset = offset;
            this.message = message;
        }
    }

    private final ObjectMapper mapper = new ObjectMapper();

    public Optional<ParseError> validate(String text) {
        if (text == null) return Optional.empty();
        String trimmed = text.trim();
        if (trimmed.isEmpty()) return Optional.empty();
        char c = trimmed.charAt(0);
        if (c != '{' && c != '[') return Optional.empty();

        try {
            mapper.readTree(text);
            return Optional.empty();
        } catch (JsonProcessingException e) {
            int offset = -1;
            if (e.getLocation() != null) {
                long off = e.getLocation().getCharOffset();
                if (off >= 0) offset = (int) off;
            }
            String msg = e.getOriginalMessage() != null ? e.getOriginalMessage() : e.getMessage();
            return Optional.of(new ParseError(offset, msg != null ? msg : "Invalid JSON"));
        }
    }
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.JsonValidatorTest"`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/JsonValidator.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/JsonValidatorTest.java
git commit -m "Add Jackson-backed JSON validity check"
```

---

## Task 4: Bracket matching (`BracketMatcher`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/BracketMatcher.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/BracketMatcherTest.java`

- [ ] **Step 1: Write the failing test**

`BracketMatcherTest.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class BracketMatcherTest {

    private final BracketMatcher matcher = new BracketMatcher();

    @Test
    void caretBeforeOpenBraceFindsClose() {
        String t = "{\"a\":[1,2]}"; // '{'@0 ... '}'@10
        assertEquals(10, matcher.match(t, 0));
    }

    @Test
    void caretAfterCloseBraceFindsOpen() {
        String t = "{\"a\":[1,2]}";
        assertEquals(0, matcher.match(t, t.length())); // caret after final '}'
    }

    @Test
    void nestedBracketPicksCorrectPartner() {
        String t = "[{}]"; // '['@0 '{'@1 '}'@2 ']'@3
        assertEquals(3, matcher.match(t, 0));
        assertEquals(2, matcher.match(t, 2)); // before '{' -> caret 1? use caret on '{'
        assertEquals(2, matcher.match(t, 1)); // caret at index 1 = on '{'
    }

    @Test
    void bracketsInsideStringsAreIgnored() {
        String t = "{\"a\":\"}\"}"; // real closing brace is the last char
        assertEquals(t.length() - 1, matcher.match(t, 0));
    }

    @Test
    void unbalancedReturnsMinusOne() {
        assertEquals(-1, matcher.match("{", 0));
    }

    @Test
    void caretNotBesideBracketReturnsMinusOne() {
        String t = "{\"a\":1}";
        assertEquals(-1, matcher.match(t, 3)); // inside "a"
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.BracketMatcherTest"`
Expected: FAIL — `BracketMatcher` does not exist.

- [ ] **Step 3: Implement `BracketMatcher`**

`BracketMatcher.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;

/**
 * Finds the bracket matching the one immediately before or after a caret.
 * Brackets inside string literals are ignored. Pure; no Swing.
 */
public final class BracketMatcher {

    /** Returns the matching bracket offset, or -1 if the caret is not beside a matched bracket. */
    public int match(String text, int caret) {
        if (text == null) return -1;
        int n = text.length();
        int pos;
        if (caret >= 0 && caret < n && isBracket(text.charAt(caret))) {
            pos = caret;
        } else if (caret - 1 >= 0 && caret - 1 < n && isBracket(text.charAt(caret - 1))) {
            pos = caret - 1;
        } else {
            return -1;
        }
        return computePartners(text)[pos];
    }

    private static boolean isBracket(char c) {
        return c == '{' || c == '}' || c == '[' || c == ']' || c == '(' || c == ')';
    }

    private static boolean isOpen(char c) {
        return c == '{' || c == '[' || c == '(';
    }

    private static char closeOf(char c) {
        return c == '{' ? '}' : c == '[' ? ']' : ')';
    }

    private static int[] computePartners(String text) {
        int n = text.length();
        int[] partner = new int[n];
        Arrays.fill(partner, -1);
        Deque<Integer> stack = new ArrayDeque<>();
        boolean inStr = false;
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            if (inStr) {
                if (c == '\\') {
                    i++;
                    continue;
                }
                if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') {
                inStr = true;
                continue;
            }
            if (isOpen(c)) {
                stack.push(i);
            } else if (c == '}' || c == ']' || c == ')') {
                if (!stack.isEmpty()) {
                    int openPos = stack.peek();
                    if (closeOf(text.charAt(openPos)) == c) {
                        stack.pop();
                        partner[openPos] = i;
                        partner[i] = i == openPos ? -1 : openPos;
                    } else {
                        stack.pop(); // mismatched: leave both unmatched
                    }
                }
            }
        }
        return partner;
    }
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :web3-decoder:test --tests "com.nccgroup.web3decoder.ui.editor.BracketMatcherTest"`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/BracketMatcher.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/BracketMatcherTest.java
git commit -m "Add string-aware bracket matcher"
```

---

## Task 5: Theme resolution (`EditorTheme`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/EditorTheme.java`

No unit test (it is color/font configuration); verified by build and manual smoke test.

- [ ] **Step 1: Write `EditorTheme`**

`EditorTheme.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import javax.swing.UIManager;
import java.awt.Color;
import java.awt.Font;
import java.util.EnumMap;
import java.util.Map;

/**
 * Resolves the editor palette and font from the current Look and Feel (FlatLaf in Burp).
 * A light/dark token palette is chosen by background luminance so the editor tracks Burp's
 * theme without per-token UIManager keys. Re-resolved on Look-and-Feel changes.
 */
final class EditorTheme {

    Color background;
    Color foreground;
    Color caret;
    Color selection;
    Color currentLine;
    Color bracket;
    Color searchMatch;
    Color currentMatch;
    Color gutterBackground;
    Color gutterForeground;
    Font font;

    private final Map<StyleKind, Color> tokenColors = new EnumMap<>(StyleKind.class);

    private EditorTheme() {
    }

    Color color(StyleKind kind) {
        Color c = tokenColors.get(kind);
        return c != null ? c : foreground;
    }

    static EditorTheme resolve() {
        EditorTheme t = new EditorTheme();

        Color bg = firstNonNull(
                UIManager.getColor("TextArea.background"),
                UIManager.getColor("EditorPane.background"),
                Color.WHITE);
        Color fg = firstNonNull(
                UIManager.getColor("TextArea.foreground"),
                UIManager.getColor("EditorPane.foreground"),
                Color.BLACK);
        boolean dark = luminance(bg) < 0.5;

        t.background = bg;
        t.foreground = fg;
        t.caret = fg;
        t.selection = firstNonNull(
                UIManager.getColor("TextArea.selectionBackground"),
                dark ? new Color(60, 90, 130) : new Color(180, 205, 240));
        t.font = resolveFont();

        if (dark) {
            t.currentLine = new Color(255, 255, 255, 18);
            t.bracket = new Color(120, 160, 220, 110);
            t.searchMatch = new Color(120, 110, 40);
            t.currentMatch = new Color(205, 160, 40);
            t.gutterBackground = scale(bg, 0.90);
            t.gutterForeground = new Color(125, 135, 145);
            t.tokenColors.put(StyleKind.KEY, new Color(120, 180, 230));
            t.tokenColors.put(StyleKind.STRING, new Color(140, 200, 140));
            t.tokenColors.put(StyleKind.NUMBER, new Color(220, 170, 110));
            t.tokenColors.put(StyleKind.BOOL_NULL, new Color(200, 130, 200));
            t.tokenColors.put(StyleKind.PUNCTUATION, new Color(150, 150, 150));
            t.tokenColors.put(StyleKind.FUNCTION, new Color(240, 200, 120));
            t.tokenColors.put(StyleKind.ERROR, new Color(235, 110, 100));
            t.tokenColors.put(StyleKind.ADDRESS, new Color(110, 205, 205));
            t.tokenColors.put(StyleKind.HEX, new Color(110, 175, 175));
        } else {
            t.currentLine = new Color(0, 0, 0, 12);
            t.bracket = new Color(80, 130, 200, 90);
            t.searchMatch = new Color(255, 235, 130);
            t.currentMatch = new Color(255, 190, 60);
            t.gutterBackground = scale(bg, 0.96);
            t.gutterForeground = new Color(140, 140, 140);
            t.tokenColors.put(StyleKind.KEY, new Color(40, 90, 160));
            t.tokenColors.put(StyleKind.STRING, new Color(40, 130, 60));
            t.tokenColors.put(StyleKind.NUMBER, new Color(160, 90, 20));
            t.tokenColors.put(StyleKind.BOOL_NULL, new Color(140, 50, 150));
            t.tokenColors.put(StyleKind.PUNCTUATION, new Color(110, 110, 110));
            t.tokenColors.put(StyleKind.FUNCTION, new Color(150, 90, 0));
            t.tokenColors.put(StyleKind.ERROR, new Color(190, 40, 40));
            t.tokenColors.put(StyleKind.ADDRESS, new Color(20, 130, 130));
            t.tokenColors.put(StyleKind.HEX, new Color(40, 120, 120));
        }
        t.tokenColors.put(StyleKind.PLAIN, fg);
        return t;
    }

    private static Font resolveFont() {
        Font base = UIManager.getFont("TextArea.font");
        int size = base != null ? base.getSize() : 13;
        return new Font(Font.MONOSPACED, Font.PLAIN, size);
    }

    private static double luminance(Color c) {
        return (0.299 * c.getRed() + 0.587 * c.getGreen() + 0.114 * c.getBlue()) / 255.0;
    }

    private static Color scale(Color c, double f) {
        return new Color(
                clamp((int) (c.getRed() * f)),
                clamp((int) (c.getGreen() * f)),
                clamp((int) (c.getBlue() * f)));
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(255, v));
    }

    private static Color firstNonNull(Color... colors) {
        for (Color c : colors) {
            if (c != null) return c;
        }
        return Color.GRAY;
    }
}
```

- [ ] **Step 2: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 3: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/EditorTheme.java
git commit -m "Add FlatLaf-derived editor theme palette"
```

---

## Task 6: Line-number gutter (`LineNumberGutter`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/LineNumberGutter.java`

Verified by build + manual smoke test.

- [ ] **Step 1: Write `LineNumberGutter`**

`LineNumberGutter.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import javax.swing.JComponent;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.Element;

import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.geom.Rectangle2D;

/** Row-header component that paints right-aligned line numbers for a JTextPane. */
final class LineNumberGutter extends JComponent {

    private static final int PAD = 8;

    private final JTextPane textPane;
    private EditorTheme theme;

    LineNumberGutter(JTextPane textPane, EditorTheme theme) {
        this.textPane = textPane;
        this.theme = theme;
        setFont(theme.font);
    }

    void setTheme(EditorTheme theme) {
        this.theme = theme;
        setFont(theme.font);
        revalidate();
        repaint();
    }

    @Override
    public Dimension getPreferredSize() {
        int lines = textPane.getDocument().getDefaultRootElement().getElementCount();
        FontMetrics fm = getFontMetrics(theme.font);
        int digits = Math.max(2, String.valueOf(Math.max(1, lines)).length());
        int width = fm.charWidth('0') * digits + PAD * 2;
        int height = Math.max(textPane.getHeight(), 1);
        return new Dimension(width, height);
    }

    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            Rectangle clip = g2.getClipBounds();
            g2.setColor(theme.gutterBackground);
            g2.fillRect(clip.x, clip.y, clip.width, clip.height);
            g2.setColor(theme.gutterForeground);
            g2.setFont(theme.font);

            Element root = textPane.getDocument().getDefaultRootElement();
            FontMetrics fm = getFontMetrics(theme.font);
            int ascent = fm.getAscent();

            int startOffset = textPane.viewToModel2D(new Point(0, clip.y));
            int endOffset = textPane.viewToModel2D(new Point(0, clip.y + clip.height));
            int startLine = root.getElementIndex(Math.max(0, startOffset));
            int endLine = root.getElementIndex(Math.max(0, endOffset));

            for (int line = startLine; line <= endLine && line >= 0; line++) {
                Element el = root.getElement(line);
                if (el == null) break;
                Rectangle2D r = textPane.modelToView2D(el.getStartOffset());
                if (r == null) continue;
                String num = String.valueOf(line + 1);
                int textWidth = fm.stringWidth(num);
                int x = getWidth() - PAD - textWidth;
                int y = (int) r.getY() + ascent;
                g2.drawString(num, x, y);
            }
        } catch (BadLocationException ignored) {
            // best effort
        } finally {
            g2.dispose();
        }
    }
}
```

- [ ] **Step 2: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 3: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/LineNumberGutter.java
git commit -m "Add line-number gutter component"
```

---

## Task 7: Search bar (`SearchBar`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/SearchBar.java`

Verified by build + manual smoke test. Reuses the tested `JsonSearchEngine`.

- [ ] **Step 1: Write `SearchBar`**

`SearchBar.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.JToggleButton;
import javax.swing.KeyStroke;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;

import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Find bar: highlight-all, prev/next, case and regex toggles. Painted on the pane's Highlighter. */
final class SearchBar extends JPanel {

    private final JTextPane textPane;
    private final JsonSearchEngine engine = new JsonSearchEngine();
    private EditorTheme theme;

    private final JTextField queryField = new JTextField(22);
    private final JLabel countLabel = new JLabel("0/0");
    private final JToggleButton caseButton = new JToggleButton("Aa");
    private final JToggleButton regexButton = new JToggleButton(".*");
    private final JButton prevButton = new JButton("▲");
    private final JButton nextButton = new JButton("▼");

    private List<Range> matches = new ArrayList<>();
    private final List<Object> tags = new ArrayList<>();
    private int current = -1;

    SearchBar(JTextPane textPane, EditorTheme theme) {
        super(new FlowLayout(FlowLayout.LEFT, 4, 2));
        this.textPane = textPane;
        this.theme = theme;
        setVisible(false);
        build();
    }

    private void build() {
        setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        caseButton.setToolTipText("Case sensitive");
        regexButton.setToolTipText("Regular expression");
        prevButton.setToolTipText("Previous match (Shift+Enter)");
        nextButton.setToolTipText("Next match (Enter)");

        add(new JLabel("Find:"));
        add(queryField);
        add(countLabel);
        add(prevButton);
        add(nextButton);
        add(caseButton);
        add(regexButton);

        queryField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { recompute(); }
            public void removeUpdate(DocumentEvent e) { recompute(); }
            public void changedUpdate(DocumentEvent e) { recompute(); }
        });
        caseButton.addActionListener(e -> recompute());
        regexButton.addActionListener(e -> recompute());
        prevButton.addActionListener(e -> navigate(-1));
        nextButton.addActionListener(e -> navigate(1));

        queryField.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    navigate(e.isShiftDown() ? -1 : 1);
                    e.consume();
                } else if (e.getKeyCode() == KeyEvent.VK_ESCAPE) {
                    close();
                    textPane.requestFocusInWindow();
                    e.consume();
                }
            }
        });

        // Esc also closes when the bar (not the field) has focus.
        getInputMap(WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "web3-close-search");
        getActionMap().put("web3-close-search", new AbstractAction() {
            public void actionPerformed(ActionEvent e) {
                close();
                textPane.requestFocusInWindow();
            }
        });
    }

    /** Open the bar, focus the field, and (re)highlight any current query. */
    void open() {
        setVisible(true);
        revalidate();
        queryField.requestFocusInWindow();
        queryField.selectAll();
        recompute();
    }

    void close() {
        setVisible(false);
        clearTags();
        matches = new ArrayList<>();
        current = -1;
        revalidate();
    }

    /** Re-run the current query (e.g. after the document text changed). */
    void refresh() {
        if (isVisible()) recompute();
    }

    void setTheme(EditorTheme theme) {
        this.theme = theme;
        if (isVisible()) repaintHighlights();
    }

    private void recompute() {
        clearTags();
        String q = queryField.getText();
        matches = engine.find(textPane.getText(), q, caseButton.isSelected(), regexButton.isSelected());

        boolean validRegex = true;
        if (regexButton.isSelected() && !q.isEmpty()) {
            try {
                Pattern.compile(q);
            } catch (PatternSyntaxException ex) {
                validRegex = false;
            }
        }
        queryField.setBackground(validRegex
                ? UIManager.getColor("TextField.background")
                : new Color(150, 70, 70));

        current = matches.isEmpty() ? -1 : 0;
        repaintHighlights();
        scrollToCurrent();
        updateCount();
    }

    private void navigate(int delta) {
        if (matches.isEmpty()) return;
        current = (current + delta + matches.size()) % matches.size();
        repaintHighlights();
        scrollToCurrent();
        updateCount();
    }

    private void clearTags() {
        Highlighter h = textPane.getHighlighter();
        for (Object t : tags) h.removeHighlight(t);
        tags.clear();
    }

    private void repaintHighlights() {
        clearTags();
        Highlighter h = textPane.getHighlighter();
        Highlighter.HighlightPainter normal = new DefaultHighlighter.DefaultHighlightPainter(theme.searchMatch);
        Highlighter.HighlightPainter strong = new DefaultHighlighter.DefaultHighlightPainter(theme.currentMatch);
        int len = textPane.getDocument().getLength();
        for (int i = 0; i < matches.size(); i++) {
            Range r = matches.get(i);
            if (r.start < 0 || r.end > len) continue;
            try {
                tags.add(h.addHighlight(r.start, r.end, i == current ? strong : normal));
            } catch (BadLocationException ignored) {
            }
        }
    }

    private void scrollToCurrent() {
        if (current < 0 || current >= matches.size()) return;
        try {
            Rectangle2D r = textPane.modelToView2D(matches.get(current).start);
            if (r != null) {
                Rectangle bounds = new Rectangle((int) r.getX(), (int) r.getY(),
                        (int) r.getWidth(), (int) r.getHeight());
                textPane.scrollRectToVisible(bounds);
            }
        } catch (BadLocationException ignored) {
        }
    }

    private void updateCount() {
        countLabel.setText(matches.isEmpty() ? "0/0" : (current + 1) + "/" + matches.size());
    }
}
```

- [ ] **Step 2: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 3: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/SearchBar.java
git commit -m "Add search bar with highlight-all and prev/next navigation"
```

---

## Task 8: The editor component (`Web3JsonEditor`)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/Web3JsonEditor.java`

Composes everything. Verified by build + manual smoke test.

- [ ] **Step 1: Write `Web3JsonEditor`**

`Web3JsonEditor.java`:

```java
package com.nccgroup.web3decoder.ui.editor;

import burp.api.montoya.logging.Logging;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import javax.swing.KeyStroke;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Toolkit;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.geom.Rectangle2D;
import java.util.List;
import java.util.Optional;

/**
 * A reusable, theme-matched JSON editor: syntax + semantic highlighting, a line-number
 * gutter, current-line and bracket highlighting, live JSON-validity, and a search bar.
 * Drop-in replacement for Burp's RawEditor at the call sites that render Web3 JSON.
 */
public final class Web3JsonEditor {

    private static final int RESTYLE_DEBOUNCE_MS = 200;

    private final Logging logging;
    private final JsonStyleScanner scanner = new JsonStyleScanner();
    private final JsonValidator validator = new JsonValidator();
    private final BracketMatcher bracketMatcher = new BracketMatcher();

    private EditorTheme theme = EditorTheme.resolve();
    private Color currentLineColor = theme.currentLine;

    private final JTextPane textPane = new JTextPane() {
        @Override
        protected void paintComponent(Graphics g) {
            // Non-opaque so we control the background; paint bg + current-line tint
            // beneath the text the UI draws in super.paintComponent.
            g.setColor(getBackground());
            g.fillRect(0, 0, getWidth(), getHeight());
            if (currentLineColor != null && getCaretPosition() >= 0) {
                try {
                    Rectangle2D r = modelToView2D(getCaretPosition());
                    if (r != null) {
                        g.setColor(currentLineColor);
                        g.fillRect(0, (int) r.getY(), getWidth(), (int) r.getHeight());
                    }
                } catch (BadLocationException ignored) {
                }
            }
            super.paintComponent(g);
        }
    };

    private final JScrollPane scrollPane = new JScrollPane(textPane);
    private final LineNumberGutter gutter = new LineNumberGutter(textPane, theme);
    private final SearchBar searchBar = new SearchBar(textPane, theme);

    private final JPanel panel = new JPanel(new BorderLayout()) {
        @Override
        public void updateUI() {
            super.updateUI();
            // Fired on Look-and-Feel (theme) change; guard against the super-ctor call
            // before our fields are initialized.
            if (textPane != null) {
                applyTheme();
            }
        }
    };

    private final Timer restyleTimer;

    private boolean programmaticEdit = false;
    private boolean modified = false;

    private Object bracketTag1;
    private Object bracketTag2;
    private Object errorTag;

    public Web3JsonEditor(boolean editable, Logging logging) {
        this.logging = logging;

        textPane.setOpaque(false);
        textPane.setEditable(editable);
        applyThemeToPane();
        scrollPane.getViewport().setBackground(theme.background);
        scrollPane.setRowHeaderView(gutter);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());

        panel.add(searchBar, BorderLayout.NORTH);
        panel.add(scrollPane, BorderLayout.CENTER);

        restyleTimer = new Timer(RESTYLE_DEBOUNCE_MS, e -> restyle());
        restyleTimer.setRepeats(false);

        textPane.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { onEdit(); }
            public void removeUpdate(DocumentEvent e) { onEdit(); }
            public void changedUpdate(DocumentEvent e) { /* attribute change: ignore */ }
        });

        textPane.addCaretListener(e -> {
            updateBracketHighlight();
            textPane.repaint();
        });

        int menuMask = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        textPane.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_F, menuMask), "web3-find");
        textPane.getActionMap().put("web3-find", new AbstractAction() {
            public void actionPerformed(ActionEvent e) {
                searchBar.open();
            }
        });
    }

    // ---- public API (mirrors what the call sites used from RawEditor) ----

    public Component getComponent() {
        return panel;
    }

    public void setText(String text) {
        programmaticEdit = true;
        try {
            textPane.setText(text != null ? text : "");
            textPane.setCaretPosition(0);
        } finally {
            programmaticEdit = false;
        }
        modified = false;
        restyle();
        gutter.revalidate();
        gutter.repaint();
        searchBar.refresh();
    }

    public String getText() {
        return textPane.getText();
    }

    public void setEditable(boolean editable) {
        textPane.setEditable(editable);
    }

    public boolean isModified() {
        return modified;
    }

    public String getSelectedText() {
        return textPane.getSelectedText();
    }

    public int selectionStart() {
        return textPane.getSelectionStart();
    }

    // ---- internals ----

    private void onEdit() {
        if (!programmaticEdit) {
            modified = true;
        }
        restyleTimer.restart();
        gutter.revalidate();
        gutter.repaint();
        searchBar.refresh();
    }

    private void restyle() {
        String text = textPane.getText();
        StyledDocument doc = textPane.getStyledDocument();

        SimpleAttributeSet def = new SimpleAttributeSet();
        StyleConstants.setForeground(def, theme.foreground);
        StyleConstants.setBold(def, false);
        doc.setCharacterAttributes(0, doc.getLength(), def, true);

        List<StyleSpan> spans = scanner.scan(text);
        int len = doc.getLength();
        for (StyleSpan s : spans) {
            if (s.start < 0 || s.start >= len) continue;
            int spanLen = Math.min(s.end, len) - s.start;
            if (spanLen <= 0) continue;
            doc.setCharacterAttributes(s.start, spanLen, attrFor(s.kind), false);
        }
        updateErrorIndicator(text);
    }

    private SimpleAttributeSet attrFor(StyleKind kind) {
        SimpleAttributeSet a = new SimpleAttributeSet();
        StyleConstants.setForeground(a, theme.color(kind));
        StyleConstants.setBold(a, kind == StyleKind.FUNCTION);
        return a;
    }

    private void updateBracketHighlight() {
        Highlighter h = textPane.getHighlighter();
        if (bracketTag1 != null) {
            h.removeHighlight(bracketTag1);
            bracketTag1 = null;
        }
        if (bracketTag2 != null) {
            h.removeHighlight(bracketTag2);
            bracketTag2 = null;
        }
        String text = textPane.getText();
        int caret = textPane.getCaretPosition();
        int partner = bracketMatcher.match(text, caret);
        if (partner < 0) return;
        int self = (caret < text.length() && isBracket(text.charAt(caret))) ? caret : caret - 1;
        if (self < 0) return;
        Highlighter.HighlightPainter p = new DefaultHighlighter.DefaultHighlightPainter(theme.bracket);
        try {
            bracketTag1 = h.addHighlight(self, self + 1, p);
            bracketTag2 = h.addHighlight(partner, partner + 1, p);
        } catch (BadLocationException ignored) {
        }
    }

    private void updateErrorIndicator(String text) {
        Highlighter h = textPane.getHighlighter();
        if (errorTag != null) {
            h.removeHighlight(errorTag);
            errorTag = null;
        }
        Optional<JsonValidator.ParseError> err = validator.validate(text);
        if (err.isEmpty()) {
            textPane.setToolTipText(null);
            return;
        }
        JsonValidator.ParseError pe = err.get();
        textPane.setToolTipText("JSON error: " + pe.message);
        int len = textPane.getDocument().getLength();
        if (pe.offset < 0 || len == 0) return;
        int start = Math.max(0, Math.min(pe.offset, len - 1));
        try {
            errorTag = h.addHighlight(start, Math.min(start + 1, len),
                    new UnderlinePainter(theme.color(StyleKind.ERROR)));
        } catch (BadLocationException ignored) {
        }
    }

    private void applyTheme() {
        theme = EditorTheme.resolve();
        currentLineColor = theme.currentLine;
        applyThemeToPane();
        scrollPane.getViewport().setBackground(theme.background);
        gutter.setTheme(theme);
        searchBar.setTheme(theme);
        restyle();
        panel.repaint();
    }

    private void applyThemeToPane() {
        textPane.setBackground(theme.background);
        textPane.setForeground(theme.foreground);
        textPane.setCaretColor(theme.caret);
        textPane.setSelectionColor(theme.selection);
        textPane.setFont(theme.font);
    }

    private static boolean isBracket(char c) {
        return c == '{' || c == '}' || c == '[' || c == ']' || c == '(' || c == ')';
    }

    /** Draws a flat underline under a [p0, p1) range, for the live JSON-error marker. */
    private static final class UnderlinePainter implements Highlighter.HighlightPainter {
        private final Color color;

        UnderlinePainter(Color color) {
            this.color = color;
        }

        @Override
        public void paint(Graphics g, int p0, int p1, java.awt.Shape bounds, javax.swing.text.JTextComponent c) {
            try {
                Rectangle2D r = c.modelToView2D(p0);
                if (r == null) return;
                Rectangle2D r2 = c.modelToView2D(Math.max(p0 + 1, p1));
                int y = (int) (r.getY() + r.getHeight()) - 1;
                int x1 = (int) r.getX();
                int x2 = r2 != null ? (int) r2.getX() : x1 + 6;
                g.setColor(color);
                g.drawLine(x1, y, Math.max(x2, x1 + 6), y);
            } catch (BadLocationException ignored) {
            }
        }
    }
}
```

- [ ] **Step 2: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL. (If `getMenuShortcutKeyMaskEx` or `modelToView2D` errors, confirm the Gradle toolchain is Java 21 per `build.gradle`.)

- [ ] **Step 3: Run the full test suite to confirm nothing regressed**

Run: `./gradlew :web3-decoder:test`
Expected: PASS (all existing tests plus the four new pure-logic test classes).

- [ ] **Step 4: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/editor/Web3JsonEditor.java
git commit -m "Add Web3JsonEditor composing highlighting, gutter, search, validity"
```

---

## Task 9: Integrate into `Web3RequestEditor`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestEditor.java`

- [ ] **Step 1: Swap the field and constructor**

Replace the import and field for `RawEditor` and the editor creation. Remove:

```java
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
```

Add:

```java
import com.nccgroup.web3decoder.ui.editor.Web3JsonEditor;
```

Change the field declaration:

```java
    private final RawEditor requestEditor;
```
to:
```java
    private final Web3JsonEditor requestEditor;
```

Change the constructor body (the `if (creationContext.editorMode() == EditorMode.READ_ONLY)` block) to:

```java
        boolean editable = creationContext.editorMode() != EditorMode.READ_ONLY;
        this.requestEditor = new Web3JsonEditor(editable, api.logging());
```

(`EditorMode` import stays; it is still referenced.)

- [ ] **Step 2: Update content read/write calls**

In `getRequest()`, replace:

```java
            String editedContent = new String(requestEditor.getContents().getBytes()).trim();
```
with:
```java
            String editedContent = requestEditor.getText().trim();
```

Throughout the file, replace every `requestEditor.setContents(byteArray(<X>.getBytes()))` with `requestEditor.setText(<X>)`. Concretely:

- `requestEditor.setContents(byteArray("No request context available.".getBytes()));` → `requestEditor.setText("No request context available.");`
- `requestEditor.setContents(byteArray("Invalid JSON-RPC request.".getBytes()));` → `requestEditor.setText("Invalid JSON-RPC request.");`
- `requestEditor.setContents(byteArray("No JSON-RPC calls found.".getBytes()));` → `requestEditor.setText("No JSON-RPC calls found.");`
- `requestEditor.setContents(byteArray("Unable to build request context key.".getBytes()));` → `requestEditor.setText("Unable to build request context key.");`
- `requestEditor.setContents(byteArray("No decodable eth_call entries found.".getBytes()));` → `requestEditor.setText("No decodable eth_call entries found.");`
- `requestEditor.setContents(byteArray(jsonOutput.getBytes()));` (both occurrences) → `requestEditor.setText(jsonOutput);`
- `requestEditor.setContents(byteArray(reason.getBytes()));` → `requestEditor.setText(reason);`
- `requestEditor.setContents(byteArray("Error decoding input data.".getBytes()));` → `requestEditor.setText("Error decoding input data.");`

The `import static burp.api.montoya.core.ByteArray.byteArray;` line is now unused — remove it.

- [ ] **Step 3: Update the overridden UI/selection/modified methods**

Replace:

```java
    @Override
    public Component uiComponent() {
        return requestEditor.uiComponent();
    }

    @Override
    public Selection selectedData() {
        return requestEditor.selection().orElse(null);
    }

    @Override
    public boolean isModified() {
        return requestEditor.isModified();
    }
```
with:
```java
    @Override
    public Component uiComponent() {
        return requestEditor.getComponent();
    }

    @Override
    public Selection selectedData() {
        String selected = requestEditor.getSelectedText();
        if (selected == null || selected.isEmpty()) {
            return null;
        }
        return Selection.selection(burp.api.montoya.core.ByteArray.byteArray(selected.getBytes()));
    }

    @Override
    public boolean isModified() {
        return requestEditor.isModified();
    }
```

(`Selection` is already imported.)

- [ ] **Step 4: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL. Fix any leftover `requestEditor.` calls flagged by the compiler.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestEditor.java
git commit -m "Use Web3JsonEditor in the Web3 Request tab"
```

---

## Task 10: Integrate into `Web3ResponseEditor`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3ResponseEditor.java`

- [ ] **Step 1: Swap the field and constructor**

Remove:

```java
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
```

Add:

```java
import com.nccgroup.web3decoder.ui.editor.Web3JsonEditor;
```

Change the field:

```java
    private final RawEditor responseEditor;
```
to:
```java
    private final Web3JsonEditor responseEditor;
```

Change the constructor line:

```java
        this.responseEditor = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
```
to:
```java
        this.responseEditor = new Web3JsonEditor(false, api.logging());
```

- [ ] **Step 2: Update content write calls**

Replace each `responseEditor.setContents(byteArray(<X>.getBytes()))` with `responseEditor.setText(<X>)`:

- `responseEditor.setContents(byteArray("No request/response context available for decoding.".getBytes()));` → `responseEditor.setText("No request/response context available for decoding.");`
- `responseEditor.setContents(byteArray("Unable to build request context key.".getBytes()));` → `responseEditor.setText("Unable to build request context key.");`
- `responseEditor.setContents(byteArray("No result to decode.".getBytes()));` → `responseEditor.setText("No result to decode.");`
- `responseEditor.setContents(byteArray(jsonOutput.getBytes()));` → `responseEditor.setText(jsonOutput);`
- `responseEditor.setContents(byteArray("Error decoding response".getBytes()));` → `responseEditor.setText("Error decoding response");`

Remove the now-unused `import static burp.api.montoya.core.ByteArray.byteArray;`.

- [ ] **Step 3: Update UI/selection/modified methods**

Replace:

```java
    @Override
    public Component uiComponent() {
        return responseEditor.uiComponent();
    }

    @Override
    public Selection selectedData() {
        return responseEditor.selection().orElse(null);
    }
```
with:
```java
    @Override
    public Component uiComponent() {
        return responseEditor.getComponent();
    }

    @Override
    public Selection selectedData() {
        String selected = responseEditor.getSelectedText();
        if (selected == null || selected.isEmpty()) {
            return null;
        }
        return Selection.selection(burp.api.montoya.core.ByteArray.byteArray(selected.getBytes()));
    }
```

And `isModified()` already returns `responseEditor.isModified();` — leave it (the component reports false for a read-only pane).

- [ ] **Step 4: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3ResponseEditor.java
git commit -m "Use Web3JsonEditor in the Web3 Response tab"
```

---

## Task 11: Integrate into `CalldataCodecPanel`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/CalldataCodecPanel.java`

- [ ] **Step 1: Swap the fields and imports**

Remove:

```java
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.RawEditor;
```

Add:

```java
import com.nccgroup.web3decoder.ui.editor.Web3JsonEditor;
```

Change the fields:

```java
    private final RawEditor calldataEditor;
    private final RawEditor decodedEditor;
```
to:
```java
    private final Web3JsonEditor calldataEditor;
    private final Web3JsonEditor decodedEditor;
```

Change the constructor initialization:

```java
        this.calldataEditor = api.userInterface().createRawEditor();
        this.decodedEditor = api.userInterface().createRawEditor();
```
to:
```java
        this.calldataEditor = new Web3JsonEditor(true, api.logging());
        this.decodedEditor = new Web3JsonEditor(true, api.logging());
```

- [ ] **Step 2: Update `initializeUI` wiring**

Remove the now-redundant editable calls:

```java
        calldataEditor.setEditable(true);
        decodedEditor.setEditable(true);
```
(the component is constructed editable). Then change:

```java
        editorsPanel.add(createEditorWithLabel("Encoded Calldata", calldataEditor.uiComponent()));
        editorsPanel.add(createEditorWithLabel("Decoded JSON", decodedEditor.uiComponent()));
```
to:
```java
        editorsPanel.add(createEditorWithLabel("Encoded Calldata", calldataEditor.getComponent()));
        editorsPanel.add(createEditorWithLabel("Decoded JSON", decodedEditor.getComponent()));
```

- [ ] **Step 3: Update content read/write helpers**

Change the read helper:

```java
    private String readEditorContents(RawEditor editor) {
        return new String(editor.getContents().getBytes(), StandardCharsets.UTF_8);
    }
```
to:
```java
    private String readEditorContents(Web3JsonEditor editor) {
        return editor.getText();
    }
```

Change the two `setContents` calls in `decodeCalldata()` / `reencodeCalldata()`:

```java
            decodedEditor.setContents(ByteArray.byteArray(prettyJson(decodeResult.output).getBytes(StandardCharsets.UTF_8)));
```
→
```java
            decodedEditor.setText(prettyJson(decodeResult.output));
```

and

```java
            calldataEditor.setContents(ByteArray.byteArray(reencoded.getBytes(StandardCharsets.UTF_8)));
```
→
```java
            calldataEditor.setText(reencoded);
```

`StandardCharsets` may become unused — if the compiler warns/errors on the unused import, remove `import java.nio.charset.StandardCharsets;`.

- [ ] **Step 4: Verify it compiles**

Run: `./gradlew :web3-decoder:compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 5: Run the full test suite**

Run: `./gradlew :web3-decoder:test`
Expected: PASS (no regressions).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/CalldataCodecPanel.java
git commit -m "Use Web3JsonEditor in the Calldata Codec panel"
```

---

## Task 12: Docs, dependency cleanup, build, and manual smoke test

**Files:**
- Modify: `docs/ARCHITECTURE.md`
- Modify: `docs/PROJECT_STRUCTURE.md`
- Modify: `web3-decoder/build.gradle`

- [ ] **Step 1: Remove the stale commented dependency**

In `web3-decoder/build.gradle`, delete the commented line:

```groovy
    //implementation 'com.fifesoft:rsyntaxtextarea:3.5.2'
```

- [ ] **Step 2: Document the component in `ARCHITECTURE.md`**

In the **Presentation layer** table (the `| Class | Role |` table), add a row:

```markdown
| `ui.editor.Web3JsonEditor` | Custom Swing JSON editor (highlighting, line gutter, search, live validity) used by both HTTP message tabs and the Calldata Codec. Pure UI — the only async is an EDT re-style debounce timer; no `SwingWorker`, no network. |
```

Under **Threading & caching model → EDT discipline**, append a sentence:

```markdown
- The `ui.editor` highlighting pass runs on the EDT, debounced ~200 ms; it does no I/O.
```

- [ ] **Step 3: Document the package in `PROJECT_STRUCTURE.md`**

Read `docs/PROJECT_STRUCTURE.md`, find where the `ui` package is described, and add an entry for the new `ui/editor` package listing its classes: `Web3JsonEditor` (public component), `JsonStyleScanner`, `JsonSearchEngine`, `JsonValidator`, `BracketMatcher` (pure logic), and `EditorTheme`, `LineNumberGutter`, `SearchBar` (Swing support). Match the file's existing formatting.

- [ ] **Step 4: Full build + test**

Run: `./gradlew :web3-decoder:test :web3-decoder:jar`
Expected: BUILD SUCCESSFUL; artifact at `web3-decoder/build/libs/web3-decoder.jar`.

- [ ] **Step 5: Manual smoke test in Burp** (cannot be automated)

1. In Burp: Extensions → Installed → add/reload the extension JAR at `web3-decoder/build/libs/web3-decoder.jar`.
2. Send an Ethereum JSON-RPC `eth_call` (or a batch) through Burp Proxy/Repeater.
3. Open the **Web3 Request** tab and confirm:
   - JSON is highlighted; the `function` value is bold/accented; addresses and hex are tinted; any `status`/`reason` error fields are red.
   - The line-number gutter appears; the caret's current line is tinted; placing the caret beside a `{`/`}`/`[`/`]` tints its partner.
   - **Ctrl/Cmd-F** opens the search bar; typing highlights all matches with a count; ▲▼ / Enter / Shift+Enter navigate; `Aa` and `.*` toggles work; an invalid regex tints the field without errors.
   - Edit an `args` value to malformed JSON → a red underline appears at the error with a tooltip; fix it → underline clears.
   - Edit a valid `args` value and send → the request re-encodes (unchanged round-trip behavior).
4. Open the **Web3 Response** tab → highlighting works and it is read-only.
5. Open the **Web3** suite tab → the Calldata Codec's two editors highlight; the encoded-calldata (hex) editor shows plain text without spurious coloring; Decode/Re-encode still work.
6. Toggle Burp's theme (User options → Display → light/dark) and confirm the editor colors follow.

- [ ] **Step 6: Commit**

```bash
git add docs/ARCHITECTURE.md docs/PROJECT_STRUCTURE.md web3-decoder/build.gradle
git commit -m "Document Web3JsonEditor and drop stale rsyntaxtextarea dependency"
```

---

## Self-review notes (for the implementer)

- **Spec coverage:** highlighting (Task 1), semantic rules (Task 1), search incl. regex/case (Task 2), validity (Task 3), bracket match (Task 4), theme (Task 5), gutter (Task 6), search bar UI (Task 7), composition incl. current-line + isModified + selection (Task 8), all three call sites (Tasks 9–11), docs (Task 12).
- **Type consistency:** the public API used by the call sites — `setText(String)`, `getText()`, `setEditable(boolean)`, `isModified()`, `getSelectedText()`, `selectionStart()`, `getComponent()` — is defined in Task 8 and consumed identically in Tasks 9–11. `StyleKind`/`StyleSpan`/`Range`/`ParseError` names match across tasks.
- **If a build step fails:** apply systematic-debugging — read the compiler/test output, fix the smallest thing, re-run the same command. Do not mark a task done while its verification command fails.
