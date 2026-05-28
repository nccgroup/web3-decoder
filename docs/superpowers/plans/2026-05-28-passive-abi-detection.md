# Passive ABI Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Passively detect Solidity ABIs embedded in HTTP responses (Burp proxy traffic), persist them in a fingerprint-keyed pool with selector indexing, raise Burp Scanner informational issues per response that introduces a new ABI, and use the pool as a decode fallback (between `etherscan` and `4byte`) so decode quality improves silently as the user browses target dapps.

**Architecture:** A linear pipeline `tokens → boundaries → lenient-parse → validate → store` composed of single-purpose units, each unit unit-tested in isolation. The pipeline is invoked from a new Burp `ScanCheck`. A new `DetectedAbiStore` (Burp `PersistedObject`, keyed by SHA-256 fingerprint, with an in-memory selector→fingerprint index) is consulted by `Web3DataDecoder` just before the existing 4byte fallback. Selector computation is extracted from `ABIInputDecoder` into a small reusable `AbiSelectorBuilder` so both decoder and validator share one implementation.

**Tech Stack:** Java 21, Burp Montoya API, web3j 5.0.2 (already brings `Hash.sha3String`), Jackson `databind` (already a transitive dep — used with `JsonReadFeature.ALLOW_UNQUOTED_FIELD_NAMES` + `ALLOW_SINGLE_QUOTES` to parse JS-object-literal ABIs without a custom parser), JUnit 5 + Mockito (existing project conventions).

**Spec:** [`docs/superpowers/specs/2026-05-28-passive-abi-detection-design.md`](../specs/2026-05-28-passive-abi-detection-design.md)

---

## File structure

**New files (production):**

```
web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/
  AbiSelectorBuilder.java         (extracted from ABIInputDecoder — canonical sig → 4-byte selector)
  AbiTokenScanner.java            (needle search; returns candidate offsets)
  AbiBoundaryExtractor.java       (walk left to [{ , right to matching ], string-aware)
  AbiNormalizer.java              (Jackson lenient parse + canonical re-serialise)
  AbiValidator.java               (type-vocab check, fingerprint, selector list)
  DetectedAbi.java                (immutable value object)
  DetectedAbiStore.java           (PersistedObject persistence + selector index + eviction)
  AbiDetectionPipeline.java       (facade: body string -> List<DetectedAbi>)
  AbiDetectionScanCheck.java      (Burp ScanCheck: passive only, dedup-aware AuditIssue)
```

**New files (tests):**

```
web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/
  AbiSelectorBuilderTest.java
  AbiTokenScannerTest.java
  AbiBoundaryExtractorTest.java
  AbiNormalizerTest.java
  AbiValidatorTest.java
  DetectedAbiStoreTest.java
  AbiDetectionPipelineTest.java
  AbiDetectionScanCheckTest.java

web3-decoder/src/test/resources/abi-detection/
  hive-auth-svelte-excerpt.js     (small, trimmed excerpt of the real Hive bundle)
  erc20-abi.json                  (plain JSON ABI fixture)
```

**Modified files (production):**

```
web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/
  ABIInputDecoder.java            (delegate buildMethodSelector → AbiSelectorBuilder; no behaviour change)
  Web3DataDecoder.java            (constructor adds DetectedAbiStore; decodeInput consults it between abiProvider null and 4byte)

web3-decoder/src/main/java/com/nccgroup/web3decoder/
  Web3DecoderExtension.java       (instantiate DetectedAbiStore once; register AbiDetectionScanCheck; thread store into Web3DataDecoder construction sites)
  Web3RequestContextDecoder.java  (accept DetectedAbiStore; pass to Web3DataDecoder)
```

**Modified files (tests):**

```
web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java
  (new case: abiProvider returns null, store contains matching ABI, decodeSource == "detected")
```

---

## Conventions used in this plan

- Package: all new production classes live in `com.nccgroup.web3decoder.detection`.
- Tests assert on **return values** and on **side effects via mocks** — no assertions on log output.
- All file paths below are relative to repo root.
- Build command for any test: `./gradlew :web3-decoder:test --tests <FullyQualifiedClassName>` (project uses Gradle; subproject is `web3-decoder`).
- Commit messages follow existing repo style (short, present-tense, no "feat:" / "fix:" prefixes — see `git log --oneline -10`).

---

## Task 1: Extract `AbiSelectorBuilder` from `ABIInputDecoder` (no behaviour change)

**Why first:** Both the decoder and the new `AbiValidator` need to compute 4-byte selectors from ABI function entries. The logic exists today as private static methods inside `ABIInputDecoder`. Extracting it once, with a test, lets both callers reuse it cleanly without duplicating the canonical-type construction.

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilder.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilderTest.java`
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/ABIInputDecoder.java` (delegate; remove duplicate private helpers)

- [ ] **Step 1: Write the failing test**

Create `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilderTest.java`:

```java
package com.nccgroup.web3decoder.detection;

import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.assertEquals;

class AbiSelectorBuilderTest {

    @Test
    void buildsBalanceOfSelector() {
        Map<String, Object> fn = Map.of(
                "name", "balanceOf",
                "inputs", List.of(Map.of("name", "owner", "type", "address"))
        );
        // balanceOf(address) → 0x70a08231
        assertEquals("0x70a08231", AbiSelectorBuilder.selectorFor(fn));
    }

    @Test
    void buildsTransferSelector() {
        Map<String, Object> fn = Map.of(
                "name", "transfer",
                "inputs", List.of(
                        Map.of("name", "to", "type", "address"),
                        Map.of("name", "value", "type", "uint256")
                )
        );
        // transfer(address,uint256) → 0xa9059cbb
        assertEquals("0xa9059cbb", AbiSelectorBuilder.selectorFor(fn));
    }

    @Test
    void buildsCanonicalSignatureForTuple() {
        Map<String, Object> fn = Map.of(
                "name", "multicall",
                "inputs", List.of(Map.of(
                        "name", "calls",
                        "type", "tuple[]",
                        "components", List.of(
                                Map.of("name", "target", "type", "address"),
                                Map.of("name", "callData", "type", "bytes")
                        )
                ))
        );
        // multicall((address,bytes)[]) → 0x5ae401dc (etherscan-verified)
        assertEquals("0x5ae401dc", AbiSelectorBuilder.selectorFor(fn));
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiSelectorBuilderTest`
Expected: FAIL with `AbiSelectorBuilder` not found.

- [ ] **Step 3: Create `AbiSelectorBuilder`**

Read `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/ABIInputDecoder.java` lines 195–225 first to copy the canonical-type / signature / selector logic verbatim.

Create `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilder.java`:

```java
package com.nccgroup.web3decoder.detection;

import org.web3j.crypto.Hash;

import java.util.List;
import java.util.Map;

/** Computes 4-byte function selectors from ABI function objects (Map representation). */
public final class AbiSelectorBuilder {

    private AbiSelectorBuilder() {}

    /** "0x" + first 8 hex chars of keccak256(canonicalSignature(fn)). */
    public static String selectorFor(Map<String, Object> functionDefinition) {
        String signature = canonicalSignature(functionDefinition);
        String hash = Hash.sha3String(signature);
        return "0x" + hash.substring(2, 10);
    }

    /** e.g. "transfer(address,uint256)" or "multicall((address,bytes)[])". */
    public static String canonicalSignature(Map<String, Object> functionDefinition) {
        StringBuilder sb = new StringBuilder();
        sb.append(functionDefinition.get("name")).append("(");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> inputs =
                (List<Map<String, Object>>) functionDefinition.get("inputs");
        if (inputs != null) {
            for (int i = 0; i < inputs.size(); i++) {
                sb.append(canonicalType(inputs.get(i)));
                if (i < inputs.size() - 1) sb.append(",");
            }
        }
        sb.append(")");
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static String canonicalType(Map<String, Object> input) {
        String type = (String) input.get("type");
        if (type == null) return "";
        if (type.startsWith("tuple")) {
            // type is "tuple" | "tuple[]" | "tuple[N]" — splice components into the parens
            List<Map<String, Object>> components =
                    (List<Map<String, Object>>) input.get("components");
            StringBuilder inner = new StringBuilder("(");
            if (components != null) {
                for (int i = 0; i < components.size(); i++) {
                    inner.append(canonicalType(components.get(i)));
                    if (i < components.size() - 1) inner.append(",");
                }
            }
            inner.append(")");
            // append any array suffix from the outer type (e.g. "[]")
            String suffix = type.substring("tuple".length());
            return inner.toString() + suffix;
        }
        return type;
    }
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiSelectorBuilderTest`
Expected: PASS (3 tests).

- [ ] **Step 5: Refactor `ABIInputDecoder` to use the new helper (no behaviour change)**

Read `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/ABIInputDecoder.java` to find the existing private methods. Replace the body of `buildMethodSelector` and `buildMethodSignature` with calls to `AbiSelectorBuilder.selectorFor` / `AbiSelectorBuilder.canonicalSignature`. Keep `buildCanonicalType` ONLY if it's used by other places in the file (search the file first); otherwise delete it.

The replacement of `buildMethodSelector(String methodSignature)` keeps the same signature for now — implementation just calls `Hash.sha3String` as before. The internal callsite that builds the signature should switch to `AbiSelectorBuilder.canonicalSignature(...)`.

Concretely, locate the call chain inside `ABIInputDecoder` that goes "function map → signature → selector" and replace it with a single `AbiSelectorBuilder.selectorFor(functionMap)` call. If the existing code calls `buildMethodSignature` separately (e.g. for display), keep one method that delegates to `AbiSelectorBuilder.canonicalSignature`.

- [ ] **Step 6: Run the full decoder test suite to confirm no regression**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3_decoder.decoder.ABIInputDecoderTest --tests com.nccgroup.web3_decoder.decoder.Web3DataDecoderTest`
Expected: PASS (all existing tests still pass).

- [ ] **Step 7: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilder.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiSelectorBuilderTest.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/ABIInputDecoder.java
git commit -m "Extract AbiSelectorBuilder for reuse outside ABIInputDecoder"
```

---

## Task 2: `AbiTokenScanner` — find candidate ABI start offsets

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiTokenScanner.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiTokenScannerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3decoder.detection;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AbiTokenScannerTest {

    @Test
    void findsUnquotedKeyHit() {
        String body = "var x=42; const W=[{type:\"function\",stateMutability:\"view\"}]; var y=1;";
        List<Integer> hits = AbiTokenScanner.findCandidateOffsets(body);
        assertEquals(1, hits.size());
        // hit points at the start of "stateMutability"
        assertTrue(body.startsWith("stateMutability:\"", hits.get(0)));
    }

    @Test
    void findsQuotedKeyHit() {
        String body = "{\"abi\":[{\"type\":\"function\",\"stateMutability\":\"view\"}]}";
        List<Integer> hits = AbiTokenScanner.findCandidateOffsets(body);
        assertEquals(1, hits.size());
        assertTrue(body.startsWith("\"stateMutability\":\"", hits.get(0)));
    }

    @Test
    void findsInternalTypeHit() {
        String body = "[{name:\"x\",type:\"uint256\",internalType:\"uint256\"}]";
        List<Integer> hits = AbiTokenScanner.findCandidateOffsets(body);
        assertEquals(1, hits.size());
    }

    @Test
    void multipleHitsReturnedInOrder() {
        String body = "stateMutability:\"a\" ... internalType:\"b\" ... stateMutability:\"c\"";
        List<Integer> hits = AbiTokenScanner.findCandidateOffsets(body);
        assertEquals(3, hits.size());
        assertTrue(hits.get(0) < hits.get(1));
        assertTrue(hits.get(1) < hits.get(2));
    }

    @Test
    void emptyBodyReturnsNothing() {
        assertEquals(List.of(), AbiTokenScanner.findCandidateOffsets(""));
    }

    @Test
    void noNeedleReturnsNothing() {
        assertEquals(List.of(), AbiTokenScanner.findCandidateOffsets("just regular code, no abi here"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiTokenScannerTest`
Expected: FAIL (class missing).

- [ ] **Step 3: Implement `AbiTokenScanner`**

```java
package com.nccgroup.web3decoder.detection;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Locates byte offsets in a response body that may mark the inside of a Solidity ABI.
 * Uses a small set of fixed needles that are present in either JS-object-literal or
 * strict-JSON forms of an ABI — both with very low false-positive rates outside
 * Solidity output.
 */
public final class AbiTokenScanner {

    private static final List<String> NEEDLES = Arrays.asList(
            "stateMutability:\"",
            "\"stateMutability\":\"",
            "internalType:\"",
            "\"internalType\":\""
    );

    private AbiTokenScanner() {}

    /** @return ascending list of offsets in {@code body} where any needle starts. */
    public static List<Integer> findCandidateOffsets(String body) {
        List<Integer> hits = new ArrayList<>();
        if (body == null || body.isEmpty()) return hits;
        for (String needle : NEEDLES) {
            int idx = 0;
            while ((idx = body.indexOf(needle, idx)) >= 0) {
                hits.add(idx);
                idx += needle.length();
            }
        }
        hits.sort(Integer::compareTo);
        return hits;
    }
}
```

- [ ] **Step 4: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiTokenScannerTest`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiTokenScanner.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiTokenScannerTest.java
git commit -m "Add AbiTokenScanner needle search for response bodies"
```

---

## Task 3: `AbiBoundaryExtractor` — walk to enclosing `[ ... ]`

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiBoundaryExtractor.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiBoundaryExtractorTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3decoder.detection;

import org.junit.jupiter.api.Test;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AbiBoundaryExtractorTest {

    @Test
    void extractsSimpleJsObjectArray() {
        String body = "const W=[{type:\"function\",stateMutability:\"view\"}]; tail";
        int hit = body.indexOf("stateMutability");
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, hit);
        assertTrue(extracted.isPresent());
        assertEquals("[{type:\"function\",stateMutability:\"view\"}]", extracted.get());
    }

    @Test
    void extractsNestedBracketsCorrectly() {
        String body = "x=[{a:[1,2,3],stateMutability:\"view\"}];";
        int hit = body.indexOf("stateMutability");
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, hit);
        assertTrue(extracted.isPresent());
        assertEquals("[{a:[1,2,3],stateMutability:\"view\"}]", extracted.get());
    }

    @Test
    void ignoresBracketsInStrings() {
        // The "]" inside the string must NOT close the array.
        String body = "x=[{name:\"weird]name\",stateMutability:\"view\"}];";
        int hit = body.indexOf("stateMutability");
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, hit);
        assertTrue(extracted.isPresent());
        assertEquals("[{name:\"weird]name\",stateMutability:\"view\"}]", extracted.get());
    }

    @Test
    void handlesEscapedQuotesInsideStrings() {
        String body = "x=[{name:\"a\\\"b\",stateMutability:\"view\"}];";
        int hit = body.indexOf("stateMutability");
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, hit);
        assertTrue(extracted.isPresent());
    }

    @Test
    void returnsEmptyWhenNoOpeningBracket() {
        String body = "just stateMutability:\"view\" floating with no brackets";
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, body.indexOf("stateMutability"));
        assertEquals(Optional.empty(), extracted);
    }

    @Test
    void returnsEmptyWhenUnbalanced() {
        String body = "x=[{stateMutability:\"view\"}"; // missing closing ]
        Optional<String> extracted = AbiBoundaryExtractor.extract(body, body.indexOf("stateMutability"));
        assertEquals(Optional.empty(), extracted);
    }
}
```

- [ ] **Step 2: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiBoundaryExtractorTest`
Expected: FAIL.

- [ ] **Step 3: Implement `AbiBoundaryExtractor`**

```java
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

        // Walk left from hitOffset, tracking bracket/brace depth in reverse, until depth
        // becomes negative for '[' (meaning we've crossed the opening bracket of the
        // array containing the hit). We use a *forward* scan from a candidate start to
        // verify the candidate is well-formed.

        // Cheap approach: locate the nearest '[' to the left of hit that is at top level
        // relative to surrounding code, then forward-scan with proper string-awareness to
        // find its matching ']'.

        int start = findEnclosingArrayStart(body, hitOffset);
        if (start < 0) return Optional.empty();

        int end = findMatchingClose(body, start);
        if (end < 0) return Optional.empty();

        return Optional.of(body.substring(start, end + 1));
    }

    /** Walk left from hit. The enclosing array start is the '[' for which, when scanning
     *  forward from it, the hit is reached at depth > 0. Cheap heuristic: pick the
     *  nearest '[' to the left that has a '{' immediately after it (possibly with
     *  whitespace) — ABI arrays always start with [{ . */
    private static int findEnclosingArrayStart(String body, int hitOffset) {
        int limit = Math.max(0, hitOffset - MAX_SCAN);
        for (int i = hitOffset; i >= limit; i--) {
            if (body.charAt(i) == '[') {
                // peek next non-whitespace char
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
```

- [ ] **Step 4: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiBoundaryExtractorTest`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiBoundaryExtractor.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiBoundaryExtractorTest.java
git commit -m "Add AbiBoundaryExtractor with string-aware bracket walk"
```

---

## Task 4: `AbiNormalizer` — Jackson lenient parse → canonical JSON

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiNormalizer.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiNormalizerTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3decoder.detection;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AbiNormalizerTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void normalisesJsObjectLiteralToJson() throws Exception {
        String input = "[{type:\"function\",name:\"foo\",inputs:[],outputs:[],stateMutability:\"view\"}]";
        Optional<String> normalised = AbiNormalizer.toCanonicalJson(input);
        assertTrue(normalised.isPresent());
        // strict-JSON-parseable
        JsonNode tree = mapper.readTree(normalised.get());
        assertEquals("function", tree.get(0).get("type").asText());
        assertEquals("foo", tree.get(0).get("name").asText());
    }

    @Test
    void normalisesPlainJsonUntouched() throws Exception {
        String input = "[{\"type\":\"function\",\"name\":\"bar\",\"inputs\":[],\"outputs\":[],\"stateMutability\":\"pure\"}]";
        Optional<String> normalised = AbiNormalizer.toCanonicalJson(input);
        assertTrue(normalised.isPresent());
        JsonNode tree = mapper.readTree(normalised.get());
        assertEquals("bar", tree.get(0).get("name").asText());
    }

    @Test
    void canonicalFormSortsKeysSoSameContentSameOutput() {
        String a = "[{type:\"function\",name:\"foo\",stateMutability:\"view\",inputs:[],outputs:[]}]";
        String b = "[{name:\"foo\",type:\"function\",inputs:[],outputs:[],stateMutability:\"view\"}]";
        Optional<String> normA = AbiNormalizer.toCanonicalJson(a);
        Optional<String> normB = AbiNormalizer.toCanonicalJson(b);
        assertTrue(normA.isPresent());
        assertTrue(normB.isPresent());
        assertEquals(normA.get(), normB.get());
    }

    @Test
    void rejectsNonsense() {
        assertEquals(Optional.empty(), AbiNormalizer.toCanonicalJson("this is not json or js"));
    }

    @Test
    void rejectsNonArray() {
        // Single object — ABIs must be arrays
        assertEquals(Optional.empty(), AbiNormalizer.toCanonicalJson("{type:\"function\",name:\"foo\"}"));
    }
}
```

- [ ] **Step 2: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiNormalizerTest`
Expected: FAIL.

- [ ] **Step 3: Implement `AbiNormalizer`**

```java
package com.nccgroup.web3decoder.detection;

import com.fasterxml.jackson.core.json.JsonReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.util.Optional;

/**
 * Parses a candidate ABI source (either strict JSON or a JS-object-literal slice as
 * found in minified dapp bundles) into a strict-JSON canonical form. Canonical form
 * has sorted keys and no extra whitespace, so byte-equal canonical strings represent
 * logically-equal ABIs.
 */
public final class AbiNormalizer {

    private static final ObjectMapper LENIENT = JsonMapper.builder()
            .enable(JsonReadFeature.ALLOW_UNQUOTED_FIELD_NAMES)
            .enable(JsonReadFeature.ALLOW_SINGLE_QUOTES)
            .enable(JsonReadFeature.ALLOW_TRAILING_COMMA)
            .enable(JsonReadFeature.ALLOW_UNESCAPED_CONTROL_CHARS)
            .build();

    private static final ObjectMapper CANONICAL = JsonMapper.builder()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .build();

    private AbiNormalizer() {}

    public static Optional<String> toCanonicalJson(String candidate) {
        if (candidate == null || candidate.isBlank()) return Optional.empty();
        try {
            JsonNode tree = LENIENT.readTree(candidate);
            if (tree == null || !tree.isArray()) return Optional.empty();
            return Optional.of(CANONICAL.writeValueAsString(tree));
        } catch (Exception e) {
            return Optional.empty();
        }
    }
}
```

- [ ] **Step 4: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiNormalizerTest`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiNormalizer.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiNormalizerTest.java
git commit -m "Add AbiNormalizer — lenient parse to canonical JSON"
```

---

## Task 5: `DetectedAbi` value + `AbiValidator` — type-vocab check, fingerprint, selectors

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/DetectedAbi.java`
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiValidator.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiValidatorTest.java`

- [ ] **Step 1: Create `DetectedAbi` value class**

```java
package com.nccgroup.web3decoder.detection;

import java.util.List;
import java.util.Objects;

/** Immutable record of a validated, fingerprinted ABI. */
public final class DetectedAbi {
    private final String fingerprint;   // SHA-256 hex of canonical JSON
    private final String canonicalJson; // strict JSON, sorted keys
    private final List<String> selectors; // unique 4-byte selectors, lowercase "0x..."

    public DetectedAbi(String fingerprint, String canonicalJson, List<String> selectors) {
        this.fingerprint = Objects.requireNonNull(fingerprint);
        this.canonicalJson = Objects.requireNonNull(canonicalJson);
        this.selectors = List.copyOf(selectors);
    }

    public String fingerprint() { return fingerprint; }
    public String canonicalJson() { return canonicalJson; }
    public List<String> selectors() { return selectors; }

    @Override
    public boolean equals(Object o) {
        return o instanceof DetectedAbi d && d.fingerprint.equals(this.fingerprint);
    }
    @Override
    public int hashCode() { return fingerprint.hashCode(); }
}
```

- [ ] **Step 2: Write the failing validator test**

```java
package com.nccgroup.web3decoder.detection;

import org.junit.jupiter.api.Test;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class AbiValidatorTest {

    @Test
    void acceptsValidErc20Fragment() {
        String canonical = "[{\"inputs\":[{\"name\":\"owner\",\"type\":\"address\"}]," +
                "\"name\":\"balanceOf\",\"outputs\":[{\"name\":\"\",\"type\":\"uint256\"}]," +
                "\"stateMutability\":\"view\",\"type\":\"function\"}]";
        Optional<DetectedAbi> result = AbiValidator.validate(canonical);
        assertTrue(result.isPresent());
        DetectedAbi abi = result.get();
        assertEquals(1, abi.selectors().size());
        assertEquals("0x70a08231", abi.selectors().get(0));
        // 64 hex chars
        assertEquals(64, abi.fingerprint().length());
    }

    @Test
    void rejectsArrayOfNonObjects() {
        Optional<DetectedAbi> result = AbiValidator.validate("[1,2,3]");
        assertEquals(Optional.empty(), result);
    }

    @Test
    void rejectsObjectMissingTypeField() {
        String json = "[{\"name\":\"foo\",\"inputs\":[],\"outputs\":[]}]";
        Optional<DetectedAbi> result = AbiValidator.validate(json);
        assertEquals(Optional.empty(), result);
    }

    @Test
    void rejectsUnknownType() {
        String json = "[{\"type\":\"nonsense\",\"name\":\"foo\"}]";
        assertEquals(Optional.empty(), AbiValidator.validate(json));
    }

    @Test
    void acceptsEventAndConstructorAlongsideFunction() {
        String json = "[" +
                "{\"type\":\"constructor\",\"inputs\":[],\"stateMutability\":\"nonpayable\"}," +
                "{\"type\":\"event\",\"name\":\"Transfer\",\"inputs\":[],\"anonymous\":false}," +
                "{\"type\":\"function\",\"name\":\"foo\",\"inputs\":[],\"outputs\":[],\"stateMutability\":\"view\"}" +
                "]";
        Optional<DetectedAbi> result = AbiValidator.validate(json);
        assertTrue(result.isPresent());
        // only the function contributes a selector
        assertEquals(1, result.get().selectors().size());
    }

    @Test
    void fingerprintIsStableForSameContent() {
        String json = "[{\"type\":\"function\",\"name\":\"foo\",\"inputs\":[],\"outputs\":[],\"stateMutability\":\"view\"}]";
        String fp1 = AbiValidator.validate(json).get().fingerprint();
        String fp2 = AbiValidator.validate(json).get().fingerprint();
        assertEquals(fp1, fp2);
    }

    @Test
    void fingerprintDiffersForDifferentContent() {
        String a = "[{\"type\":\"function\",\"name\":\"foo\",\"inputs\":[],\"outputs\":[],\"stateMutability\":\"view\"}]";
        String b = "[{\"type\":\"function\",\"name\":\"bar\",\"inputs\":[],\"outputs\":[],\"stateMutability\":\"view\"}]";
        assertNotEquals(AbiValidator.validate(a).get().fingerprint(),
                        AbiValidator.validate(b).get().fingerprint());
    }
}
```

- [ ] **Step 3: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiValidatorTest`
Expected: FAIL.

- [ ] **Step 4: Implement `AbiValidator`**

```java
package com.nccgroup.web3decoder.detection;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Confirms a canonical-JSON candidate is a real Solidity ABI, computes its content
 * fingerprint, and extracts the 4-byte selectors of all function entries.
 */
public final class AbiValidator {

    private static final Set<String> VALID_TYPES = Set.of(
            "function", "constructor", "event", "fallback", "receive", "error"
    );

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private AbiValidator() {}

    public static Optional<DetectedAbi> validate(String canonicalJson) {
        if (canonicalJson == null || canonicalJson.isBlank()) return Optional.empty();
        JsonNode tree;
        try {
            tree = MAPPER.readTree(canonicalJson);
        } catch (Exception e) {
            return Optional.empty();
        }
        if (tree == null || !tree.isArray() || tree.isEmpty()) return Optional.empty();

        Set<String> selectorSet = new LinkedHashSet<>();
        for (JsonNode entry : tree) {
            if (!entry.isObject()) return Optional.empty();
            JsonNode type = entry.get("type");
            if (type == null || !type.isTextual() || !VALID_TYPES.contains(type.asText())) {
                return Optional.empty();
            }
            if ("function".equals(type.asText())) {
                Map<String, Object> fnMap = treeToFunctionMap(entry);
                if (fnMap == null) return Optional.empty();
                selectorSet.add(AbiSelectorBuilder.selectorFor(fnMap));
            }
        }

        return Optional.of(new DetectedAbi(
                sha256Hex(canonicalJson),
                canonicalJson,
                new ArrayList<>(selectorSet)
        ));
    }

    /** Convert a function JsonNode to the Map<String,Object> shape AbiSelectorBuilder expects. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> treeToFunctionMap(JsonNode fn) {
        try {
            return MAPPER.convertValue(fn, Map.class);
        } catch (Exception e) {
            return null;
        }
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }
}
```

- [ ] **Step 5: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiValidatorTest`
Expected: PASS (7 tests).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/DetectedAbi.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiValidator.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiValidatorTest.java
git commit -m "Add AbiValidator with content fingerprint and selector list"
```

---

## Task 6: `DetectedAbiStore` — persistence, selector index, size cap

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/DetectedAbiStore.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/DetectedAbiStoreTest.java`

**Persistence shape (Burp `PersistedObject`):**

```
extensionData
└── detected_ABIs (PersistedObject)
    └── <fingerprint> (PersistedObject)
        ├── canonicalJson : String
        ├── selectorsCsv  : String   (comma-joined "0x...,0x..." — PersistedObject has no list API)
        ├── firstSeenUrl  : String
        └── firstSeenAt   : Long     (epoch millis)
```

A separate counter `_insertOrder` per entry lets us evict oldest-first.

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3decoder.detection;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DetectedAbiStoreTest {

    private MontoyaApi api;
    private PersistedObject root;

    @BeforeEach
    void setUp() {
        api = mock(MontoyaApi.class);
        Persistence persistence = mock(Persistence.class);
        root = new InMemoryPersistedObject();
        PersistedObject extData = new InMemoryPersistedObject();
        when(api.persistence()).thenReturn(persistence);
        when(persistence.extensionData()).thenReturn(extData);
        when(api.logging()).thenReturn(mock(Logging.class));
    }

    @Test
    void emptyStoreReturnsNoMatches() {
        DetectedAbiStore store = new DetectedAbiStore(api, 1024);
        assertEquals(List.of(), store.findBySelector("0x70a08231"));
    }

    @Test
    void savesAndFindsBySelector() {
        DetectedAbiStore store = new DetectedAbiStore(api, 1024);
        DetectedAbi abi = new DetectedAbi(
                "fp1", "[{...canonical...}]", List.of("0x70a08231"));
        boolean added = store.saveIfNew(abi, "https://example.com/bundle.js");
        assertTrue(added);
        List<DetectedAbi> found = store.findBySelector("0x70a08231");
        assertEquals(1, found.size());
        assertEquals("fp1", found.get(0).fingerprint());
    }

    @Test
    void duplicateFingerprintNotAddedTwice() {
        DetectedAbiStore store = new DetectedAbiStore(api, 1024);
        DetectedAbi abi = new DetectedAbi("fp1", "[]", List.of("0x70a08231"));
        assertTrue(store.saveIfNew(abi, "url1"));
        assertEquals(false, store.saveIfNew(abi, "url2"));
        assertEquals(1, store.findBySelector("0x70a08231").size());
    }

    @Test
    void reloadsFromPersistedObjectOnRestart() {
        DetectedAbiStore first = new DetectedAbiStore(api, 1024);
        first.saveIfNew(new DetectedAbi("fp1", "[]", List.of("0xaaaaaaaa")), "url");

        // Simulate restart: new store instance over same persistence.
        DetectedAbiStore second = new DetectedAbiStore(api, 1024);
        assertEquals(1, second.findBySelector("0xaaaaaaaa").size());
    }

    @Test
    void evictsOldestWhenAtCapacity() {
        DetectedAbiStore store = new DetectedAbiStore(api, 2);
        store.saveIfNew(new DetectedAbi("a", "[]", List.of("0x11111111")), "u");
        store.saveIfNew(new DetectedAbi("b", "[]", List.of("0x22222222")), "u");
        store.saveIfNew(new DetectedAbi("c", "[]", List.of("0x33333333")), "u");
        assertEquals(0, store.findBySelector("0x11111111").size()); // evicted
        assertEquals(1, store.findBySelector("0x22222222").size());
        assertEquals(1, store.findBySelector("0x33333333").size());
    }
}
```

- [ ] **Step 2: Add the `InMemoryPersistedObject` test helper**

The store needs to round-trip via Burp's `PersistedObject` interface. Create
`web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/InMemoryPersistedObject.java`:

```java
package com.nccgroup.web3decoder.detection;

import burp.api.montoya.persistence.PersistedObject;

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** Minimal in-memory implementation of Burp's PersistedObject for tests. Only the
 *  methods DetectedAbiStore actually calls are implemented; the rest throw. */
public class InMemoryPersistedObject implements PersistedObject {
    private final Map<String, Object> values = new HashMap<>();
    private final Map<String, PersistedObject> children = new HashMap<>();

    @Override public String getString(String key) { return (String) values.get(key); }
    @Override public void setString(String key, String value) { values.put(key, value); }

    @Override public Long getLong(String key) { return (Long) values.get(key); }
    @Override public void setLong(String key, long value) { values.put(key, value); }

    @Override public PersistedObject getChildObject(String key) { return children.get(key); }
    @Override public void setChildObject(String key, PersistedObject value) { children.put(key, value); }
    @Override public void deleteChildObject(String key) { children.remove(key); }
    @Override public Set<String> childObjectKeys() { return new LinkedHashSet<>(children.keySet()); }

    // Methods we don't use — left unimplemented. Add throws as needed if the test surface grows.
    @Override public Integer getInteger(String key) { throw new UnsupportedOperationException(); }
    @Override public void setInteger(String key, int value) { throw new UnsupportedOperationException(); }
    @Override public Boolean getBoolean(String key) { throw new UnsupportedOperationException(); }
    @Override public void setBoolean(String key, boolean value) { throw new UnsupportedOperationException(); }
    @Override public Short getShort(String key) { throw new UnsupportedOperationException(); }
    @Override public void setShort(String key, short value) { throw new UnsupportedOperationException(); }
    @Override public Byte getByte(String key) { throw new UnsupportedOperationException(); }
    @Override public void setByte(String key, byte value) { throw new UnsupportedOperationException(); }
    @Override public byte[] getByteArray(String key) { throw new UnsupportedOperationException(); }
    @Override public void setByteArray(String key, byte[] value) { throw new UnsupportedOperationException(); }
    @Override public burp.api.montoya.core.ByteArray getByteArray2(String key) { throw new UnsupportedOperationException(); }
    @Override public void setByteArray2(String key, burp.api.montoya.core.ByteArray value) { throw new UnsupportedOperationException(); }
    @Override public java.util.List<burp.api.montoya.persistence.PersistedObject> getChildObjectList(String key) { throw new UnsupportedOperationException(); }
    @Override public Set<String> stringKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> longKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> integerKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> shortKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> byteKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> booleanKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> byteArrayKeys() { return new LinkedHashSet<>(); }
    @Override public Set<String> byteArrayKeys2() { return new LinkedHashSet<>(); }
    @Override public Set<String> childObjectListKeys() { return new LinkedHashSet<>(); }
}
```

**Note:** Before writing this exact class, run `javap -p burp.api.montoya.persistence.PersistedObject` (or read the Montoya JAR's PersistedObject interface) to confirm the EXACT method signatures — Montoya has revised this interface across versions and the compiler will reject a partial implementation. Adjust the helper to match the signatures present in the project's pinned Montoya API version. The `getString` / `setString` / `getLong` / `setLong` / `getChildObject` / `setChildObject` / `deleteChildObject` / `childObjectKeys` methods are the only ones the store actually uses.

- [ ] **Step 3: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.DetectedAbiStoreTest`
Expected: FAIL (DetectedAbiStore missing).

- [ ] **Step 4: Implement `DetectedAbiStore`**

```java
package com.nccgroup.web3decoder.detection;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.PersistedObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Stores ABIs detected from passive scanning of HTTP responses. Keyed by content
 * fingerprint. Maintains an in-memory {@code selector -> fingerprints} index for
 * O(1) lookup during decode. Persists across Burp restarts via PersistedObject.
 * Enforces a configurable size cap with oldest-first eviction.
 */
public final class DetectedAbiStore {

    private static final String ROOT_KEY = "detected_ABIs";

    private final MontoyaApi api;
    private final int capacity;
    private final PersistedObject root;
    // fingerprint -> DetectedAbi (insertion-ordered for FIFO eviction)
    private final LinkedHashMap<String, DetectedAbi> abis = new LinkedHashMap<>();
    // selector -> list of fingerprints
    private final Map<String, List<String>> selectorIndex = new HashMap<>();
    private final AtomicLong insertCounter = new AtomicLong();

    public DetectedAbiStore(MontoyaApi api, int capacity) {
        this.api = api;
        this.capacity = capacity;
        this.root = initRoot();
        reloadFromPersistence();
    }

    private PersistedObject initRoot() {
        PersistedObject extData = api.persistence().extensionData();
        PersistedObject po = extData.getChildObject(ROOT_KEY);
        if (po == null) {
            po = PersistedObject.persistedObject();
            extData.setChildObject(ROOT_KEY, po);
        }
        return po;
    }

    private void reloadFromPersistence() {
        Set<String> keys = root.childObjectKeys();
        // Order by stored _insertOrder
        List<String> ordered = new ArrayList<>(keys);
        ordered.sort((a, b) -> {
            Long la = root.getChildObject(a).getLong("_insertOrder");
            Long lb = root.getChildObject(b).getLong("_insertOrder");
            return Long.compare(la == null ? 0 : la, lb == null ? 0 : lb);
        });
        long maxOrder = 0;
        for (String fp : ordered) {
            PersistedObject entry = root.getChildObject(fp);
            String json = entry.getString("canonicalJson");
            String csv = entry.getString("selectorsCsv");
            Long order = entry.getLong("_insertOrder");
            if (json == null) continue;
            List<String> selectors = csv == null || csv.isEmpty()
                    ? List.of() : Arrays.asList(csv.split(","));
            DetectedAbi abi = new DetectedAbi(fp, json, selectors);
            abis.put(fp, abi);
            for (String s : selectors) {
                selectorIndex.computeIfAbsent(s, k -> new ArrayList<>()).add(fp);
            }
            if (order != null && order > maxOrder) maxOrder = order;
        }
        insertCounter.set(maxOrder);
    }

    /** @return true if this fingerprint was new (and thus stored). */
    public synchronized boolean saveIfNew(DetectedAbi abi, String sourceUrl) {
        if (abis.containsKey(abi.fingerprint())) return false;

        // Evict oldest if at capacity
        while (abis.size() >= capacity) {
            String oldest = abis.keySet().iterator().next();
            removeInternal(oldest);
        }

        abis.put(abi.fingerprint(), abi);
        for (String selector : abi.selectors()) {
            selectorIndex.computeIfAbsent(selector, k -> new ArrayList<>()).add(abi.fingerprint());
        }

        PersistedObject entry = PersistedObject.persistedObject();
        entry.setString("canonicalJson", abi.canonicalJson());
        entry.setString("selectorsCsv", String.join(",", abi.selectors()));
        entry.setString("firstSeenUrl", sourceUrl == null ? "" : sourceUrl);
        entry.setLong("firstSeenAt", System.currentTimeMillis());
        entry.setLong("_insertOrder", insertCounter.incrementAndGet());
        root.setChildObject(abi.fingerprint(), entry);

        return true;
    }

    public synchronized List<DetectedAbi> findBySelector(String selector) {
        if (selector == null) return List.of();
        String normalized = selector.toLowerCase();
        List<String> fps = selectorIndex.get(normalized);
        if (fps == null) return List.of();
        List<DetectedAbi> result = new ArrayList<>(fps.size());
        for (String fp : fps) {
            DetectedAbi a = abis.get(fp);
            if (a != null) result.add(a);
        }
        return Collections.unmodifiableList(result);
    }

    public synchronized int size() { return abis.size(); }

    private void removeInternal(String fingerprint) {
        DetectedAbi abi = abis.remove(fingerprint);
        if (abi != null) {
            for (String s : abi.selectors()) {
                List<String> list = selectorIndex.get(s);
                if (list != null) {
                    list.remove(fingerprint);
                    if (list.isEmpty()) selectorIndex.remove(s);
                }
            }
        }
        root.deleteChildObject(fingerprint);
    }
}
```

- [ ] **Step 5: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.DetectedAbiStoreTest`
Expected: PASS (5 tests).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/DetectedAbiStore.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/DetectedAbiStoreTest.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/InMemoryPersistedObject.java
git commit -m "Add DetectedAbiStore with selector index and size cap"
```

---

## Task 7: `AbiDetectionPipeline` — facade gluing scanner → boundaries → normaliser → validator

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiDetectionPipeline.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiDetectionPipelineTest.java`
- Create fixture: `web3-decoder/src/test/resources/abi-detection/hive-auth-svelte-excerpt.js`

- [ ] **Step 1: Capture a Hive bundle fixture**

Manually copy a small (~2-4 KB) excerpt from `https://thehive.sc.nccgroup.com/_astro/auth.svelte.sU-yz64l.js` containing at least one full ABI literal. Save it as `web3-decoder/src/test/resources/abi-detection/hive-auth-svelte-excerpt.js`.

The excerpt MUST include the full `[{...}]` of one ABI plus a small amount of surrounding code on each side so the boundary extractor has realistic context.

> **If the URL is unreachable at execution time:** synthesise an equivalent fixture by hand — a JS const assignment of an ABI array with at least one `function` entry and one `event` entry. The integration test cares about shape, not the specific contract.

- [ ] **Step 2: Write the failing pipeline test**

```java
package com.nccgroup.web3decoder.detection;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AbiDetectionPipelineTest {

    @Test
    void emptyBodyYieldsEmptyList() {
        assertEquals(List.of(), AbiDetectionPipeline.detect(""));
    }

    @Test
    void irrelevantBodyYieldsEmptyList() {
        String body = "var x=1; function foo(){} const y='hello';";
        assertEquals(List.of(), AbiDetectionPipeline.detect(body));
    }

    @Test
    void detectsOneAbiInJsObjectLiteral() {
        String body = "junk const W=[{type:\"function\",name:\"foo\"," +
                "inputs:[],outputs:[],stateMutability:\"view\"}]; more junk";
        List<DetectedAbi> result = AbiDetectionPipeline.detect(body);
        assertEquals(1, result.size());
    }

    @Test
    void detectsMultipleDistinctAbis() {
        String body =
                "const A=[{type:\"function\",name:\"foo\",inputs:[],outputs:[],stateMutability:\"view\"}];" +
                "const B=[{type:\"function\",name:\"bar\",inputs:[],outputs:[],stateMutability:\"view\"}];";
        List<DetectedAbi> result = AbiDetectionPipeline.detect(body);
        assertEquals(2, result.size());
    }

    @Test
    void dedupesIdenticalAbisInSameResponse() {
        String fragment = "[{type:\"function\",name:\"foo\",inputs:[],outputs:[],stateMutability:\"view\"}]";
        String body = "const A=" + fragment + "; const B=" + fragment + ";";
        List<DetectedAbi> result = AbiDetectionPipeline.detect(body);
        assertEquals(1, result.size());
    }

    @Test
    void detectsHiveAuthSvelteFixture() throws IOException {
        String body = Files.readString(
                Path.of("src/test/resources/abi-detection/hive-auth-svelte-excerpt.js"));
        List<DetectedAbi> result = AbiDetectionPipeline.detect(body);
        assertTrue(result.size() >= 1, "expected at least one ABI detected in Hive excerpt");
        assertTrue(result.get(0).selectors().size() > 0,
                "expected at least one function selector");
    }
}
```

- [ ] **Step 3: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiDetectionPipelineTest`
Expected: FAIL.

- [ ] **Step 4: Implement `AbiDetectionPipeline`**

```java
package com.nccgroup.web3decoder.detection;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * End-to-end detection: body string -> list of validated, deduplicated ABIs.
 * Stateless. Callers (scan check, integration tests) wrap this with storage and
 * issue-raising logic.
 */
public final class AbiDetectionPipeline {

    private AbiDetectionPipeline() {}

    public static List<DetectedAbi> detect(String body) {
        if (body == null || body.length() < 16) return List.of();
        Map<String, DetectedAbi> byFingerprint = new LinkedHashMap<>();
        for (int offset : AbiTokenScanner.findCandidateOffsets(body)) {
            Optional<String> slice = AbiBoundaryExtractor.extract(body, offset);
            if (slice.isEmpty()) continue;
            Optional<String> canonical = AbiNormalizer.toCanonicalJson(slice.get());
            if (canonical.isEmpty()) continue;
            Optional<DetectedAbi> validated = AbiValidator.validate(canonical.get());
            if (validated.isEmpty()) continue;
            byFingerprint.putIfAbsent(validated.get().fingerprint(), validated.get());
        }
        return new ArrayList<>(byFingerprint.values());
    }
}
```

- [ ] **Step 5: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiDetectionPipelineTest`
Expected: PASS (6 tests).

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiDetectionPipeline.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiDetectionPipelineTest.java \
        web3-decoder/src/test/resources/abi-detection/hive-auth-svelte-excerpt.js
git commit -m "Add AbiDetectionPipeline facade with Hive bundle integration test"
```

---

## Task 8: `Web3DataDecoder` integration — detected lookup before 4byte

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/Web3DataDecoder.java`
- Modify: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java`

- [ ] **Step 1: Write the failing test (added to existing test class)**

Read `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java` to find an existing test (e.g. the 4byte fallback test) and model the new test after it. Add this method:

```java
@Test
void usesDetectedAbiPoolWhenProviderReturnsNull() throws Exception {
    // Existing mocks: ProxyDetector, AbiProvider, Logging, FourByteSignatureProvider
    // (re-use BeforeEach fixtures if present, else stand them up here)
    when(proxyDetector.getImplementationAddress(anyString())).thenReturn(null);
    when(abiProvider.getAbi(anyString())).thenReturn(null);
    when(abiProvider.getLastLookupMessage()).thenReturn("");

    // Build a detected ABI for ERC-20 balanceOf
    String balanceOfAbi = "[{\"inputs\":[{\"name\":\"owner\",\"type\":\"address\"}]," +
            "\"name\":\"balanceOf\",\"outputs\":[{\"name\":\"\",\"type\":\"uint256\"}]," +
            "\"stateMutability\":\"view\",\"type\":\"function\"}]";
    DetectedAbiStore store = mock(DetectedAbiStore.class);
    DetectedAbi detected = new DetectedAbi(
            "fp-test", balanceOfAbi, java.util.List.of("0x70a08231"));
    when(store.findBySelector("0x70a08231")).thenReturn(java.util.List.of(detected));

    Web3DataDecoder decoder = new Web3DataDecoder(
            proxyDetector, abiProvider, logging, fourByteSignatureProvider, store);

    String calldata = "0x70a08231"
            + "000000000000000000000000abcdefabcdefabcdefabcdefabcdefabcdefabcd";
    Map<String, Object> result = decoder.decodeInput("0xcontract", calldata);

    assertEquals("detected", result.get("decodeSource"));
    assertEquals("balanceOf", result.get("function"));
    verify(fourByteSignatureProvider, never()).lookupFunctionSignatures(anyString());
}
```

Required imports (add to existing imports if missing):

```java
import com.nccgroup.web3decoder.detection.DetectedAbi;
import com.nccgroup.web3decoder.detection.DetectedAbiStore;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
```

- [ ] **Step 2: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3_decoder.decoder.Web3DataDecoderTest`
Expected: FAIL — compilation error (new constructor signature missing) OR test fails because pool isn't consulted yet.

- [ ] **Step 3: Add a new constructor + integrate `DetectedAbiStore` into the fallback chain**

Modify `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/Web3DataDecoder.java`:

1. Add field + constructor overload:

```java
import com.nccgroup.web3decoder.detection.DetectedAbi;
import com.nccgroup.web3decoder.detection.DetectedAbiStore;

// near other fields:
private final DetectedAbiStore detectedAbiStore;

// new ctor (keep the existing two ctors, delegate them):
public Web3DataDecoder(ProxyDetector proxyDetector,
                       AbiProvider abiProvider,
                       Logging logging,
                       FourByteSignatureProvider fourByteSignatureProvider,
                       DetectedAbiStore detectedAbiStore) {
    this.proxyDetector = proxyDetector;
    this.abiProvider = abiProvider;
    this.logging = logging;
    this.fourByteSignatureProvider = fourByteSignatureProvider;
    this.detectedAbiStore = detectedAbiStore;
}

// adjust existing constructors to pass null for detectedAbiStore so existing callers compile.
public Web3DataDecoder(ProxyDetector proxyDetector, AbiProvider abiProvider, Logging logging) {
    this(proxyDetector, abiProvider, logging, null, null);
}
public Web3DataDecoder(ProxyDetector proxyDetector, AbiProvider abiProvider, Logging logging,
                       FourByteSignatureProvider fourByteSignatureProvider) {
    this(proxyDetector, abiProvider, logging, fourByteSignatureProvider, null);
}
```

2. In `decodeInput`, locate the existing block (around line 80-107) where `abiJson` is null and 4byte fallback runs. Insert the detected lookup **before** the 4byte block:

```java
if (abiJson == null && detectedAbiStore != null) {
    String selector = (inputData != null && inputData.length() >= 10)
            ? inputData.substring(0, 10).toLowerCase() : null;
    if (selector != null) {
        for (DetectedAbi candidate : detectedAbiStore.findBySelector(selector)) {
            try {
                Map<String, Object> tentative =
                        ABIInputDecoder.decodeInput(candidate.canonicalJson(), inputData);
                decoded = tentative;
                lastAbiJson = candidate.canonicalJson();
                abiJson = candidate.canonicalJson(); // mark non-null so 4byte block skips
                decodeSource = "detected";
                break;
            } catch (Exception ignored) {
                // try next candidate
            }
        }
    }
}
```

Place this immediately AFTER the existing `if (abiJson != null) { decoded = ABIInputDecoder.decodeInput(...); }` block and BEFORE the `else` that handles the 4byte fallback. Restructure the existing `else` to fire only when `abiJson` is still null at this point — easiest is to convert the existing `if/else` into:

```java
Map<String, Object> decoded = null;
if (abiJson != null) {
    lastAbiJson = abiJson;
    decoded = ABIInputDecoder.decodeInput(lastAbiJson, inputData);
}

// NEW: detected pool
if (decoded == null && detectedAbiStore != null) {
    String selector = (inputData != null && inputData.length() >= 10)
            ? inputData.substring(0, 10).toLowerCase() : null;
    if (selector != null) {
        for (DetectedAbi candidate : detectedAbiStore.findBySelector(selector)) {
            try {
                decoded = ABIInputDecoder.decodeInput(candidate.canonicalJson(), inputData);
                lastAbiJson = candidate.canonicalJson();
                decodeSource = "detected";
                break;
            } catch (Exception ignored) {}
        }
    }
}

// existing 4byte fallback — only if still null
if (decoded == null) {
    // ... existing 4byte block unchanged ...
}
```

Read lines 76-107 of `Web3DataDecoder.java` carefully before editing to keep proxy + lookupNote handling intact.

- [ ] **Step 4: Run the test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3_decoder.decoder.Web3DataDecoderTest`
Expected: PASS (all existing tests + the new one).

- [ ] **Step 5: Run full subproject tests to confirm no regression**

Run: `./gradlew :web3-decoder:test`
Expected: PASS — no test in the module breaks.

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/Web3DataDecoder.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java
git commit -m "Web3DataDecoder consults detected ABI pool before 4byte fallback"
```

---

## Task 9: `AbiDetectionScanCheck` — Burp passive ScanCheck raising informational issues

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiDetectionScanCheck.java`
- Create: `web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiDetectionScanCheckTest.java`

- [ ] **Step 1: Write the failing test**

The test mocks `HttpRequestResponse`, `HttpResponse`, and a `DetectedAbiStore`. It checks that:
- A response with no ABIs produces an empty audit result.
- A response with one new ABI produces one informational issue with detail mentioning the fingerprint and selectors.
- A second identical response (after the store already has that ABI) produces an empty audit result.

```java
package com.nccgroup.web3decoder.detection;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AbiDetectionScanCheckTest {

    private DetectedAbiStore store;
    private AbiDetectionScanCheck check;

    @BeforeEach
    void setUp() {
        store = mock(DetectedAbiStore.class);
        check = new AbiDetectionScanCheck(store);
    }

    @Test
    void emptyBodyProducesNoIssues() {
        AuditResult result = check.passiveAudit(mockRequestResponse(""));
        assertEquals(0, result.auditIssues().size());
    }

    @Test
    void newAbiProducesOneInformationalIssue() {
        String body = "[{type:\"function\",name:\"foo\",inputs:[],outputs:[],stateMutability:\"view\"}]";
        when(store.saveIfNew(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyString()))
                .thenReturn(true);
        AuditResult result = check.passiveAudit(mockRequestResponse(body));
        assertEquals(1, result.auditIssues().size());
        AuditIssue issue = result.auditIssues().get(0);
        assertEquals(burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION, issue.severity());
        assertTrue(issue.detail().contains("foo") || issue.detail().toLowerCase().contains("abi"));
    }

    @Test
    void alreadyKnownAbiProducesNoIssue() {
        String body = "[{type:\"function\",name:\"foo\",inputs:[],outputs:[],stateMutability:\"view\"}]";
        when(store.saveIfNew(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyString()))
                .thenReturn(false);
        AuditResult result = check.passiveAudit(mockRequestResponse(body));
        assertEquals(0, result.auditIssues().size());
    }

    private HttpRequestResponse mockRequestResponse(String body) {
        HttpResponse response = mock(HttpResponse.class);
        HttpRequest request = mock(HttpRequest.class);
        HttpRequestResponse rr = mock(HttpRequestResponse.class);
        when(response.bodyToString()).thenReturn(body);
        when(rr.response()).thenReturn(response);
        when(rr.request()).thenReturn(request);
        when(request.url()).thenReturn("https://example.com/bundle.js");
        return rr;
    }
}
```

- [ ] **Step 2: Run test to verify fail**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiDetectionScanCheckTest`
Expected: FAIL.

- [ ] **Step 3: Implement `AbiDetectionScanCheck`**

```java
package com.nccgroup.web3decoder.detection;

import burp.api.montoya.core.Marker;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Passive scan check that detects Solidity ABIs embedded in HTTP response bodies,
 * stores them, and raises one informational audit issue per response that introduces
 * a new ABI. Identical ABIs seen in later responses do not re-raise.
 */
public final class AbiDetectionScanCheck implements ScanCheck {

    private static final String ISSUE_NAME = "Solidity contract ABI detected";

    private final DetectedAbiStore store;

    public AbiDetectionScanCheck(DetectedAbiStore store) {
        this.store = store;
    }

    @Override
    public AuditResult activeAudit(HttpRequestResponse baseRequestResponse,
                                   AuditInsertionPoint auditInsertionPoint) {
        // No active scanning — passive only.
        return AuditResult.auditResult(List.of());
    }

    @Override
    public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
        if (baseRequestResponse == null || baseRequestResponse.response() == null) {
            return AuditResult.auditResult(List.of());
        }
        String body = baseRequestResponse.response().bodyToString();
        if (body == null || body.isEmpty()) {
            return AuditResult.auditResult(List.of());
        }

        List<DetectedAbi> found = AbiDetectionPipeline.detect(body);
        if (found.isEmpty()) return AuditResult.auditResult(List.of());

        String sourceUrl = baseRequestResponse.request() != null
                ? baseRequestResponse.request().url() : "";

        List<DetectedAbi> newlyAdded = new ArrayList<>();
        for (DetectedAbi abi : found) {
            if (store.saveIfNew(abi, sourceUrl)) newlyAdded.add(abi);
        }
        if (newlyAdded.isEmpty()) return AuditResult.auditResult(List.of());

        AuditIssue issue = AuditIssue.auditIssue(
                ISSUE_NAME,
                buildDetail(newlyAdded),
                /*remediation*/ "",
                sourceUrl,
                AuditIssueSeverity.INFORMATION,
                AuditIssueConfidence.CERTAIN,
                /*background*/ "Web3 Decoder detected one or more Solidity contract ABIs embedded in this response. They are now usable for decoding calldata.",
                /*remediationBackground*/ "",
                AuditIssueSeverity.INFORMATION,
                baseRequestResponse
        );
        return AuditResult.auditResult(List.of(issue));
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
        // We dedup at the store layer, so duplicates at the issue layer shouldn't happen.
        // If they do, keep the existing one.
        return ConsolidationAction.KEEP_EXISTING;
    }

    private String buildDetail(List<DetectedAbi> newlyAdded) {
        StringBuilder sb = new StringBuilder();
        sb.append("Detected ").append(newlyAdded.size())
          .append(" new Solidity ABI(s) in this response:\n\n");
        for (DetectedAbi abi : newlyAdded) {
            sb.append("- Fingerprint: ").append(abi.fingerprint()).append("\n");
            sb.append("  Selectors (")
              .append(abi.selectors().size()).append("): ")
              .append(abi.selectors().stream().limit(8).collect(Collectors.joining(", ")));
            if (abi.selectors().size() > 8) sb.append(", ...");
            sb.append("\n");
        }
        sb.append("\nThese ABIs are now available to decode matching JSON-RPC traffic.");
        return sb.toString();
    }
}
```

> **API signature note:** `AuditIssue.auditIssue(...)` has several overloads across Montoya versions. If the signature above does not match the pinned Montoya API, use whichever overload your version exposes — keep the same logical fields (name, detail, severity INFORMATION, confidence CERTAIN, request/response). Compiler errors here are easy to resolve by reading `burp.api.montoya.scanner.audit.issues.AuditIssue`.

- [ ] **Step 4: Run test to verify pass**

Run: `./gradlew :web3-decoder:test --tests com.nccgroup.web3decoder.detection.AbiDetectionScanCheckTest`
Expected: PASS (3 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/detection/AbiDetectionScanCheck.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/detection/AbiDetectionScanCheckTest.java
git commit -m "Add AbiDetectionScanCheck passive scanner with dedup-aware audit issue"
```

---

## Task 10: Wire `DetectedAbiStore` + `AbiDetectionScanCheck` into the extension

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java`
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java`

- [ ] **Step 1: Read the existing registration site**

Read `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java` (especially the `initialize(MontoyaApi api)` method around line 20-30) to confirm where handlers are registered.

Read `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java` to confirm where `Web3DataDecoder` is constructed (look for `new Web3DataDecoder(...)`).

- [ ] **Step 2: Instantiate the store + register the scan check**

In `Web3DecoderExtension.initialize`, after `api` is captured and before existing handler registrations:

```java
import com.nccgroup.web3decoder.detection.AbiDetectionScanCheck;
import com.nccgroup.web3decoder.detection.DetectedAbiStore;

// inside initialize(MontoyaApi api):
DetectedAbiStore detectedAbiStore = new DetectedAbiStore(api, 1024);
api.scanner().registerScanCheck(new AbiDetectionScanCheck(detectedAbiStore));
```

Pass `detectedAbiStore` to any place that constructs `Web3RequestContextDecoder` / `Web3DataDecoder`. If `Web3RequestContextDecoder` is constructed lazily (per-tab or per-chain), thread the store through its constructor.

- [ ] **Step 3: Thread the store through `Web3RequestContextDecoder`**

Modify `Web3RequestContextDecoder` to accept `DetectedAbiStore` in its constructor and pass it to every `new Web3DataDecoder(...)` call. Other call sites that construct `Web3RequestContextDecoder` (and there are several — search the repo) must pass the store too.

```bash
grep -rn "new Web3RequestContextDecoder(" /home/mario/burp/web3_decoder_2/web3-decoder/src
```

For each callsite, pass `detectedAbiStore` (or, for tests that don't care, pass `null` — the decoder tolerates null, see Task 8).

- [ ] **Step 4: Compile and run full test suite**

Run: `./gradlew :web3-decoder:test`
Expected: PASS — full suite green.

- [ ] **Step 5: Build the JAR**

Run: `./gradlew :web3-decoder:jar`
Expected: success; `web3-decoder/build/libs/web3-decoder.jar` produced.

- [ ] **Step 6: Smoke-load in Burp**

Per the user's preferred workflow (see memory `smoke-test-before-merge.md`), the **user** loads the JAR in Burp and manually verifies that:
- The extension loads without errors in `Extensions → Installed`.
- Browsing a dapp through the Burp proxy raises informational issues in the Issue Activity panel with name "Solidity contract ABI detected".
- An `eth_call` to a contract whose ABI was detected (and is not on Etherscan / cached) decodes via the detected pool with `decodeSource: "detected"`.

> **Do not** attempt to auto-launch Burp. Pause here and ask the user to confirm the smoke test before final commit.

- [ ] **Step 7: Commit**

After the user confirms smoke test:

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java
git commit -m "Register passive ABI detection scan check and thread store into decoder"
```

---

## Done criteria

- All new unit tests pass.
- `./gradlew :web3-decoder:test` green.
- `./gradlew :web3-decoder:jar` succeeds.
- User smoke-test confirmed: extension loads, browsing a dapp surfaces informational issues, detected ABIs decode matching JSON-RPC traffic with `decodeSource: "detected"`.
- README updated? **Not in this plan** — feature is silent / additive; documentation update can be a follow-up commit once UX is settled.

## Out of scope (explicitly deferred)

- UI panel listing detected ABIs / "promote to cache" action.
- Reordering detected vs etherscan in the fallback chain.
- Ethers.js human-readable string fragments.
- Truffle/Hardhat artifact wrappers.
- Active scanning.
