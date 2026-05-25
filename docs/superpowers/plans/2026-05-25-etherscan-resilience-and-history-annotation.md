# Etherscan Resilience + History Annotation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Throttle and harden Etherscan ABI lookups (≤5/sec, retry-on-limit, clear failure reasons surfaced to the user), then annotate Burp history rows with decoded Web3 function names — showing a multicall's *inner* calls, never the wrapper — without ever blocking live traffic.

**Architecture:** A process-wide rate limiter gates all Etherscan calls; a pure classifier maps Etherscan responses to a status enum (found / not-verified / missing-key / rate-limited / …); that status propagates `EtherscanAbiProvider → AbiProvider → Web3DataDecoder`, which writes a human reason into the decoded output and the Burp log. Annotation is non-blocking background-warm: an `HttpHandler` sets a placeholder note synchronously and enqueues a background job that runs the *existing* `decodeAndStore` decode (through the rate limiter), then rewrites the note via Burp's mutable `Annotations`.

**Tech Stack:** Java 21, Gradle (`./gradlew`), Montoya API 2026.4, web3j 5.0.2, JUnit 5 + Mockito 5. Main code package `com.nccgroup.web3decoder.*`; tests package `com.nccgroup.web3_decoder.*` (note the underscore).

---

## File Structure

**Phase 1 — Resilience layer**
- Create `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/AbiLookupStatus.java` — enum of lookup outcomes.
- Create `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanResponseClassifier.java` — **pure** function mapping `(httpStatus, body)` → outcome. No I/O.
- Create `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanRateLimiter.java` — process-wide min-interval limiter.
- Modify `.../abi/EtherscanAbiProvider.java` — gate calls through the limiter, retry on rate-limit, short-circuit missing key, record last status/message.
- Modify `.../abi/AbiProvider.java` — propagate `getLastLookupStatus()` / `getLastLookupMessage()`.
- Modify `.../decoder/Web3DataDecoder.java` — surface the reason in output (`abiLookupNote`) + Burp log.
- Tests: `.../web3_decoder/abi/EtherscanResponseClassifierTest.java`, `.../web3_decoder/abi/EtherscanRateLimiterTest.java`, extend `.../web3_decoder/decoder/Web3DataDecoderTest.java`.

**Phase 2 — History annotation**
- Create `.../annotation/Web3RequestSniffer.java` — **pure** "is this a candidate Web3 JSON-RPC request?" check.
- Create `.../annotation/AnnotationNoteBuilder.java` — **pure** flatten `decodeAndStore` rows → note string + raw-tx flag.
- Create `.../annotation/Web3HistoryAnnotator.java` — the `HttpHandler` (filter, placeholder, background executor).
- Modify `.../persistence/ExtensionConfig.java` — persisted on/off toggle.
- Modify `.../Web3DecoderExtension.java` — register the handler.
- Modify `.../ui/MainChainsPanel.java` — toggle checkbox.
- Tests: `.../web3_decoder/annotation/Web3RequestSnifferTest.java`, `.../web3_decoder/annotation/AnnotationNoteBuilderTest.java`.

**Conventions**
- Run all tests: `./gradlew test`
- Run one test class: `./gradlew test --tests "com.nccgroup.web3_decoder.abi.EtherscanResponseClassifierTest"`
- Compile only: `./gradlew compileJava`
- Build the loadable extension JAR: `./gradlew jar` → `web3-decoder/build/libs/web3-decoder.jar`

---

# PHASE 1 — Etherscan resilience layer

### Task 1: `AbiLookupStatus` enum

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/AbiLookupStatus.java`

- [ ] **Step 1: Create the enum**

```java
package com.nccgroup.web3decoder.abi;

/** Outcome of an ABI lookup, used to surface the real reason a decode did or didn't get an ABI. */
public enum AbiLookupStatus {
    FOUND,
    NOT_VERIFIED,
    MISSING_API_KEY,
    RATE_LIMITED,
    UNSUPPORTED_CHAIN,
    NO_EXPLORER,
    HTTP_ERROR,
    ERROR
}
```

- [ ] **Step 2: Compile**

Run: `./gradlew compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 3: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/AbiLookupStatus.java
git commit -m "Add AbiLookupStatus enum for ABI lookup outcomes"
```

---

### Task 2: `EtherscanResponseClassifier` (pure)

Classifies a raw Etherscan HTTP result into an outcome. This is where all the brittle string-matching lives, isolated so it is fully unit-testable without any network.

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanResponseClassifier.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/abi/EtherscanResponseClassifierTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3_decoder.abi;

import com.nccgroup.web3decoder.abi.AbiLookupStatus;
import com.nccgroup.web3decoder.abi.EtherscanResponseClassifier;
import com.nccgroup.web3decoder.abi.EtherscanResponseClassifier.Classification;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class EtherscanResponseClassifierTest {

    @Test
    void httpErrorWhenNot200() {
        Classification c = EtherscanResponseClassifier.classify(500, "");
        assertEquals(AbiLookupStatus.HTTP_ERROR, c.status());
        assertNull(c.abi());
    }

    @Test
    void rateLimitedOn429() {
        Classification c = EtherscanResponseClassifier.classify(429, "");
        assertEquals(AbiLookupStatus.RATE_LIMITED, c.status());
    }

    @Test
    void foundReturnsAbi() {
        String body = "{\"status\":\"1\",\"message\":\"OK\",\"result\":\"[{\\\"type\\\":\\\"function\\\"}]\"}";
        Classification c = EtherscanResponseClassifier.classify(200, body);
        assertEquals(AbiLookupStatus.FOUND, c.status());
        assertEquals("[{\"type\":\"function\"}]", c.abi());
    }

    @Test
    void rateLimitedFromBodyMessage() {
        String body = "{\"status\":\"0\",\"message\":\"NOTOK\",\"result\":\"Max calls per sec rate limit reached (5/sec)\"}";
        Classification c = EtherscanResponseClassifier.classify(200, body);
        assertEquals(AbiLookupStatus.RATE_LIMITED, c.status());
    }

    @Test
    void missingApiKeyFromBody() {
        String body = "{\"status\":\"0\",\"message\":\"NOTOK\",\"result\":\"Missing/Invalid API Key\"}";
        Classification c = EtherscanResponseClassifier.classify(200, body);
        assertEquals(AbiLookupStatus.MISSING_API_KEY, c.status());
    }

    @Test
    void notVerifiedFromBody() {
        String body = "{\"status\":\"0\",\"message\":\"NOTOK\",\"result\":\"Contract source code not verified\"}";
        Classification c = EtherscanResponseClassifier.classify(200, body);
        assertEquals(AbiLookupStatus.NOT_VERIFIED, c.status());
    }

    @Test
    void unsupportedChainFromBody() {
        String body = "{\"status\":\"0\",\"message\":\"NOTOK\",\"result\":\"Error! Unsupported chainid\"}";
        Classification c = EtherscanResponseClassifier.classify(200, body);
        assertEquals(AbiLookupStatus.UNSUPPORTED_CHAIN, c.status());
    }

    @Test
    void unparseableBodyIsError() {
        Classification c = EtherscanResponseClassifier.classify(200, "not json");
        assertEquals(AbiLookupStatus.ERROR, c.status());
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.abi.EtherscanResponseClassifierTest"`
Expected: FAIL — `EtherscanResponseClassifier` does not exist / does not compile.

- [ ] **Step 3: Implement the classifier**

```java
package com.nccgroup.web3decoder.abi;

import org.json.JSONObject;
import org.json.JSONTokener;

import java.util.Locale;

/** Pure mapping of a raw Etherscan HTTP result to an {@link AbiLookupStatus}. No I/O. */
public final class EtherscanResponseClassifier {

    public record Classification(AbiLookupStatus status, String abi, String message) {}

    private EtherscanResponseClassifier() {}

    public static Classification classify(int httpStatus, String body) {
        if (httpStatus == 429) {
            return new Classification(AbiLookupStatus.RATE_LIMITED, null, "HTTP 429 (rate limited)");
        }
        if (httpStatus != 200) {
            return new Classification(AbiLookupStatus.HTTP_ERROR, null, "HTTP " + httpStatus);
        }

        JSONObject json;
        try {
            json = new JSONObject(new JSONTokener(body));
        } catch (Exception e) {
            return new Classification(AbiLookupStatus.ERROR, null, "Unparseable explorer response");
        }

        String status = json.optString("status", "0");
        String result = json.optString("result", "");

        if ("1".equals(status)) {
            return new Classification(AbiLookupStatus.FOUND, result, "OK");
        }

        String lower = result.toLowerCase(Locale.ROOT);
        if (lower.contains("rate limit") || lower.contains("max calls per sec") || lower.contains("max rate")) {
            return new Classification(AbiLookupStatus.RATE_LIMITED, null, result);
        }
        if (lower.contains("api key")) { // "Missing/Invalid API Key", "Invalid API Key"
            return new Classification(AbiLookupStatus.MISSING_API_KEY, null, result);
        }
        if (lower.contains("unsupported chainid")) {
            return new Classification(AbiLookupStatus.UNSUPPORTED_CHAIN, null, result);
        }
        if (lower.contains("not verified") || lower.contains("no abi") || lower.contains("not been verified")) {
            return new Classification(AbiLookupStatus.NOT_VERIFIED, null, result);
        }
        return new Classification(AbiLookupStatus.ERROR, null, result.isEmpty() ? "Explorer returned status 0" : result);
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.abi.EtherscanResponseClassifierTest"`
Expected: PASS (all 8 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanResponseClassifier.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/abi/EtherscanResponseClassifierTest.java
git commit -m "Add pure Etherscan response classifier"
```

---

### Task 3: `EtherscanRateLimiter` (process-wide min-interval gate)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanRateLimiter.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/abi/EtherscanRateLimiterTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3_decoder.abi;

import com.nccgroup.web3decoder.abi.EtherscanRateLimiter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EtherscanRateLimiterTest {

    @Test
    void enforcesMinIntervalBetweenAcquires() throws InterruptedException {
        // 50 calls/sec -> 20ms min interval. 5 acquires => >= ~4*20ms = 80ms.
        EtherscanRateLimiter limiter = new EtherscanRateLimiter(50);
        long start = System.nanoTime();
        for (int i = 0; i < 5; i++) {
            limiter.acquire();
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsedMs >= 70, "Expected >=70ms for 5 acquires at 50/sec, got " + elapsedMs + "ms");
    }

    @Test
    void singletonIsStableAcrossCalls() {
        assertNotNull(EtherscanRateLimiter.getInstance());
        assertSame(EtherscanRateLimiter.getInstance(), EtherscanRateLimiter.getInstance());
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.abi.EtherscanRateLimiterTest"`
Expected: FAIL — `EtherscanRateLimiter` does not exist.

- [ ] **Step 3: Implement the limiter**

```java
package com.nccgroup.web3decoder.abi;

import java.util.concurrent.TimeUnit;

/**
 * Process-wide gate that spaces Etherscan calls to at most {@code maxCallsPerSecond}.
 * Etherscan's free tier allows 5 calls/sec shared across all chains for a key, and a
 * fresh provider is created per request, so this must be a singleton. {@link #acquire()}
 * blocks the calling (background) thread until the next slot is due.
 */
public class EtherscanRateLimiter {

    /** Etherscan free-tier limit (calls/sec). Tune here if a paid tier raises it. */
    public static final int DEFAULT_MAX_CALLS_PER_SECOND = 5;

    private static final EtherscanRateLimiter INSTANCE = new EtherscanRateLimiter(DEFAULT_MAX_CALLS_PER_SECOND);

    public static EtherscanRateLimiter getInstance() {
        return INSTANCE;
    }

    private final long minIntervalNanos;
    private long lastAcquireNanos = Long.MIN_VALUE;

    // Package-private for tests to inject a faster rate.
    EtherscanRateLimiter(int maxCallsPerSecond) {
        this.minIntervalNanos = 1_000_000_000L / Math.max(1, maxCallsPerSecond);
    }

    public synchronized void acquire() throws InterruptedException {
        long now = System.nanoTime();
        long earliest = lastAcquireNanos + minIntervalNanos;
        if (lastAcquireNanos != Long.MIN_VALUE && now < earliest) {
            TimeUnit.NANOSECONDS.sleep(earliest - now);
            now = System.nanoTime();
        }
        lastAcquireNanos = now;
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.abi.EtherscanRateLimiterTest"`
Expected: PASS (both tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanRateLimiter.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/abi/EtherscanRateLimiterTest.java
git commit -m "Add process-wide Etherscan rate limiter"
```

---

### Task 4: Wire limiter + classifier + retry + missing-key short-circuit into `EtherscanAbiProvider`

This task is network-bound (uses `api.http().sendRequest`), so it is verified by compilation + the downstream tests in Task 6 rather than a direct unit test. The brittle logic it depends on (classification) is already tested in Task 2.

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanAbiProvider.java`

- [ ] **Step 1: Add status fields, getters, and constants**

Add these imports near the top (after the existing imports):

```java
import com.nccgroup.web3decoder.abi.EtherscanResponseClassifier.Classification;
```

Add fields after `private final String blockExplorer;` (around line 28):

```java
    private static final int MAX_RETRIES = 2;          // few quick retries
    private static final long RETRY_WAIT_MILLIS = 1000; // ~1s fixed wait

    private AbiLookupStatus lastStatus = AbiLookupStatus.ERROR;
    private String lastMessage = "";

    public AbiLookupStatus getLastStatus() {
        return lastStatus;
    }

    public String getLastMessage() {
        return lastMessage;
    }
```

- [ ] **Step 2: Add the missing-key short-circuit at the top of `getAbi`**

Replace the body of `getAbi` (lines 47-59) with:

```java
    @Override
    public String getAbi(String contractAddress) {
        // The Etherscan v2 path requires a key; if it is blank, report it without
        // spending a call against the (shared, 5/sec) free-tier budget.
        if (apiKey == null || apiKey.isBlank()) {
            lastStatus = AbiLookupStatus.MISSING_API_KEY;
            lastMessage = "Etherscan API key not set for chain " + chainId;
            logging.logToOutput("Skipping Etherscan lookup for " + contractAddress
                    + ": no API key configured for chain " + chainId + ".");
            return null;
        }
        try {
            String abi = getAbiFromV2(contractAddress);
            if (abi != null) {
                return abi;
            }
            return getAbiFromLegacyExplorer(contractAddress);
        } catch (Exception e) {
            lastStatus = AbiLookupStatus.ERROR;
            lastMessage = "Explorer lookup error: " + e.getMessage();
            logging.logToError("Exception while fetching ABI from explorer for contract: " + contractAddress + ". Error: " + e.getMessage());
            return null;
        }
    }
```

- [ ] **Step 3: Route v2 lookups through the limiter + classifier + retry**

Replace `getAbiFromV2` (lines 61-98) with:

```java
    private String getAbiFromV2(String contractAddress) {
        if (!isV2SupportedChain(chainId)) {
            lastStatus = AbiLookupStatus.UNSUPPORTED_CHAIN;
            lastMessage = "Etherscan v2 does not support chain ID " + chainId;
            logging.logToOutput(lastMessage + ". Falling back to configured explorer host.");
            return null;
        }

        String url = String.format(
                "%s?chainid=%d&module=contract&action=getabi&address=%s&apikey=%s",
                ETHERSCAN_V2_ABI_PATH, chainId, contractAddress, apiKey);
        HttpService service = HttpService.httpService("https://" + ETHERSCAN_V2_HOST);

        Classification c = classifyWithRetry(service, url);
        lastStatus = c.status();
        lastMessage = c.message();

        switch (c.status()) {
            case FOUND:
                logging.logToOutput("ABI fetched from Etherscan v2 for contract: " + contractAddress + " (chainId " + chainId + ")");
                return c.abi();
            case UNSUPPORTED_CHAIN:
                synchronized (chainIdSupportCache) {
                    chainIdSupportCache.put(chainId, false);
                }
                logging.logToOutput("Etherscan v2 reported unsupported chain ID " + chainId + ". Falling back to configured explorer host.");
                return null;
            case RATE_LIMITED:
                logging.logToError("Etherscan v2 rate limited for contract " + contractAddress + " (chainId " + chainId + ") after retries.");
                return null;
            default:
                logging.logToOutput("ABI not resolved on Etherscan v2 for contract: " + contractAddress
                        + " (chainId " + chainId + "): " + c.message());
                return null;
        }
    }

    /** Sends the GET through the rate limiter, retrying a couple of times if rate limited. */
    private Classification classifyWithRetry(HttpService service, String pathAndQuery) {
        Classification last = null;
        for (int attempt = 0; attempt <= MAX_RETRIES; attempt++) {
            try {
                EtherscanRateLimiter.getInstance().acquire();
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return new Classification(AbiLookupStatus.ERROR, null, "Interrupted while waiting for rate limiter");
            }

            HttpRequest request = HttpRequest.httpRequest(
                    service, "GET " + pathAndQuery + " HTTP/1.1\r\nHost: " + service.host() + "\r\n\r\n");
            HttpResponse response = api.http().sendRequest(request).response();
            last = EtherscanResponseClassifier.classify(response.statusCode(), response.bodyToString());

            if (last.status() != AbiLookupStatus.RATE_LIMITED) {
                return last;
            }
            if (attempt < MAX_RETRIES) {
                try {
                    Thread.sleep(RETRY_WAIT_MILLIS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return last;
                }
            }
        }
        return last;
    }
```

- [ ] **Step 4: Route legacy-explorer lookups through limiter + classifier**

Replace `getAbiFromLegacyExplorer` (lines 100-115) with:

```java
    private String getAbiFromLegacyExplorer(String contractAddress) {
        String url = String.format("/api?module=contract&action=getabi&address=%s&apikey=%s", contractAddress, apiKey);
        HttpService service = HttpService.httpService("https://" + blockExplorer);

        Classification c = classifyWithRetry(service, url);
        lastStatus = c.status();
        lastMessage = c.message();

        if (c.status() == AbiLookupStatus.FOUND) {
            logging.logToOutput("ABI fetched from legacy explorer endpoint for contract: " + contractAddress + " via " + blockExplorer);
            return c.abi();
        }
        logging.logToOutput("ABI not resolved on legacy explorer for contract: " + contractAddress
                + " via " + blockExplorer + ": " + c.message());
        return null;
    }
```

Note: `isV2SupportedChain` still uses the old `executeGet` helper (a one-time `/v2/chainlist` probe). Leave `executeGet` in place — it is still referenced there.

- [ ] **Step 5: Compile**

Run: `./gradlew compileJava`
Expected: BUILD SUCCESSFUL. (If `executeGet` is now unused after Step 4, that is fine — `isV2SupportedChain` still calls it. Do not delete it.)

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/EtherscanAbiProvider.java
git commit -m "Rate-limit, retry, and classify Etherscan ABI lookups"
```

---

### Task 5: Propagate status through `AbiProvider`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/AbiProvider.java`

- [ ] **Step 1: Add status fields + getters**

Add fields after `private String lastAbiSource;` (line 20):

```java
    private AbiLookupStatus lastLookupStatus = AbiLookupStatus.FOUND;
    private String lastLookupMessage = "";

    public AbiLookupStatus getLastLookupStatus() {
        return lastLookupStatus;
    }

    public String getLastLookupMessage() {
        return lastLookupMessage;
    }
```

Keep the field declaration `private final IAbiProvider etherscanAbiProvider;` but also keep a typed handle so we can read its status. Change line 15 + line 29:

Replace `private final IAbiProvider etherscanAbiProvider;` with:

```java
    private final EtherscanAbiProvider etherscanAbiProvider;
```

Replace `this.etherscanAbiProvider = new EtherscanAbiProvider(api, chainId, blockExplorer, apiKey);` with the same (no change needed beyond the field type — the constructor call already returns `EtherscanAbiProvider`).

- [ ] **Step 2: Set status on each resolution branch in `getAbi`**

Replace the body of `getAbi` (lines 33-67) with:

```java
    @Override
    public String getAbi(String contractAddress) throws Exception {
        lastAbiSource = null;
        lastLookupStatus = AbiLookupStatus.FOUND;
        lastLookupMessage = "";

        String cachedAbi = cachedAbiProvider.getAbi(contractAddress);
        if (cachedAbi != null) {
            lastAbiSource = "cache";
            return cachedAbi;
        }

        String builtinAbi = builtinAbiProvider.getAbi(contractAddress);
        if (builtinAbi != null) {
            lastAbiSource = "builtin";
            return builtinAbi;
        }

        if (blockExplorer.isEmpty()) {
            lastLookupStatus = AbiLookupStatus.NO_EXPLORER;
            lastLookupMessage = "No block explorer configured for chain " + chainId;
            logging.logToOutput(lastLookupMessage + ". Explorer ABI fetch skipped.");
            return null;
        }

        String etherscanAbi = etherscanAbiProvider.getAbi(contractAddress);
        lastLookupStatus = etherscanAbiProvider.getLastStatus();
        lastLookupMessage = humanMessage(etherscanAbiProvider.getLastStatus(), etherscanAbiProvider.getLastMessage());
        if (etherscanAbi != null) {
            cachedAbis.saveAbi(chainId, contractAddress, etherscanAbi);
            lastAbiSource = "etherscan";
            lastLookupStatus = AbiLookupStatus.FOUND;
            logging.logToOutput("ABI fetched from Etherscan and cached for contract: " + contractAddress);
            return etherscanAbi;
        }
        logging.logToOutput("ABI not found for contract: " + contractAddress + " (" + lastLookupMessage + ")");
        return null;
    }

    /** Turns a raw explorer status/message into an analyst-facing sentence. */
    private String humanMessage(AbiLookupStatus status, String raw) {
        return switch (status) {
            case MISSING_API_KEY -> "Etherscan API key not set for chain " + chainId
                    + " — add it under the \"Web3\" tab → Chains.";
            case RATE_LIMITED -> "Rate limited by Etherscan for chain " + chainId + "; try again shortly.";
            case NOT_VERIFIED -> "Contract source is not verified on the explorer for chain " + chainId + ".";
            case UNSUPPORTED_CHAIN -> "The explorer does not support chain " + chainId + ".";
            case NO_EXPLORER -> "No block explorer configured for chain " + chainId + ".";
            case HTTP_ERROR -> "Explorer returned an HTTP error for chain " + chainId + " (" + raw + ").";
            case FOUND -> "";
            default -> (raw == null || raw.isBlank()) ? "ABI lookup failed for chain " + chainId + "." : raw;
        };
    }
```

- [ ] **Step 3: Add the import**

Ensure `AbiLookupStatus` is in scope — it is in the same package (`com.nccgroup.web3decoder.abi`), so no import is needed.

- [ ] **Step 4: Compile**

Run: `./gradlew compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/abi/AbiProvider.java
git commit -m "Propagate ABI lookup status and human reason through AbiProvider"
```

---

### Task 6: Surface the reason in `Web3DataDecoder` output + log

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/Web3DataDecoder.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java`

- [ ] **Step 1: Write the failing tests (append to `Web3DataDecoderTest`)**

Add these two test methods inside the class (no new imports needed — `mock`, `when`, `assertTrue`, `assertEquals`, `assertThrows` are already imported):

```java
    @Test
    @DisplayName("Surfaces the missing-key reason in output when falling back to 4byte")
    void testSurfacesLookupNoteOn4ByteFallback() throws Exception {
        ProxyDetector proxyDetector = mock(ProxyDetector.class);
        AbiProvider abiProvider = mock(AbiProvider.class);
        Logging logging = mock(Logging.class);
        FourByteSignatureProvider fourByte = mock(FourByteSignatureProvider.class);

        when(proxyDetector.getImplementationAddress(CONTRACT)).thenReturn(null);
        when(abiProvider.getAbi(CONTRACT)).thenReturn(null);
        when(abiProvider.getLastLookupMessage()).thenReturn("Etherscan API key not set for chain 1 — add it under the \"Web3\" tab → Chains.");
        when(fourByte.lookupFunctionSignatures("0x70a08231")).thenReturn(List.of("balanceOf(address)"));
        when(fourByte.buildSyntheticAbiFromSignature("balanceOf(address)")).thenReturn(tokenAbiJson);

        Web3DataDecoder decoder = new Web3DataDecoder(proxyDetector, abiProvider, logging, fourByte);
        Map<String, Object> decoded = decoder.decodeInput(CONTRACT, balanceOfInput());

        assertEquals("balanceOf(address)", decoded.get("function"));
        assertEquals("4byte", decoded.get("decodeSource"));
        assertTrue(((String) decoded.get("abiLookupNote")).contains("API key not set"));
    }

    @Test
    @DisplayName("Total failure exception carries the specific lookup reason")
    void testFailureExceptionCarriesReason() throws Exception {
        ProxyDetector proxyDetector = mock(ProxyDetector.class);
        AbiProvider abiProvider = mock(AbiProvider.class);

        when(proxyDetector.getImplementationAddress(CONTRACT)).thenReturn(null);
        when(abiProvider.getAbi(CONTRACT)).thenReturn(null);
        when(abiProvider.getLastLookupMessage()).thenReturn("Rate limited by Etherscan for chain 1; try again shortly.");

        Web3DataDecoder decoder = new Web3DataDecoder(proxyDetector, abiProvider, mock(Logging.class));

        Exception exception = assertThrows(Exception.class, () -> decoder.decodeInput(CONTRACT, balanceOfInput()));
        assertTrue(exception.getMessage().contains("Rate limited"));
    }
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.decoder.Web3DataDecoderTest"`
Expected: FAIL — `abiLookupNote` is absent; failure message lacks the reason.

- [ ] **Step 3: Capture and surface the reason in `decodeInput`**

In `Web3DataDecoder.decodeInput`, capture the reason whenever `abiJson` ends up null. Modify the `else` block that currently throws (lines 80-99) to:

```java
        } else {
            String lookupNote = abiProvider.getLastLookupMessage();
            if (lookupNote != null && !lookupNote.isBlank()) {
                logging.logToError("ABI unavailable for " + contractAddress + ": " + lookupNote);
            }
            if (fourByteSignatureProvider == null) {
                String base = proxyDetected
                        ? "Failed to retrieve ABI for implementation contract at " + implementationAddress
                                + " (proxy target " + contractAddress + ")"
                        : "Failed to retrieve ABI for contract at " + contractAddress;
                throw new Exception(appendReason(base, lookupNote));
            }
            try {
                FourByteDecode fourByteDecode = decodeWithFourByte(inputData);
                decoded = fourByteDecode.decoded;
                lastAbiJson = fourByteDecode.syntheticAbiJson;
                decodeSource = "4byte";
                if (lookupNote != null && !lookupNote.isBlank()) {
                    decoded.put("abiLookupNote", lookupNote);
                }
            } catch (Exception fourByteFailure) {
                String attempted = proxyDetected
                        ? ("implementation " + implementationAddress + " (proxy target " + contractAddress + ")")
                        : contractAddress;
                String base = "ABI lookup failed for " + attempted + "; " + fourByteFailure.getMessage();
                throw new Exception(appendReason(base, lookupNote));
            }
        }
```

Add this helper method to the class (e.g. just below `decodeInput`):

```java
    private static String appendReason(String base, String reason) {
        if (reason == null || reason.isBlank()) {
            return base;
        }
        return base + " — " + reason;
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.decoder.Web3DataDecoderTest"`
Expected: PASS (all tests, including the original 7).

- [ ] **Step 5: Run the full suite**

Run: `./gradlew test`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/Web3DataDecoder.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/Web3DataDecoderTest.java
git commit -m "Surface ABI lookup failure reason in decoder output and log"
```

**Phase 1 checkpoint:** The resilience layer is complete and shippable on its own — Etherscan calls are throttled, retried, and failures now explain themselves.

---

# PHASE 2 — History annotation

### Task 7: `Web3RequestSniffer` (pure candidate detection)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/Web3RequestSniffer.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/annotation/Web3RequestSnifferTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3_decoder.annotation;

import com.nccgroup.web3decoder.annotation.Web3RequestSniffer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Web3RequestSnifferTest {

    @Test
    void detectsEthCall() {
        assertTrue(Web3RequestSniffer.isCandidate(
                "{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\",\"params\":[{\"to\":\"0x1\",\"data\":\"0xabc\"}],\"id\":1}"));
    }

    @Test
    void detectsSendRawTransaction() {
        assertTrue(Web3RequestSniffer.isCandidate(
                "{\"jsonrpc\":\"2.0\",\"method\":\"eth_sendRawTransaction\",\"params\":[\"0x02f8...\"],\"id\":1}"));
    }

    @Test
    void detectsBatch() {
        assertTrue(Web3RequestSniffer.isCandidate(
                "[{\"method\":\"eth_call\",\"id\":1},{\"method\":\"eth_call\",\"id\":2}]"));
    }

    @Test
    void rejectsNonWeb3() {
        assertFalse(Web3RequestSniffer.isCandidate("{\"method\":\"eth_chainId\",\"id\":1}"));
        assertFalse(Web3RequestSniffer.isCandidate("<html>not json</html>"));
        assertFalse(Web3RequestSniffer.isCandidate(""));
        assertFalse(Web3RequestSniffer.isCandidate(null));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.annotation.Web3RequestSnifferTest"`
Expected: FAIL — class does not exist.

- [ ] **Step 3: Implement the sniffer**

```java
package com.nccgroup.web3decoder.annotation;

/**
 * Cheap, allocation-light check for whether a request body is a JSON-RPC call worth
 * decoding for annotation. Deliberately a substring scan (no JSON parse) so it can run
 * inline on the traffic path; the real parse happens later on a background thread.
 */
public final class Web3RequestSniffer {

    private Web3RequestSniffer() {}

    public static boolean isCandidate(String body) {
        if (body == null || body.isEmpty()) {
            return false;
        }
        return body.contains("eth_call") || body.contains("eth_sendRawTransaction");
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.annotation.Web3RequestSnifferTest"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/Web3RequestSniffer.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/annotation/Web3RequestSnifferTest.java
git commit -m "Add Web3 request sniffer for annotation candidate detection"
```

---

### Task 8: `AnnotationNoteBuilder` (pure flatten/format — inner calls, not the multicall wrapper)

Operates on the row structure returned by `Web3RequestContextDecoder.decodeAndStore`:
each row has `method`, optional `function`, and optional `nestedCalls` (a list of nodes, each with `function`, optional `rawCallData`, and possibly its own `nestedCalls`). When a row is a multicall, we descend into `nestedCalls` and emit the **leaf** function names, never the wrapper.

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/AnnotationNoteBuilder.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/annotation/AnnotationNoteBuilderTest.java`

- [ ] **Step 1: Write the failing test**

```java
package com.nccgroup.web3_decoder.annotation;

import com.nccgroup.web3decoder.annotation.AnnotationNoteBuilder;
import com.nccgroup.web3decoder.annotation.AnnotationNoteBuilder.Result;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnnotationNoteBuilderTest {

    private static Map<String, Object> row(Object... kv) {
        java.util.LinkedHashMap<String, Object> m = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    @Test
    void simpleCallShowsFunctionName() {
        Result r = AnnotationNoteBuilder.build(List.of(
                row("method", "eth_call", "status", "decoded", "function", "transfer(address,uint256)")));
        assertEquals("web3: transfer", r.notes());
        assertFalse(r.isRawTransaction());
    }

    @Test
    void multicallShowsInnerCallsNotWrapper() {
        Map<String, Object> mc = row(
                "method", "eth_call", "status", "decoded", "function", "aggregate3((address,bool,bytes)[])",
                "nestedCalls", List.of(
                        row("function", "transfer(address,uint256)"),
                        row("function", "approve(address,uint256)")));
        Result r = AnnotationNoteBuilder.build(List.of(mc));
        assertEquals("web3 mc: transfer, approve", r.notes());
    }

    @Test
    void nestedMulticallFlattensToLeaves() {
        Map<String, Object> inner = row("function", "aggregate((address,bytes)[])",
                "nestedCalls", List.of(row("function", "swap(uint256)")));
        Map<String, Object> mc = row("method", "eth_call", "function", "aggregate3((address,bool,bytes)[])",
                "nestedCalls", List.of(row("function", "transfer(address,uint256)"), inner));
        Result r = AnnotationNoteBuilder.build(List.of(mc));
        assertEquals("web3 mc: transfer, swap", r.notes());
    }

    @Test
    void truncatesLongLists() {
        Map<String, Object> mc = row("method", "eth_call", "function", "aggregate((address,bytes)[])",
                "nestedCalls", List.of(
                        row("function", "a()"), row("function", "b()"), row("function", "c()"),
                        row("function", "d()"), row("function", "e()"), row("function", "f()")));
        Result r = AnnotationNoteBuilder.build(List.of(mc));
        assertEquals("web3 mc: a, b, c, d (+2 more)", r.notes());
    }

    @Test
    void rawTransactionSetsFlag() {
        Result r = AnnotationNoteBuilder.build(List.of(
                row("method", "eth_sendRawTransaction", "status", "decoded", "function", "transfer(address,uint256)")));
        assertEquals("web3: transfer", r.notes());
        assertTrue(r.isRawTransaction());
    }

    @Test
    void undecodedNestedCallUsesSelectorFromRawCallData() {
        Map<String, Object> mc = row("method", "eth_call", "function", "aggregate((address,bytes)[])",
                "nestedCalls", List.of(row("status", "error", "rawCallData", "0xa9059cbb0000")));
        Result r = AnnotationNoteBuilder.build(List.of(mc));
        assertEquals("web3 mc: 0xa9059cbb", r.notes());
    }

    @Test
    void allUnresolvedYieldsGenericNote() {
        Result r = AnnotationNoteBuilder.build(List.of(
                row("method", "eth_call", "status", "error", "reason", "no abi")));
        assertEquals("web3: (unresolved)", r.notes());
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.annotation.AnnotationNoteBuilderTest"`
Expected: FAIL — class does not exist.

- [ ] **Step 3: Implement the note builder**

```java
package com.nccgroup.web3decoder.annotation;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Builds a short history-row note from {@code decodeAndStore} rows. For a multicall it
 * lists the inner leaf functions (e.g. {@code transfer, approve}) and never the wrapper
 * (e.g. {@code aggregate3}). Pure: no I/O, no Burp types.
 */
public final class AnnotationNoteBuilder {

    public record Result(String notes, boolean isRawTransaction) {}

    private static final int MAX_NAMES = 4;

    private AnnotationNoteBuilder() {}

    @SuppressWarnings("unchecked")
    public static Result build(List<Map<String, Object>> rows) {
        List<String> names = new ArrayList<>();
        boolean rawTx = false;
        boolean anyMulticall = false;

        if (rows != null) {
            for (Map<String, Object> row : rows) {
                if ("eth_sendRawTransaction".equals(row.get("method"))) {
                    rawTx = true;
                }
                List<Map<String, Object>> nested = (List<Map<String, Object>>) row.get("nestedCalls");
                if (nested != null && !nested.isEmpty()) {
                    anyMulticall = true;
                    collectLeaves(nested, names);
                } else {
                    String n = shortName(row);
                    if (n != null) {
                        names.add(n);
                    }
                }
            }
        }

        String prefix = anyMulticall ? "web3 mc: " : "web3: ";
        if (names.isEmpty()) {
            return new Result("web3: (unresolved)", rawTx);
        }

        StringBuilder sb = new StringBuilder(prefix);
        int shown = Math.min(names.size(), MAX_NAMES);
        for (int i = 0; i < shown; i++) {
            if (i > 0) sb.append(", ");
            sb.append(names.get(i));
        }
        if (names.size() > MAX_NAMES) {
            sb.append(" (+").append(names.size() - MAX_NAMES).append(" more)");
        }
        return new Result(sb.toString(), rawTx);
    }

    @SuppressWarnings("unchecked")
    private static void collectLeaves(List<Map<String, Object>> nodes, List<String> out) {
        for (Map<String, Object> node : nodes) {
            List<Map<String, Object>> deeper = (List<Map<String, Object>>) node.get("nestedCalls");
            if (deeper != null && !deeper.isEmpty()) {
                collectLeaves(deeper, out); // descend; skip the inner wrapper's own name
            } else {
                String n = shortName(node);
                if (n != null) {
                    out.add(n);
                }
            }
        }
    }

    /** Bare function name (drops the parameter list), or the 4-byte selector as a fallback. */
    private static String shortName(Map<String, Object> node) {
        Object fn = node.get("function");
        if (fn instanceof String s && !s.isBlank()) {
            int paren = s.indexOf('(');
            return paren > 0 ? s.substring(0, paren) : s;
        }
        Object raw = node.get("rawCallData");
        if (raw instanceof String r && r.startsWith("0x") && r.length() >= 10) {
            return r.substring(0, 10);
        }
        return null;
    }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `./gradlew test --tests "com.nccgroup.web3_decoder.annotation.AnnotationNoteBuilderTest"`
Expected: PASS (all 7 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/AnnotationNoteBuilder.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/annotation/AnnotationNoteBuilderTest.java
git commit -m "Add annotation note builder that flattens multicall inner calls"
```

---

### Task 9: Persisted annotation toggle in `ExtensionConfig`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/persistence/ExtensionConfig.java`

- [ ] **Step 1: Add the pref key + field**

Add after line 16 (`PREFS_SHARED_ETHERSCAN_KEY`):

```java
    private static final String PREFS_ANNOTATION_ENABLED = "annotation.enabled";
```

Add to the fields after `private String sharedEtherscanApiKey;` (line 22):

```java
    private boolean historyAnnotationEnabled;
```

- [ ] **Step 2: Load it in the constructor**

In the constructor, after the `sharedEtherscanApiKey` initialization (line 34), add:

```java
        Boolean storedAnnotation = preferences.getBoolean(PREFS_ANNOTATION_ENABLED);
        this.historyAnnotationEnabled = storedAnnotation == null ? true : storedAnnotation; // default ON
```

- [ ] **Step 3: Add getter + setter**

Add near the other accessors (e.g. after `setSharedEtherscanApiKey`, ~line 300):

```java
    public boolean isHistoryAnnotationEnabled() {
        return historyAnnotationEnabled;
    }

    public void setHistoryAnnotationEnabled(boolean enabled) {
        this.historyAnnotationEnabled = enabled;
        preferences.setBoolean(PREFS_ANNOTATION_ENABLED, enabled);
        api.logging().logToOutput("History annotation " + (enabled ? "enabled" : "disabled") + ".");
    }
```

- [ ] **Step 4: Compile**

Run: `./gradlew compileJava`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/persistence/ExtensionConfig.java
git commit -m "Add persisted history-annotation toggle (default on)"
```

---

### Task 10: SPIKE — confirm mutable `Annotations` re-render (manual, do before Task 11)

Background-warm depends on mutating a retained `Annotations` reference updating an already-recorded history row. Confirm this before building the real handler.

**Files:**
- Temporary: `web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/SpikeAnnotator.java` (deleted at the end of this task)

- [ ] **Step 1: Write a throwaway handler**

```java
package com.nccgroup.web3decoder.annotation;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.handler.*;

public class SpikeAnnotator implements HttpHandler {
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        Annotations ann = requestToBeSent.annotations();
        ann.setNotes("spike: pending");
        new Thread(() -> {
            try { Thread.sleep(3000); } catch (InterruptedException ignored) {}
            ann.setNotes("spike: UPDATED");
            ann.setHighlightColor(HighlightColor.YELLOW);
        }).start();
        return RequestToBeSentAction.continueWith(requestToBeSent, ann);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
```

- [ ] **Step 2: Register it temporarily**

In `Web3DecoderExtension.initialize`, add after the editor-provider registrations (line 23):

```java
        api.http().registerHttpHandler(new com.nccgroup.web3decoder.annotation.SpikeAnnotator());
```

- [ ] **Step 3: Build and load in Burp**

Run: `./gradlew jar`
Then in Burp: Extensions → add/reload `web3-decoder/build/libs/web3-decoder.jar`. Send any HTTP request through Proxy or Repeater.

- [ ] **Step 4: Observe**

Watch the history row's Notes column. Expected (success): it shows `spike: pending`, then after ~3s flips to `spike: UPDATED` with a yellow highlight — **without** re-sending.

**If it does NOT update:** record this in the plan and switch Task 11 to also compute a synchronous cache-only label so cached contracts are labeled before the row is recorded (the background job then only improves uncached rows on their *next* occurrence). Proceed either way — the cache warming in Task 11 is valuable regardless.

- [ ] **Step 5: Revert the spike**

Remove the temporary registration line from `Web3DecoderExtension.initialize` and delete `SpikeAnnotator.java`.

```bash
rm web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/SpikeAnnotator.java
git checkout web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java
```

No commit (spike is throwaway). Note the result in your working notes before continuing.

---

### Task 11: `Web3HistoryAnnotator` handler + register it

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/Web3HistoryAnnotator.java`
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java`

- [ ] **Step 1: Implement the handler**

```java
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
import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Non-blocking history annotation. The traffic-path method does only cheap string work:
 * it sets a placeholder note and enqueues a background job. A single background thread
 * runs the existing {@link Web3RequestContextDecoder} decode (which goes through the
 * Etherscan rate limiter) and rewrites the note via the mutable {@link Annotations}.
 */
public class Web3HistoryAnnotator implements HttpHandler {

    private final ExtensionConfig config;
    private final Logging logging;
    private final Web3RequestContextDecoder decoder;

    // One background worker => naturally serialized, so the rate limiter spaces calls.
    // Bounded queue with discard so a flood of traffic can never exhaust memory; dropped
    // rows simply keep their placeholder until seen again.
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(1000),
            r -> { Thread t = new Thread(r, "web3-annotator"); t.setDaemon(true); return t; },
            new ThreadPoolExecutor.DiscardPolicy());

    // Avoid decoding the same request twice while one is already queued/in-flight.
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();

    public Web3HistoryAnnotator(MontoyaApi api, ExtensionConfig config) {
        this.config = config;
        this.logging = api.logging();
        this.decoder = new Web3RequestContextDecoder(api, config, api.logging());
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        if (!config.isHistoryAnnotationEnabled()
                || requestToBeSent.toolSource().isFromTool(ToolType.EXTENSIONS)
                || !Web3RequestSniffer.isCandidate(requestToBeSent.bodyToString())) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }

        final HttpRequest request = requestToBeSent;
        final String key = Web3RequestContextDecoder.requestKey(request);
        final Annotations annotations = requestToBeSent.annotations();
        annotations.setNotes("web3: …"); // placeholder, replaced by the background job

        if (key != null && inFlight.add(key)) {
            executor.execute(() -> resolveAndAnnotate(request, key, annotations));
        }
        return RequestToBeSentAction.continueWith(requestToBeSent, annotations);
    }

    private void resolveAndAnnotate(HttpRequest request, String key, Annotations annotations) {
        try {
            HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse());
            List<Map<String, Object>> rows = decoder.decodeAndStore(rr, key);
            AnnotationNoteBuilder.Result result = AnnotationNoteBuilder.build(rows);
            annotations.setNotes(result.notes());
            if (result.isRawTransaction()) {
                annotations.setHighlightColor(HighlightColor.YELLOW);
            }
        } catch (Exception e) {
            logging.logToError("Annotation decode failed: " + e.getMessage());
        } finally {
            inFlight.remove(key);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
```

- [ ] **Step 2: Register the handler in `Web3DecoderExtension.initialize`**

Add after the response-editor registration (line 23):

```java
        api.http().registerHttpHandler(new com.nccgroup.web3decoder.annotation.Web3HistoryAnnotator(api, config));
```

- [ ] **Step 3: Build**

Run: `./gradlew jar`
Expected: BUILD SUCCESSFUL; `web3-decoder/build/libs/web3-decoder.jar` produced.

- [ ] **Step 4: Manual verification in Burp**

Load the JAR. Proxy a dApp's JSON-RPC traffic (or replay an `eth_call` to a verified contract via Repeater). Expected:
- History Notes column briefly shows `web3: …`, then the decoded label (e.g. `web3: transfer`).
- A multicall shows the inner calls (e.g. `web3 mc: transfer, approve`), **not** `aggregate3`.
- An `eth_sendRawTransaction` row gets a **yellow** highlight; plain `eth_call` rows get notes only.
- The extension's own Etherscan/RPC probe requests are **not** annotated.
- Watch the Web3 Decoder error log: with no API key set, decoded output / log states the key is missing rather than a generic failure.

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/annotation/Web3HistoryAnnotator.java \
        web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3DecoderExtension.java
git commit -m "Add non-blocking Web3 history annotator"
```

---

### Task 12: Annotation toggle checkbox in the Web3 tab

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/MainChainsPanel.java`

- [ ] **Step 1: Wrap the existing grid with a top options bar**

Replace the body of `initializeUI()` (lines 65-96) so the two-column grid moves into the CENTER of a BorderLayout and an options bar holds the checkbox in the NORTH:

```java
    private void initializeUI() {
        setLayout(new BorderLayout());

        JPanel optionsBar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JCheckBox annotateToggle = new JCheckBox("Annotate Web3 traffic in history",
                config.isHistoryAnnotationEnabled());
        annotateToggle.setToolTipText("Label Proxy/HTTP history rows with the decoded Web3 function name. "
                + "Turn off if it gets too noisy.");
        annotateToggle.addActionListener(e -> config.setHistoryAnnotationEnabled(annotateToggle.isSelected()));
        optionsBar.add(annotateToggle);

        JPanel grid = new JPanel(new GridLayout(1, 2)); // Two columns

        JPanel leftPanel = new JPanel(new GridLayout(2, 1));
        leftPanel.add(createTitledPanel("Chains Management", chainsListPanel));
        leftPanel.add(createTitledPanel("Cached ABIs", cachedAbisListPanel));

        JPanel rightPanel = new JPanel(new GridLayout(2, 1));
        rightPanel.add(createTitledPanel("ABI Editor", abiEditorPanel));
        rightPanel.add(createTitledPanel("Calldata Decode / Re-encode", calldataCodecPanel));

        grid.add(leftPanel);
        grid.add(rightPanel);

        add(optionsBar, BorderLayout.NORTH);
        add(grid, BorderLayout.CENTER);

        cachedAbisListPanel.setAbiSelectionListener((chainId, contractAddress, abi) -> {
            abiEditorPanel.setAbi(chainId, contractAddress, abi);
            calldataCodecPanel.setContext(chainId, contractAddress, abi);
        });
        abiEditorPanel.setAbiSaveListener(cachedAbisListPanel);
    }
```

(`java.awt.*` and `javax.swing.*` are already imported, so `FlowLayout`, `JCheckBox`, `BorderLayout`, `GridLayout` are available.)

- [ ] **Step 2: Build**

Run: `./gradlew jar`
Expected: BUILD SUCCESSFUL.

- [ ] **Step 3: Manual verification in Burp**

Open the **Web3** tab. Expected: a checkbox "Annotate Web3 traffic in history" at the top, checked by default. Unchecking it stops new rows from being annotated; the setting survives a Burp restart.

- [ ] **Step 4: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/ui/MainChainsPanel.java
git commit -m "Add history-annotation toggle to the Web3 tab"
```

---

### Final verification

- [ ] **Step 1: Full test suite**

Run: `./gradlew test`
Expected: PASS (all classes, including the original suite).

- [ ] **Step 2: Clean build of the loadable JAR**

Run: `./gradlew clean jar`
Expected: BUILD SUCCESSFUL; `web3-decoder/build/libs/web3-decoder.jar` exists.

- [ ] **Step 3: End-to-end smoke in Burp**

Load the JAR and proxy real dApp JSON-RPC traffic:
- Rows label with inner functions; multicalls show inner calls, not the wrapper.
- Raw-tx rows are yellow; the toggle disables/enables annotation and persists.
- Under heavy traffic, the browser is not visibly slowed (lookups are background + throttled).
- With no API key configured, the decoded output and log say the key is missing; under burst load, no flood of failed Etherscan calls (throttled to 5/sec, retried briefly).

---

## Notes for the executor
- **Test package is `com.nccgroup.web3_decoder`** (underscore); main code is `com.nccgroup.web3decoder` (no underscore). Don't mix them.
- The resilience layer (Phase 1) is shippable on its own; Phase 2 depends on it.
- Network/Burp/UI tasks (4, 5, 9, 11, 12) are verified by compile + manual Burp checks; the brittle logic they rely on is extracted into pure, unit-tested classes (Tasks 2, 3, 6, 7, 8).
- If the Task 10 spike fails, see its contingency note before implementing Task 11.
