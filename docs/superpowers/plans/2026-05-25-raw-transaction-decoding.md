# Raw Transaction Decoding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Decode `eth_sendRawTransaction` requests in the Web3 Request tab — show the transaction envelope (type, chain id, sender, target, nonce, value, gas, …) and decode the inner calldata into a function + args through the existing ABI pipeline. Read-only (no re-signing).

**Architecture:** A new pure helper `RawTransactionDecoder` wraps web3j's `TransactionDecoder` to turn a raw signed-tx hex into an envelope map (plus EC sender recovery). `Web3RequestContextDecoder` recognizes the new method, RLP-decodes the envelope, prefers the tx's *embedded* chain id, and feeds the extracted `(to, data)` into the existing per-call decode path — reusing ABI resolution, proxy detection, 4byte fallback, and multicall recursion unchanged.

**Tech Stack:** Java 21, web3j 5.0.2 (`org.web3j.crypto.TransactionDecoder` / `RawTransaction` / `SignedRawTransaction`), Jackson, JUnit 5 + Mockito, Gradle.

---

## File structure

- **Create** `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/RawTransactionDecoder.java` — pure raw-tx → envelope decoder. One responsibility; no network, no ABI.
- **Create** `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/RawTransactionDecoderTest.java` — unit tests using the two real sample transactions.
- **Modify** `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java` — extract per-call decode + lazy per-chain decoder building (Task 2), then add the raw-tx branch (Task 3).
- **Modify** `web3-decoder/src/test/java/com/nccgroup/web3decoder/Web3RequestContextDecoderTest.java` — add raw-tx orchestrator test (Task 3).
- **Modify** `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestEditor.java` — render the `transaction` envelope in the single view; make re-encode skip raw-tx entries (Task 4).
- **Modify** `docs/FEATURES.md`, `docs/ARCHITECTURE.md` — document the new capability (Task 5).

Each task ends with a commit. Run all gradle commands from the repo root (`/home/mario/burp/web3_decoder_2`).

---

## Task 1: `RawTransactionDecoder` (pure envelope decoder)

**Files:**
- Create: `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/RawTransactionDecoder.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/RawTransactionDecoderTest.java`

- [ ] **Step 1: Write the failing test**

Create `web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/RawTransactionDecoderTest.java`:

```java
package com.nccgroup.web3_decoder.decoder;

import com.nccgroup.web3decoder.decoder.ABIInputDecoder;
import com.nccgroup.web3decoder.decoder.RawTransactionDecoder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RawTransactionDecoderTest {

    // Real samples from the feature request: Uniswap V2 swapExactETHForTokens,
    // signer 0x2105…2e6, chainId 1337, nonce 0, value 1 ETH, gasLimit 300000.
    private static final String EIP1559_TX =
            "0x02f9015b820539808459682f00850df8475800830493e0947a250d5630b4cf539739df2c5dacb4c659f2488d"
            + "880de0b6b3a7640000b8e47ff36ab500000000000000000000000000000000000000000000009e0950598867d8"
            + "0000000000000000000000000000000000000000000000000000000000000000800000000000000000000000002"
            + "105eaa660ff62b14a5e093fc348e13ab63af2e600000000000000000000000000000000000000000000000000000"
            + "000623b16570000000000000000000000000000000000000000000000000000000000000002000000000000000000"
            + "0000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc20000000000000000000000006b175474e89094c44da98b954"
            + "eedeac495271d0fc001a005cfdf9ff11dea2d3e8781cb6ba140ae6e86a0922bfa75938b6f2456f513e24ca057f02b3"
            + "f7125edb59e22651d503bc296153860e3843f9d495ad21d898c8e20c3";

    private static final String LEGACY_TX =
            "0xf9015480850ba43b7400830493e0947a250d5630b4cf539739df2c5dacb4c659f2488d880de0b6b3a7640000b8e4"
            + "7ff36ab500000000000000000000000000000000000000000000009e0950598867d800000000000000000000000000"
            + "00000000000000000000000000000000000000800000000000000000000000002105eaa660ff62b14a5e093fc348e1"
            + "3ab63af2e600000000000000000000000000000000000000000000000000000000623b0bc3000000000000000000000"
            + "0000000000000000000000000000000000000000002000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ea"
            + "d9083c756cc20000000000000000000000006b175474e89094c44da98b954eedeac495271d0f820a95a00cdf02a5c6f"
            + "37fe05ea5678dd6708e8d34a1c2801c1965a1083e8df6d081863aa008a9ed313db94339015c366786b30cc304d74d6a"
            + "0b1d74cd77673ec43200f72f";

    private static final String UNISWAP_V2_ROUTER = "0x7a250d5630b4cf539739df2c5dacb4c659f2488d";
    private static final String SIGNER = "0x2105eaa660ff62b14a5e093fc348e13ab63af2e6";

    private static final String SWAP_ABI = "[{\"name\":\"swapExactETHForTokens\",\"type\":\"function\","
            + "\"inputs\":[{\"name\":\"amountOutMin\",\"type\":\"uint256\"},"
            + "{\"name\":\"path\",\"type\":\"address[]\"},"
            + "{\"name\":\"to\",\"type\":\"address\"},"
            + "{\"name\":\"deadline\",\"type\":\"uint256\"}],"
            + "\"outputs\":[{\"name\":\"amounts\",\"type\":\"uint256[]\"}]}]";

    @Test
    @DisplayName("Decodes an EIP-1559 raw transaction envelope")
    void decodesEip1559Envelope() {
        Map<String, Object> env = RawTransactionDecoder.decode(EIP1559_TX);
        assertEquals("eip1559", env.get("txType"));
        assertEquals(1337L, env.get("chainId"));
        assertEquals(SIGNER, env.get("from"));
        assertEquals(UNISWAP_V2_ROUTER, env.get("to"));
        assertEquals("0", env.get("nonce"));
        assertEquals("1000000000000000000", env.get("value"));
        assertEquals("60000000000", env.get("maxFeePerGas"));
        assertEquals("1500000000", env.get("maxPriorityFeePerGas"));
        assertEquals("300000", env.get("gasLimit"));
        assertNull(env.get("gasPrice"));
        assertTrue(((String) env.get("data")).startsWith("0x7ff36ab5"));
    }

    @Test
    @DisplayName("Decodes a legacy (EIP-155) raw transaction envelope")
    void decodesLegacyEnvelope() {
        Map<String, Object> env = RawTransactionDecoder.decode(LEGACY_TX);
        assertEquals("legacy", env.get("txType"));
        assertEquals(1337L, env.get("chainId"));
        assertEquals(SIGNER, env.get("from"));
        assertEquals(UNISWAP_V2_ROUTER, env.get("to"));
        assertEquals("0", env.get("nonce"));
        assertEquals("1000000000000000000", env.get("value"));
        assertEquals("50000000000", env.get("gasPrice"));
        assertEquals("300000", env.get("gasLimit"));
        assertNull(env.get("maxFeePerGas"));
        assertTrue(((String) env.get("data")).startsWith("0x7ff36ab5"));
    }

    @Test
    @DisplayName("Extracted calldata decodes through the existing ABI pipeline")
    void innerCalldataDecodes() throws Exception {
        Map<String, Object> env = RawTransactionDecoder.decode(EIP1559_TX);
        String data = (String) env.get("data");
        Map<String, Object> decoded = ABIInputDecoder.decodeInput(SWAP_ABI, data);
        assertEquals("swapExactETHForTokens(uint256,address[],address,uint256)", decoded.get("function"));
    }

    @Test
    @DisplayName("Rejects empty raw transaction hex")
    void rejectsEmpty() {
        assertThrows(IllegalArgumentException.class, () -> RawTransactionDecoder.decode("0x"));
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `./gradlew test --tests 'com.nccgroup.web3_decoder.decoder.RawTransactionDecoderTest'`
Expected: FAIL — compilation error, `RawTransactionDecoder` does not exist.

- [ ] **Step 3: Write the implementation**

Create `web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/RawTransactionDecoder.java`:

```java
package com.nccgroup.web3decoder.decoder;

import org.web3j.crypto.RawTransaction;
import org.web3j.crypto.SignedRawTransaction;
import org.web3j.crypto.TransactionDecoder;
import org.web3j.crypto.transaction.type.ITransaction;
import org.web3j.crypto.transaction.type.Transaction1559;
import org.web3j.crypto.transaction.type.Transaction2930;
import org.web3j.crypto.transaction.type.TransactionType;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Decodes a raw, signed Ethereum transaction — the single hex string carried by
 * {@code eth_sendRawTransaction} {@code params[0]} — into a readable envelope:
 * transaction type, chain id, recovered sender, target, nonce, value, gas fields,
 * and the inner calldata.
 *
 * <p>Pure and offline: it wraps web3j's {@link TransactionDecoder} and EC sender
 * recovery, performs no network I/O, and resolves no ABIs. The caller feeds the
 * returned {@code to}/{@code data} into the existing {@code Web3DataDecoder} path.
 *
 * <p>Supports legacy and typed transactions (EIP-2930/1559/4844/7702) as exposed
 * by web3j: 1559/4844/7702 extend {@link Transaction1559}, which extends
 * {@link Transaction2930}, so chain id and fee fields are read by {@code instanceof}.
 */
public final class RawTransactionDecoder {

    private RawTransactionDecoder() {
    }

    /**
     * @param rawTxHex 0x-prefixed signed raw transaction hex
     * @return an ordered envelope map. Keys: {@code txType}, {@code chainId}
     *         (Long, omitted for pre-EIP-155 legacy), {@code from} (omitted and
     *         replaced by {@code fromError} if recovery fails), {@code to} (null
     *         for contract creation), {@code nonce}, {@code value}, gas fields
     *         ({@code maxFeePerGas}+{@code maxPriorityFeePerGas} for 1559-family,
     *         else {@code gasPrice}), {@code gasLimit}, and {@code data}
     *         (0x-prefixed inner calldata). BigInteger fields are decimal strings.
     * @throws IllegalArgumentException if the hex is empty
     */
    public static Map<String, Object> decode(String rawTxHex) {
        if (rawTxHex == null || rawTxHex.isBlank() || "0x".equalsIgnoreCase(rawTxHex.trim())) {
            throw new IllegalArgumentException("Raw transaction hex is empty.");
        }

        RawTransaction rawTx = TransactionDecoder.decode(rawTxHex.trim());
        ITransaction inner = rawTx.getTransaction();

        Map<String, Object> env = new LinkedHashMap<>();
        env.put("txType", typeLabel(rawTx.getType()));

        Long chainId = extractChainId(rawTx, inner);
        if (chainId != null) {
            env.put("chainId", chainId);
        }

        if (rawTx instanceof SignedRawTransaction) {
            try {
                env.put("from", ((SignedRawTransaction) rawTx).getFrom());
            } catch (Exception e) {
                env.put("fromError", "Sender recovery failed: " + e.getMessage());
            }
        }

        env.put("to", normalizeAddress(rawTx.getTo()));
        env.put("nonce", rawTx.getNonce().toString());
        env.put("value", rawTx.getValue().toString());

        if (inner instanceof Transaction1559) {
            Transaction1559 tx1559 = (Transaction1559) inner;
            env.put("maxPriorityFeePerGas", tx1559.getMaxPriorityFeePerGas().toString());
            env.put("maxFeePerGas", tx1559.getMaxFeePerGas().toString());
        } else {
            env.put("gasPrice", rawTx.getGasPrice().toString());
        }
        env.put("gasLimit", rawTx.getGasLimit().toString());

        env.put("data", normalizeData(rawTx.getData()));
        return env;
    }

    private static Long extractChainId(RawTransaction rawTx, ITransaction inner) {
        if (inner instanceof Transaction2930) {
            // Covers EIP-2930/1559/4844/7702: chain id is an explicit field.
            return ((Transaction2930) inner).getChainId();
        }
        if (rawTx instanceof SignedRawTransaction) {
            // Legacy: derived from EIP-155 `v`; null for pre-EIP-155.
            return ((SignedRawTransaction) rawTx).getChainId();
        }
        return null;
    }

    private static String typeLabel(TransactionType type) {
        switch (type) {
            case EIP1559:
                return "eip1559";
            case EIP2930:
                return "eip2930";
            case EIP4844:
                return "eip4844";
            case EIP7702:
                return "eip7702";
            default:
                return "legacy";
        }
    }

    private static String normalizeAddress(String to) {
        if (to == null || to.isEmpty() || "0x".equalsIgnoreCase(to)) {
            return null; // contract creation
        }
        return to;
    }

    private static String normalizeData(String data) {
        // web3j stores tx data with the 0x prefix stripped (Numeric.cleanHexPrefix);
        // re-add it so the inner calldata is in the form the decoders expect.
        if (data == null || data.isEmpty()) {
            return "0x";
        }
        return data.startsWith("0x") ? data : "0x" + data;
    }
}
```

> **Implementation note:** web3j's `LegacyTransaction` stores `data` via
> `Numeric.cleanHexPrefix(...)`, so `getData()` returns the calldata *without* a `0x`
> prefix (unlike `getTo()`). `normalizeData` re-adds it; the unit test's
> `data.startsWith("0x7ff36ab5")` assertion guards this.

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew test --tests 'com.nccgroup.web3_decoder.decoder.RawTransactionDecoderTest'`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/decoder/RawTransactionDecoder.java \
        web3-decoder/src/test/java/com/nccgroup/web3_decoder/decoder/RawTransactionDecoderTest.java
git commit -m "Add RawTransactionDecoder for signed raw transactions

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

---

## Task 2: Refactor `Web3RequestContextDecoder` decode path (no behavior change)

Extract the per-call decode block into `decodeCallInto(...)` and build decoders lazily per chain id via `getOrBuildDecoder(...)`. This is a pure refactor: the existing `eth_call` behavior and error messages are unchanged, guarded by the existing `Web3RequestContextDecoderTest`.

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java`

- [ ] **Step 1: Add the `HashMap` import**

In the imports block, add (after `import java.util.ArrayList;`):

```java
import java.util.HashMap;
```

- [ ] **Step 2: Replace the body of `decodeAndStore`**

Replace the entire method `public List<Map<String, Object>> decodeAndStore(...) { ... }` (currently lines ~160–297) with:

```java
    public List<Map<String, Object>> decodeAndStore(HttpRequestResponse requestResponse, String requestKey) {
        List<Map<String, Object>> output = new ArrayList<>();

        JsonNode requestRoot;
        try {
            requestRoot = objectMapper.readTree(requestResponse.request().bodyToString());
        } catch (Exception e) {
            return output;
        }

        List<RpcBatchItem> items = collectRpcItems(requestRoot);
        if (items.isEmpty()) {
            return output;
        }

        // Decoders are built lazily per chain id and memoized for this request.
        // eth_call items resolve the endpoint's chain id (eth_chainId probe).
        Map<Integer, DecoderResult> decoderCache = new HashMap<>();

        for (RpcBatchItem item : items) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("index", item.index);
            if (item.id != null) {
                row.put("id", item.id);
            }
            row.put("method", item.method);

            if (item.rpcItem == null || !item.rpcItem.isObject()) {
                row.put("status", STATUS_SKIPPED);
                row.put("reason", "Entry is not a JSON object.");
                output.add(row);
                continue;
            }

            if (item.isEthCall()) {
                if (!item.hasDecodeInputs()) {
                    row.put("status", STATUS_SKIPPED);
                    row.put("reason", "Missing eth_call params[0].to or params[0].data.");
                    output.add(row);
                    continue;
                }
                DecoderResult dr = getOrBuildDecoder(chainId(requestResponse), requestResponse, decoderCache);
                if (dr.decoder == null) {
                    row.put("status", STATUS_ERROR);
                    row.put("reason", dr.unavailableReason);
                    output.add(row);
                    continue;
                }
                try {
                    decodeCallInto(row, dr.decoder, item.contractAddress, item.inputData, item.itemKey, requestKey);
                } catch (Exception e) {
                    row.put("status", STATUS_ERROR);
                    row.put("reason", e.getMessage());
                }
                output.add(row);
                continue;
            }

            row.put("status", STATUS_SKIPPED);
            row.put("reason", "Method is not eth_call.");
            output.add(row);
        }

        return output;
    }

    /**
     * Decodes one call's {@code (to, data)} into {@code row}, stores its
     * function/ABI context, and expands any nested multicall. Shared by the
     * {@code eth_call} and {@code eth_sendRawTransaction} paths.
     */
    private void decodeCallInto(Map<String, Object> row, Web3DataDecoder decoder, String to, String data,
                                String itemKey, String requestKey) throws Exception {
        Map<String, Object> decodedData = decoder.decodeInput(to, data);
        String decodedFunction = (String) decodedData.get("function");
        String decodedAbi = decoder.getLastAbi();
        if (decodedFunction != null && decodedAbi != null) {
            RequestContextStore.storeContext(requestKey, itemKey, decodedFunction, decodedAbi);
        }

        row.put("status", STATUS_DECODED);
        row.put("to", to);
        row.put("function", decodedFunction);
        row.put("args", decodedData.get("args"));
        if (decodedData.get("decodeSource") != null) {
            row.put("decodeSource", decodedData.get("decodeSource"));
        }
        if (Boolean.TRUE.equals(decodedData.get("isProxy"))) {
            Map<String, Object> proxyInfo = new LinkedHashMap<>();
            proxyInfo.put("isProxy", true);
            proxyInfo.put("proxyTarget", decodedData.get("proxyTarget"));
            proxyInfo.put("implementationAddress", decodedData.get("implementationAddress"));
            proxyInfo.put("decodedUsing", decodedData.get("decodedUsing"));
            row.put("proxy", proxyInfo);
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> decodedArgs = (Map<String, Object>) decodedData.get("args");
        if (decodedFunction != null && decodedArgs != null) {
            final Web3DataDecoder nestedDecoderRef = decoder;
            MulticallRecursiveDecoder.NestedCallDecoder wrappedNestedDecoder = (target, callData) -> {
                Map<String, Object> result = nestedDecoderRef.decodeInput(target, callData);
                String innerAbi = nestedDecoderRef.getLastAbi();
                if (result != null && innerAbi != null) {
                    result.put(MulticallRecursiveDecoder.ABI_STASH_KEY, innerAbi);
                }
                return result;
            };
            final String capturedRequestKey = requestKey;
            MulticallRecursiveDecoder.NestedContextRecorder contextRecorder =
                    (path, fn, abi) -> RequestContextStore.storeContext(capturedRequestKey, path, fn, abi);
            List<Map<String, Object>> nestedCalls = MulticallRecursiveDecoder.decodeNestedCalls(
                    to,
                    decodedFunction,
                    decodedArgs,
                    MULTICALL_MAX_DEPTH,
                    wrappedNestedDecoder,
                    itemKey,
                    contextRecorder
            );
            if (!nestedCalls.isEmpty()) {
                row.put("nestedCalls", nestedCalls);
            }
        }
    }

    /**
     * Returns a decoder for {@code chainId}, memoized in {@code cache}. When the
     * chain id is unresolved (-1) or not configured, returns a result carrying the
     * specific, actionable reason to surface on the row instead.
     */
    private DecoderResult getOrBuildDecoder(int chainId, HttpRequestResponse requestResponse,
                                            Map<Integer, DecoderResult> cache) {
        DecoderResult cached = cache.get(chainId);
        if (cached != null) {
            return cached;
        }

        DecoderResult result;
        if (chainId == -1) {
            result = DecoderResult.unavailable(REASON_CHAIN_ID_UNRESOLVED);
        } else {
            ChainInfo chainInfo = config.getChain(chainId);
            if (chainInfo == null) {
                logging.logToError("No chain configuration found for chainId " + chainId);
                result = DecoderResult.unavailable(chainNotConfiguredReason(chainId));
            } else {
                AbiProvider abiProvider = new AbiProvider(api, chainId, chainInfo.getExplorer(),
                        config.resolveExplorerAPIKey(chainInfo));
                ProxyDetector proxyDetector = new ProxyDetector(api, requestResponse.request().url());
                result = DecoderResult.available(new Web3DataDecoder(proxyDetector, abiProvider, logging,
                        new FourByteSignatureProvider(api)));
            }
        }
        cache.put(chainId, result);
        return result;
    }

    /** A built decoder, or the reason one could not be built for a chain id. */
    private static final class DecoderResult {
        final Web3DataDecoder decoder;
        final String unavailableReason;

        private DecoderResult(Web3DataDecoder decoder, String unavailableReason) {
            this.decoder = decoder;
            this.unavailableReason = unavailableReason;
        }

        static DecoderResult available(Web3DataDecoder decoder) {
            return new DecoderResult(decoder, null);
        }

        static DecoderResult unavailable(String reason) {
            return new DecoderResult(null, reason);
        }
    }
```

- [ ] **Step 3: Run the existing orchestrator + decoder tests to verify no regression**

Run: `./gradlew test --tests 'com.nccgroup.web3decoder.Web3RequestContextDecoderTest' --tests 'com.nccgroup.web3_decoder.decoder.*'`
Expected: PASS (both existing orchestrator tests still pass with their exact reason strings; all decoder tests pass).

- [ ] **Step 4: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java
git commit -m "Refactor decode path: extract decodeCallInto + lazy per-chain decoders

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

---

## Task 3: Recognize and decode `eth_sendRawTransaction`

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java`
- Test: `web3-decoder/src/test/java/com/nccgroup/web3decoder/Web3RequestContextDecoderTest.java`

- [ ] **Step 1: Write the failing orchestrator test**

In `Web3RequestContextDecoderTest.java`, add the new imports (alongside the existing Mockito static imports):

```java
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
```

Add this field next to `ETH_CALL_BODY`:

```java
    // eth_sendRawTransaction carrying the EIP-1559 sample (embedded chainId 1337).
    private static final String SEND_RAW_TX_BODY =
            "{\"id\":4700418092893,\"jsonrpc\":\"2.0\",\"method\":\"eth_sendRawTransaction\",\"params\":[\""
            + "0x02f9015b820539808459682f00850df8475800830493e0947a250d5630b4cf539739df2c5dacb4c659f2488d"
            + "880de0b6b3a7640000b8e47ff36ab500000000000000000000000000000000000000000000009e0950598867d8"
            + "0000000000000000000000000000000000000000000000000000000000000000800000000000000000000000002"
            + "105eaa660ff62b14a5e093fc348e13ab63af2e600000000000000000000000000000000000000000000000000000"
            + "000623b16570000000000000000000000000000000000000000000000000000000000000002000000000000000000"
            + "0000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc20000000000000000000000006b175474e89094c44da98b954"
            + "eedeac495271d0fc001a005cfdf9ff11dea2d3e8781cb6ba140ae6e86a0922bfa75938b6f2456f513e24ca057f02b3"
            + "f7125edb59e22651d503bc296153860e3843f9d495ad21d898c8e20c3\"]}";
```

Add this test method:

```java
    @Test
    void decodesRawTransactionEnvelopeAndUsesEmbeddedChainId() {
        MontoyaApi api = mock(MontoyaApi.class);
        Http http = mock(Http.class);
        Logging logging = mock(Logging.class);
        ExtensionConfig config = mock(ExtensionConfig.class);

        HttpRequest request = mock(HttpRequest.class);
        when(request.bodyToString()).thenReturn(SEND_RAW_TX_BODY);
        when(request.url()).thenReturn("https://rpc.test/raw");

        when(api.http()).thenReturn(http);
        // The chain id (1337) is embedded in the signed tx and not configured.
        when(config.getChain(1337)).thenReturn(null);

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);

        Web3RequestContextDecoder decoder = new Web3RequestContextDecoder(api, config, logging);
        List<Map<String, Object>> rows = decoder.decodeAndStore(requestResponse, "key-raw");

        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);

        @SuppressWarnings("unchecked")
        Map<String, Object> tx = (Map<String, Object>) row.get("transaction");
        assertEquals("eip1559", tx.get("txType"));
        assertEquals(1337L, tx.get("chainId"));
        assertEquals("0x2105eaa660ff62b14a5e093fc348e13ab63af2e6", tx.get("from"));
        assertEquals("0x7a250d5630b4cf539739df2c5dacb4c659f2488d", tx.get("to"));

        // The envelope is shown even though the inner decode can't proceed.
        assertEquals("error", row.get("status"));
        assertEquals(
                "Chain ID 1337 is not in your configured chains. Add it under the \"Web3\" tab → "
                        + "\"Chains Management\" to enable ABI-based decoding.",
                row.get("reason"));

        // Embedded chain id is authoritative: no eth_chainId probe is sent.
        verify(http, never()).sendRequest(any(HttpRequest.class));
    }
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `./gradlew test --tests 'com.nccgroup.web3decoder.Web3RequestContextDecoderTest'`
Expected: FAIL — `row.get("transaction")` is null and status is "skipped" with reason "Method is not eth_call." (the raw-tx branch isn't implemented yet).

- [ ] **Step 3: Add the `RawTransactionDecoder` import**

In `Web3RequestContextDecoder.java`, add (next to the other `decoder` imports):

```java
import com.nccgroup.web3decoder.decoder.RawTransactionDecoder;
```

- [ ] **Step 4: Add the `rawTxHex` field and predicate to `RpcBatchItem`**

In the `RpcBatchItem` class, add the field after `final String inputData;`:

```java
        final String rawTxHex;
```

Replace the constructor signature and body:

```java
        private RpcBatchItem(int index, JsonNode rpcItem, String itemKey, String method, String id,
                             String contractAddress, String inputData, String rawTxHex) {
            this.index = index;
            this.rpcItem = rpcItem;
            this.itemKey = itemKey;
            this.method = method;
            this.id = id;
            this.contractAddress = contractAddress;
            this.inputData = inputData;
            this.rawTxHex = rawTxHex;
        }
```

Add this predicate after `hasDecodeInputs()`:

```java
        boolean isSendRawTransaction() {
            return "eth_sendRawTransaction".equals(method);
        }
```

- [ ] **Step 5: Capture `rawTxHex` in `buildRpcItem`**

In `buildRpcItem`, update the early non-object return to pass the extra argument:

```java
        if (rpcItem == null || !rpcItem.isObject()) {
            return new RpcBatchItem(index, rpcItem, "index:" + index, null, null, null, null, null);
        }
```

Then, after the existing `to`/`data` extraction block (after the `if (params != null && params.isArray() ...)` block, before the `return`), add:

```java
        String rawTxHex = null;
        if ("eth_sendRawTransaction".equals(method) && params != null && params.isArray() && params.size() > 0) {
            JsonNode firstParam = params.get(0);
            if (firstParam != null && firstParam.isTextual()) {
                rawTxHex = firstParam.asText();
            }
        }
```

And update the final return:

```java
        return new RpcBatchItem(index, rpcItem, buildItemKey(rpcItem, index), method, id, to, data, rawTxHex);
```

- [ ] **Step 6: Add the raw-tx branch and handler to the decode loop**

In `decodeAndStore`, insert this branch immediately before the final `row.put("status", STATUS_SKIPPED); row.put("reason", "Method is not eth_call."); output.add(row);` block:

```java
            if (item.isSendRawTransaction()) {
                decodeRawTransactionInto(row, item, requestResponse, requestKey, decoderCache);
                output.add(row);
                continue;
            }
```

Then add this method right after `decodeCallInto(...)`:

```java
    /**
     * Decodes an {@code eth_sendRawTransaction} entry: RLP-decode the signed
     * transaction into an envelope (surfaced under {@code transaction}), then decode
     * the inner calldata through the shared call path. The chain id embedded in the
     * signed transaction is preferred; only a transaction that carries none (pre-155
     * legacy) falls back to the endpoint's eth_chainId probe.
     */
    private void decodeRawTransactionInto(Map<String, Object> row, RpcBatchItem item,
                                          HttpRequestResponse requestResponse, String requestKey,
                                          Map<Integer, DecoderResult> decoderCache) {
        if (item.rawTxHex == null || item.rawTxHex.isEmpty()) {
            row.put("status", STATUS_SKIPPED);
            row.put("reason", "Missing eth_sendRawTransaction raw transaction (params[0]).");
            return;
        }

        Map<String, Object> envelope;
        try {
            envelope = RawTransactionDecoder.decode(item.rawTxHex);
        } catch (Exception e) {
            row.put("status", STATUS_ERROR);
            row.put("reason", "Failed to decode raw transaction: " + e.getMessage());
            return;
        }

        String to = (String) envelope.get("to");
        String data = (String) envelope.get("data");

        // Surface the envelope (minus the raw inner calldata blob) to the analyst.
        Map<String, Object> envelopeForDisplay = new LinkedHashMap<>(envelope);
        envelopeForDisplay.remove("data");
        row.put("transaction", envelopeForDisplay);

        if (to == null || data == null || data.length() <= 2) {
            // Contract creation (no `to`) or a plain value transfer (no calldata):
            // the envelope is the whole story; there is no inner function to decode.
            row.put("status", STATUS_DECODED);
            row.put("to", to);
            return;
        }

        Object embeddedChainId = envelope.get("chainId");
        int chainId = embeddedChainId instanceof Long
                ? ((Long) embeddedChainId).intValue()
                : chainId(requestResponse);
        DecoderResult dr = getOrBuildDecoder(chainId, requestResponse, decoderCache);
        if (dr.decoder == null) {
            row.put("status", STATUS_ERROR);
            row.put("reason", dr.unavailableReason);
            return;
        }

        try {
            decodeCallInto(row, dr.decoder, to, data, item.itemKey, requestKey);
        } catch (Exception e) {
            row.put("status", STATUS_ERROR);
            row.put("reason", e.getMessage());
        }
    }
```

- [ ] **Step 7: Run the test to verify it passes**

Run: `./gradlew test --tests 'com.nccgroup.web3decoder.Web3RequestContextDecoderTest'`
Expected: PASS (3 tests — the two existing plus the new raw-tx test).

- [ ] **Step 8: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestContextDecoder.java \
        web3-decoder/src/test/java/com/nccgroup/web3decoder/Web3RequestContextDecoderTest.java
git commit -m "Decode eth_sendRawTransaction envelope + inner calldata

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

---

## Task 4: Render the envelope in the request tab and keep raw-tx entries read-only

`Web3RequestEditor` is UI glue and (like the other editors) has no unit test; verify by compilation and the full test suite. Two changes: include the `transaction` envelope in the single-message view, and make the re-encode-on-send path skip raw-tx entries (a signed transaction cannot be re-encoded without re-signing, which is out of scope).

**Files:**
- Modify: `web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestEditor.java`

- [ ] **Step 1: Include the envelope and guard null function/args in the single-message render**

In `decodeBatchAsync(...)`'s `done()`, replace this block:

```java
                        if (STATUS_DECODED.equals(single.get("status"))) {
                            Map<String, Object> orderedOutput = new LinkedHashMap<>();
                            orderedOutput.put("to", single.get("to"));
                            orderedOutput.put("function", single.get("function"));
                            orderedOutput.put("args", single.get("args"));
                            if (single.get("decodeSource") != null) {
                                orderedOutput.put("decodeSource", single.get("decodeSource"));
                            }
                            if (single.get("proxy") != null) {
                                orderedOutput.put("proxy", single.get("proxy"));
                            }
                            if (single.get("nestedCalls") != null) {
                                orderedOutput.put("nestedCalls", single.get("nestedCalls"));
                            }
```

with:

```java
                        if (STATUS_DECODED.equals(single.get("status"))) {
                            Map<String, Object> orderedOutput = new LinkedHashMap<>();
                            orderedOutput.put("to", single.get("to"));
                            if (single.get("transaction") != null) {
                                orderedOutput.put("transaction", single.get("transaction"));
                            }
                            if (single.get("function") != null) {
                                orderedOutput.put("function", single.get("function"));
                            }
                            if (single.get("args") != null) {
                                orderedOutput.put("args", single.get("args"));
                            }
                            if (single.get("decodeSource") != null) {
                                orderedOutput.put("decodeSource", single.get("decodeSource"));
                            }
                            if (single.get("proxy") != null) {
                                orderedOutput.put("proxy", single.get("proxy"));
                            }
                            if (single.get("nestedCalls") != null) {
                                orderedOutput.put("nestedCalls", single.get("nestedCalls"));
                            }
```

(The rest of the block — capturing `functionSignature`/`abiJson` and writing the editor contents — is unchanged.)

- [ ] **Step 2: Add the raw-tx predicate helper**

Add this method to `Web3RequestEditor` (e.g. just after `getCallParamsObject(...)`):

```java
    private boolean isSendRawTransaction(ObjectNode rpcObject) {
        return rpcObject != null && "eth_sendRawTransaction".equals(rpcObject.path("method").asText());
    }
```

- [ ] **Step 3: Skip re-encoding for a single raw-tx request**

At the very top of `applySingleEdit(JsonNode editedRoot, JsonNode originalRoot)`, before reading `function`/`args`, add:

```java
        ObjectNode singleRpc = resolveRpcObject(originalRoot, 0);
        if (isSendRawTransaction(singleRpc)) {
            // A signed raw transaction is read-only: re-encoding would require
            // re-signing (out of scope). Return the request unchanged.
            return objectMapper.writeValueAsString(originalRoot);
        }
```

- [ ] **Step 4: Skip raw-tx entries in batch re-encoding**

In `applyBatchEdits(...)`, replace this block:

```java
            String function = editedNode.path("function").asText(null);
            JsonNode argsNode = editedNode.get("args");
            int index = editedNode.path("index").asInt(-1);
            if (function == null || argsNode == null || index < 0) {
                throw new Exception("Decoded batch entry is missing index/function/args.");
            }
```

with:

```java
            int index = editedNode.path("index").asInt(-1);
            if (index >= 0 && isSendRawTransaction(resolveRpcObject(originalRoot, index))) {
                // Signed raw transaction: read-only, nothing to re-encode.
                continue;
            }

            String function = editedNode.path("function").asText(null);
            JsonNode argsNode = editedNode.get("args");
            if (function == null || argsNode == null || index < 0) {
                throw new Exception("Decoded batch entry is missing index/function/args.");
            }
```

- [ ] **Step 5: Run the full test suite to verify no regression**

Run: `./gradlew test`
Expected: PASS (all tests, including Task 1 and Task 3 additions).

- [ ] **Step 6: Build the extension JAR to confirm it compiles and packages**

Run: `./gradlew buildAndJar`
Expected: BUILD SUCCESSFUL; `web3-decoder/build/libs/web3-decoder.jar` is produced.

- [ ] **Step 7: Commit**

```bash
git add web3-decoder/src/main/java/com/nccgroup/web3decoder/Web3RequestEditor.java
git commit -m "Render raw-tx envelope in request tab; keep signed tx read-only

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

---

## Task 5: Document the new capability

**Files:**
- Modify: `docs/FEATURES.md`
- Modify: `docs/ARCHITECTURE.md`

- [ ] **Step 1: Add a Features section and update the roadmap**

In `docs/FEATURES.md`, add a new section after section 11 ("Standalone Calldata Codec panel") and before "Roadmap / not yet implemented":

```markdown
## 12. Raw transaction decoding (`eth_sendRawTransaction`)

Decodes the single signed-transaction hex carried in `eth_sendRawTransaction`
`params[0]`. The Web3 Request tab shows a `transaction` envelope — `txType`
(legacy / eip1559 / eip2930 / eip4844 / eip7702), embedded `chainId`, the
EC-recovered `from` (best-effort), `to`, `nonce`, `value`, and the type-appropriate
gas fields — alongside the decoded inner `function` and `args`, which run through the
same ABI pipeline as `eth_call` (proxy detection, 4byte fallback, multicall recursion).

- The chain id **embedded in the signed transaction** is authoritative and is used to
  pick the ABI source, so decoding works in Repeater without an `eth_chainId` probe.
  Only pre-EIP-155 legacy transactions (which carry no chain id) fall back to the probe.
- Contract-creation (`to` absent) and plain value transfers (no calldata) render the
  envelope only.
- Read-only: a signed transaction is not re-encoded on send (re-signing is future work).
- Single and batch requests are supported, mixed freely with `eth_call` entries.

*Implemented in:* `decoder/RawTransactionDecoder`,
`Web3RequestContextDecoder.decodeRawTransactionInto`, `Web3RequestEditor`.
```

Then update the "Roadmap / not yet implemented" list to drop the now-implemented item, leaving:

```markdown
## Roadmap / not yet implemented

From the project README:

- Re-signing a modified decoded raw transaction (requires private-key input).
```

- [ ] **Step 2: Add `RawTransactionDecoder` to the architecture's decoding-core table**

In `docs/ARCHITECTURE.md`, in the "Decoding core" table, add a row after the `Web3DataDecoder` row:

```markdown
| `RawTransactionDecoder` | Decodes a signed `eth_sendRawTransaction` hex into an envelope (type, chain id, recovered sender, to, nonce, value, gas) and exposes its inner calldata. Pure/offline (web3j `TransactionDecoder` + EC recovery); no ABI or network. |
```

- [ ] **Step 3: Note raw-tx handling in the request-decode description**

In `docs/ARCHITECTURE.md`, in the "Orchestration layer" section, after the paragraph describing `decodeAndStore`, add:

```markdown
For `eth_sendRawTransaction`, `decodeAndStore` first RLP-decodes the signed transaction
(`RawTransactionDecoder`) into a `transaction` envelope, then decodes the inner
`(to, data)` through the same per-call path as `eth_call`. The chain id embedded in the
transaction is preferred over the `eth_chainId` probe; decoders are built lazily and
memoized per chain id so a batch mixing methods/chains is handled in one pass.
```

- [ ] **Step 4: Commit**

```bash
git add docs/FEATURES.md docs/ARCHITECTURE.md
git commit -m "Document eth_sendRawTransaction decoding

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

---

## Final verification

- [ ] Run the whole suite once more: `./gradlew test` — all green.
- [ ] Confirm `git log --oneline -6` shows the five feature commits on top of the spec commit.
- [ ] Confirm `git status` is clean.
