package com.nccgroup.web3decoder;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class Web3RequestContextDecoderTest {

    // Single eth_call with both `to` and `data`, so it reaches the decoder-init branch.
    private static final String ETH_CALL_BODY =
            "{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\",\"params\":[{"
                    + "\"to\":\"0x1111111111111111111111111111111111111111\","
                    + "\"data\":\"0x70a08231000000000000000000000000000000000000000000000000000000000000dead\"}],"
                    + "\"id\":1}";

    @Test
    void reportsUnconfiguredChainWithActionableMessage() {
        MontoyaApi api = mock(MontoyaApi.class);
        Http http = mock(Http.class);
        Logging logging = mock(Logging.class);
        ExtensionConfig config = mock(ExtensionConfig.class);

        HttpRequest request = mock(HttpRequest.class);
        when(request.bodyToString()).thenReturn(ETH_CALL_BODY);
        when(request.url()).thenReturn("https://rpc.test/unconfigured");
        when(request.withBody(anyString())).thenReturn(mock(HttpRequest.class));

        // eth_chainId probe resolves to 0x2105 = 8453 (Base).
        HttpResponse chainResponse = mock(HttpResponse.class);
        when(chainResponse.bodyToString()).thenReturn("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x2105\"}");
        HttpRequestResponse chainRR = mock(HttpRequestResponse.class);
        when(chainRR.response()).thenReturn(chainResponse);

        when(api.http()).thenReturn(http);
        when(http.sendRequest(any(HttpRequest.class))).thenReturn(chainRR);

        // Chain resolves, but the user hasn't configured it.
        when(config.getChain(8453)).thenReturn(null);

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);

        Web3RequestContextDecoder decoder = new Web3RequestContextDecoder(api, config, logging);
        List<Map<String, Object>> rows = decoder.decodeAndStore(requestResponse, "key-unconfigured");

        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        assertEquals("error", row.get("status"));
        assertEquals(
                "Chain ID 8453 is not in your configured chains. Add it under the \"Web3\" tab → "
                        + "\"Chains Management\" to enable ABI-based decoding.",
                row.get("reason"));
    }

    @Test
    void reportsUnresolvedChainIdWithActionableMessage() {
        MontoyaApi api = mock(MontoyaApi.class);
        Http http = mock(Http.class);
        Logging logging = mock(Logging.class);
        ExtensionConfig config = mock(ExtensionConfig.class);

        HttpRequest request = mock(HttpRequest.class);
        when(request.bodyToString()).thenReturn(ETH_CALL_BODY);
        when(request.url()).thenReturn("https://rpc.test/unreachable");
        when(request.withBody(anyString())).thenReturn(mock(HttpRequest.class));

        // eth_chainId probe never succeeds.
        when(api.http()).thenReturn(http);
        when(http.sendRequest(any(HttpRequest.class))).thenThrow(new RuntimeException("connection refused"));

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);

        Web3RequestContextDecoder decoder = new Web3RequestContextDecoder(api, config, logging);
        List<Map<String, Object>> rows = decoder.decodeAndStore(requestResponse, "key-unreachable");

        assertEquals(1, rows.size());
        Map<String, Object> row = rows.get(0);
        assertEquals("error", row.get("status"));
        assertEquals(
                "Could not determine the chain ID for this endpoint. The eth_chainId probe failed or returned an "
                        + "unexpected result — verify the URL is a reachable JSON-RPC endpoint. See the Web3 "
                        + "Decoder error log for details.",
                row.get("reason"));
    }
}
