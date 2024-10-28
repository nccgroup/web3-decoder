// File: ABIInputDecoderTest.java
package com.nccgroup.web3_decoder.decoder;

import org.junit.jupiter.api.Test;

import com.nccgroup.web3decoder.decoder.ABIInputDecoder;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Base64;
import java.util.Map;
import java.util.HashMap;
import java.nio.file.Files;
import java.nio.file.Paths;

class ABIInputDecoderTest {

    private static String simpleAbiJson;
    //private static String complexAbiJson;

    @BeforeAll
    static void setup() throws Exception {
        // Load ABI files
        simpleAbiJson = new String(Files.readAllBytes(Paths.get("src/test/resources/simple_contract_abi.json")));
        //complexAbiJson = new String(Files.readAllBytes(Paths.get("src/test/resources/complex_contract_abi.json")));
    }

    @Test
    @DisplayName("Test decoding input for a simple function")
    void testDecodeSimpleFunction() throws Exception {
        String inputData = "0xec11c8230000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000003728366532636234383530373665626335663566646637626536366164373530626565333835636637610461646472077265766572736500000000000000000000";

        Map<String, Object> decoded = ABIInputDecoder.decodeInput(simpleAbiJson, inputData);

        assertEquals("reverse(bytes)", decoded.get("function"));

        Map<String, Object> args = (Map<String, Object>) decoded.get("args");
        byte[] reverseNameBytes = (byte[]) args.get("reverseName");

        // Encode the byte[] to a base64 string
        String actualBase64 = Base64.getEncoder().encodeToString(reverseNameBytes);

        assertEquals("KDZlMmNiNDg1MDc2ZWJjNWY1ZmRmN2JlNjZhZDc1MGJlZTM4NWNmN2EEYWRkcgdyZXZlcnNlAA==", actualBase64);
        //assertEquals(100L, ((Number) args.get("amount")).longValue());
    }

    @Test
    @DisplayName("Test decoding input for a simple function")
    void testDecodebalanceOfFunction() throws Exception {
        final String abi = new String(Files.readAllBytes(Paths.get("src/test/resources/abi_0x3f382dbd960e3a9bbceae22651e88158d2791550.json")));
        String inputData = "0x70a082310000000000000000000000006e2cb485076ebc5f5fdf7be66ad750bee385cf7a";

        Map<String, Object> decoded = ABIInputDecoder.decodeInput(abi, inputData);

        assertEquals("balanceOf(address)", decoded.get("function"));

        Map<String, Object> args = (Map<String, Object>) decoded.get("args");
        assertEquals(args.get("_owner"), "0x6e2cb485076ebc5f5fdf7be66ad750bee385cf7a"); 

        //assertEquals(100L, ((Number) args.get("amount")).longValue());
    }

    // @Test
    // @DisplayName("Test decoding input for a function with array parameters")
    // void testDecodeFunctionWithArray() throws Exception {
    //     String inputData = "0x2e1a7d4d0000000000000000000000000000000000000000000000000000000000000005";

    //     Map<String, Object> decoded = ABIInputDecoder.decodeInput(simpleAbiJson, inputData);

    //     assertEquals("withdraw(uint256)", decoded.get("function"));

    //     Map<String, Object> args = (Map<String, Object>) decoded.get("args");
    //     assertEquals(5L, ((Number) args.get("amount")).longValue());
    // }

    // @Test
    // @DisplayName("Test decoding input for a function with complex parameters")
    // void testDecodeComplexFunction() throws Exception {
    //     String inputData = "0xd0e30db00000000000000000000000000000000000000000000000000000000000000001";

    //     Map<String, Object> decoded = ABIInputDecoder.decodeInput(complexAbiJson, inputData);

    //     assertEquals("deposit(uint256)", decoded.get("function"));

    //     Map<String, Object> args = (Map<String, Object>) decoded.get("args");
    //     assertEquals(1L, ((Number) args.get("amount")).longValue());
    // }

    @Test
    @DisplayName("Test decoding input for a non-existent function")
    void testDecodeNonExistentFunction() {
        String inputData = "0xdeadbeef";

        Exception exception = assertThrows(IllegalArgumentException.class, () -> {
            ABIInputDecoder.decodeInput(simpleAbiJson, inputData);
        });

        String expectedMessage = "No matching function for selector";
        String actualMessage = exception.getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }
}
