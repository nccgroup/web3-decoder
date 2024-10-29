// File: ABIInputDecoderTest.java
package com.nccgroup.web3_decoder.decoder;

import org.junit.jupiter.api.Test;
import org.web3j.utils.Numeric;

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
    @DisplayName("Test decoding and re-encoding input for a simple function")
    void testDecodeAndReencodeSimpleFunction() throws Exception {
        String inputData = "0xec11c8230000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000003728366532636234383530373665626335663566646637626536366164373530626565333835636637610461646472077265766572736500000000000000000000";
    
        // Decode the input data
        Map<String, Object> decoded = ABIInputDecoder.decodeInput(simpleAbiJson, inputData);
    
        String functionSignature = (String) decoded.get("function");
        // Verify the function name
        assertEquals("reverse(bytes)", functionSignature);
    
        // Get the decoded arguments
        Map<String, Object> args = (Map<String, Object>) decoded.get("args");
    
        // Get the hex string representation of the bytes
        String reverseNameHex = (String) args.get("reverseName");
    
        // Convert the hex string back to a byte array for verification
        byte[] reverseNameBytes = Numeric.hexStringToByteArray(reverseNameHex);
    
        // Encode the byte[] to a base64 string
        String actualBase64 = Base64.getEncoder().encodeToString(reverseNameBytes);
    
        // Verify the decoded value matches the expected base64 string
        assertEquals("KDZlMmNiNDg1MDc2ZWJjNWY1ZmRmN2JlNjZhZDc1MGJlZTM4NWNmN2EEYWRkcgdyZXZlcnNlAA==", actualBase64);
    
        // Re-encode the function call using encodeInput
        Map<String, Object> argsForEncoding = new HashMap<>();
        argsForEncoding.put("reverseName", reverseNameHex); // Pass the hex string as is
    
        // Encode the input data
        String reEncodedInputData = ABIInputDecoder.encodeInput(simpleAbiJson, functionSignature, argsForEncoding);
    
        // Verify that the re-encoded input data matches the original input data
        assertEquals(inputData, reEncodedInputData);
    }

    @Test
    @DisplayName("Test decoding and re-encoding input for balanceOf(address)")
    void testDecodeAndReencodeBalanceOfFunction() throws Exception {
        final String abi = new String(Files.readAllBytes(Paths.get("src/test/resources/abi_0x3f382dbd960e3a9bbceae22651e88158d2791550.json")));
        String inputData = "0x70a082310000000000000000000000006e2cb485076ebc5f5fdf7be66ad750bee385cf7a";
    
        // Decode the input data
        Map<String, Object> decoded = ABIInputDecoder.decodeInput(abi, inputData);
    
        String functionSignature = (String) decoded.get("function");
        // Verify the function name
        assertEquals("balanceOf(address)", functionSignature);
    
        // Get the decoded arguments
        Map<String, Object> args = (Map<String, Object>) decoded.get("args");
        assertEquals("0x6e2cb485076ebc5f5fdf7be66ad750bee385cf7a", args.get("_owner"));
    
        // Re-encode the function call using encodeInput
        Map<String, Object> argsForEncoding = new HashMap<>();
        argsForEncoding.put("_owner", args.get("_owner"));
    
        // Encode the input data
        String reEncodedInputData = ABIInputDecoder.encodeInput(abi, functionSignature, argsForEncoding);
    
        // Verify that the re-encoded input data matches the original input data
        assertEquals(inputData, reEncodedInputData);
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
