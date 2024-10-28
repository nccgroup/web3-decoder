package com.nccgroup.web3decoder.decoder;

import com.fasterxml.jackson.core.type.TypeReference;  // Jackson for ABI JSON parsing
import com.fasterxml.jackson.databind.ObjectMapper;
import org.web3j.abi.FunctionReturnDecoder;
import org.web3j.abi.datatypes.*;
import org.web3j.abi.datatypes.generated.*;
import org.web3j.utils.Numeric;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.nio.file.Paths;
import java.nio.file.Files;

public class ABIInputDecoder {

    // Method to decode input data given the ABI JSON and the input data
    public static Map<String, Object> decodeInput(String abiJson, String inputData) throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        List<Map<String, Object>> abiList = objectMapper.readValue(abiJson, new TypeReference<List<Map<String, Object>>>() {});

        // Get the method selector from the input data (first 4 bytes)
        String methodSelector = inputData.substring(0, 10); // 0x + 4 bytes for selector

        // Iterate through the ABI to find the function matching the method selector
        for (Map<String, Object> functionDefinition : abiList) {
            if (functionDefinition.containsKey("type") && functionDefinition.get("type").equals("function")) {
                // Get function signature
                String functionSignature = buildMethodSignature(functionDefinition);
                String selectorFromABI = buildMethodSelector(functionSignature);

                // If the selector matches, decode the input
                if (methodSelector.equals(selectorFromABI)) {
                    // Get input parameter types from ABI
                    List<org.web3j.abi.TypeReference<?>> inputParameters = getInputParameterTypes(functionDefinition, abiList);

                    // Cast inputParameters to List<TypeReference<Type>>
                    @SuppressWarnings("unchecked")
                    List<org.web3j.abi.TypeReference<Type>> typeReferences = (List<org.web3j.abi.TypeReference<Type>>)(List<?>) inputParameters;

                    // Strip the method selector from the input data
                    String dataWithoutSelector = inputData.substring(10);

                    // Decode the input data
                    List<Type> decodedInput = FunctionReturnDecoder.decode(dataWithoutSelector, typeReferences);

                    // Create the output in the desired format
                    Map<String, Object> output = new HashMap<>();
                    output.put("function", functionSignature);

                    // Get the input names and create the "args" field
                    Map<String, Object> args = new HashMap<>();
                    List<Map<String, String>> inputs = (List<Map<String, String>>) functionDefinition.get("inputs");
                    for (int i = 0; i < inputs.size(); i++) {
                        args.put(inputs.get(i).get("name"), decodedInput.get(i).getValue());
                    }

                    output.put("args", args);
                    return output;
                }
            }
        }

        throw new IllegalArgumentException("No matching function for selector: " + methodSelector);
    }

    // Method to build function signature (e.g., myFunction(address,uint256))
    private static String buildMethodSignature(Map<String, Object> functionDefinition) {
        StringBuilder signatureBuilder = new StringBuilder();
        signatureBuilder.append(functionDefinition.get("name")).append("(");

        List<Map<String, String>> inputs = (List<Map<String, String>>) functionDefinition.get("inputs");
        for (int i = 0; i < inputs.size(); i++) {
            signatureBuilder.append(inputs.get(i).get("type"));
            if (i < inputs.size() - 1) {
                signatureBuilder.append(",");
            }
        }

        signatureBuilder.append(")");
        return signatureBuilder.toString();
    }

    // Method to build the method selector (first 4 bytes of the function signature hash)
    private static String buildMethodSelector(String methodSignature) {
        return Numeric.toHexString(Numeric.hexStringToByteArray(org.web3j.crypto.Hash.sha3String(methodSignature).substring(0, 10)));
    }

    // Method to get input parameter types from ABI
    private static List<org.web3j.abi.TypeReference<?>> getInputParameterTypes(Map<String, Object> functionDefinition, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        List<org.web3j.abi.TypeReference<?>> parameterTypes = new ArrayList<>();
        List<Map<String, Object>> inputs = (List<Map<String, Object>>) functionDefinition.get("inputs");

        for (Map<String, Object> input : inputs) {
            String type = (String) input.get("type");
            org.web3j.abi.TypeReference<?> typeReference = getTypeReference(type, abiList); // Pass ABI list for struct handling
            parameterTypes.add(typeReference);
        }

        return parameterTypes;
    }

    // Convert Solidity types to TypeReference instances (enhanced to support all major Solidity types)
    private static org.web3j.abi.TypeReference<?> getTypeReference(String solidityType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        if (solidityType.equals("address")) {
            return new org.web3j.abi.TypeReference<Address>() {};
        } else if (solidityType.equals("bool")) {
            return new org.web3j.abi.TypeReference<Bool>() {};
        } else if (solidityType.startsWith("uint")) {
            int size = Integer.parseInt(solidityType.substring(4));
            return getUintTypeReference(size);
        } else if (solidityType.startsWith("int")) {
            int size = Integer.parseInt(solidityType.substring(3));
            return getIntTypeReference(size);
        } else if (solidityType.equals("string")) {
            return new org.web3j.abi.TypeReference<Utf8String>() {};
        } else if (solidityType.equals("bytes")) {
            return new org.web3j.abi.TypeReference<DynamicBytes>() {};
        } else if (solidityType.startsWith("bytes") && !solidityType.equals("bytes")) {
            int size = Integer.parseInt(solidityType.substring(5));
            return getBytesTypeReference(size);
        } else if (solidityType.endsWith("[]")) {
            // Handle arrays
            String baseType = solidityType.substring(0, solidityType.length() - 2);
            return getArrayTypeReference(baseType, abiList);
        } else if (isStruct(solidityType, abiList)) {
            // Handle struct
            return getStructTypeReference(solidityType, abiList);
        } else {
            throw new ClassNotFoundException("Type not supported: " + solidityType);
        }
    }

    // Utility method to get Uint type reference
    private static org.web3j.abi.TypeReference<?> getUintTypeReference(int size) throws ClassNotFoundException {
        switch (size) {
            case 8:
                return new org.web3j.abi.TypeReference<Uint8>() {};
            case 16:
                return new org.web3j.abi.TypeReference<Uint16>() {};
            case 32:
                return new org.web3j.abi.TypeReference<Uint32>() {};
            case 64:
                return new org.web3j.abi.TypeReference<Uint64>() {};
            case 128:
                return new org.web3j.abi.TypeReference<Uint128>() {};
            case 256:
                return new org.web3j.abi.TypeReference<Uint256>() {};
            default:
                throw new ClassNotFoundException("Uint" + size + " not supported.");
        }
    }

    // Utility method to get Int type reference
    private static org.web3j.abi.TypeReference<?> getIntTypeReference(int size) throws ClassNotFoundException {
        switch (size) {
            case 8:
                return new org.web3j.abi.TypeReference<Int8>() {};
            case 16:
                return new org.web3j.abi.TypeReference<Int16>() {};
            case 32:
                return new org.web3j.abi.TypeReference<Int32>() {};
            case 64:
                return new org.web3j.abi.TypeReference<Int64>() {};
            case 128:
                return new org.web3j.abi.TypeReference<Int128>() {};
            case 256:
                return new org.web3j.abi.TypeReference<Int256>() {};
            default:
                throw new ClassNotFoundException("Int" + size + " not supported.");
        }
    }

    // Utility method to get fixed-size bytes type reference
    private static org.web3j.abi.TypeReference<?> getBytesTypeReference(int size) throws ClassNotFoundException {
        switch (size) {
            case 1:
                return new org.web3j.abi.TypeReference<Bytes1>() {};
            case 2:
                return new org.web3j.abi.TypeReference<Bytes2>() {};
            case 3:
                return new org.web3j.abi.TypeReference<Bytes3>() {};
            case 4:
                return new org.web3j.abi.TypeReference<Bytes4>() {};
            case 5:
                return new org.web3j.abi.TypeReference<Bytes5>() {};
            case 6:
                return new org.web3j.abi.TypeReference<Bytes6>() {};
            case 7:
                return new org.web3j.abi.TypeReference<Bytes7>() {};
            case 8:
                return new org.web3j.abi.TypeReference<Bytes8>() {};
            case 32:
                return new org.web3j.abi.TypeReference<Bytes32>() {};
            default:
                throw new ClassNotFoundException("Bytes" + size + " not supported.");
        }
    }

    // Utility method to handle array type references
    private static org.web3j.abi.TypeReference<?> getArrayTypeReference(String baseType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        org.web3j.abi.TypeReference<?> baseTypeReference = getTypeReference(baseType, abiList);
        return new org.web3j.abi.TypeReference<DynamicArray<Type>>() {};
    }

    // Utility method to check if a type is a struct by looking it up in the ABI list
    private static boolean isStruct(String solidityType, List<Map<String, Object>> abiList) {
        for (Map<String, Object> abiDefinition : abiList) {
            if (abiDefinition.containsKey("type") && abiDefinition.get("type").equals("struct") && abiDefinition.get("name").equals(solidityType)) {
                return true;
            }
        }
        return false;
    }

    // Utility method to handle struct type references
    private static org.web3j.abi.TypeReference<?> getStructTypeReference(String solidityType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        // Find the struct definition in the ABI list
        for (Map<String, Object> abiDefinition : abiList) {
            if (abiDefinition.containsKey("type") && abiDefinition.get("type").equals("struct") && abiDefinition.get("name").equals(solidityType)) {
                // Get struct fields and decode each one
                List<org.web3j.abi.TypeReference<?>> structFields = new ArrayList<>();
                List<Map<String, String>> fields = (List<Map<String, String>>) abiDefinition.get("components");
                for (Map<String, String> field : fields) {
                    String fieldType = field.get("type");
                    structFields.add(getTypeReference(fieldType, abiList));
                }
                return new org.web3j.abi.TypeReference<DynamicStruct>() {};
            }
        }
        throw new ClassNotFoundException("Struct " + solidityType + " not found.");
    }



    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.out.println("Usage: ABIInputDecoder <ABI file path> <input data hex string>");
            return;
        }

        String abiFilePath = args[0];
        String inputData = args[1];

        // Load the ABI file
        String abiJson = new String(Files.readAllBytes(Paths.get(abiFilePath)));

        // Decode the input data
        Map<String, Object> decodedData = decodeInput(abiJson, inputData);

        // Convert the result to JSON and print
        ObjectMapper mapper = new ObjectMapper();
        String jsonOutput = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(decodedData);
        System.out.println(jsonOutput);
    }
}
