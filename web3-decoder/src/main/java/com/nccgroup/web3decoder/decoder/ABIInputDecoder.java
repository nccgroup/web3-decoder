// File: ABIInputDecoder.java
package com.nccgroup.web3decoder.decoder;

import com.fasterxml.jackson.core.type.TypeReference;  // Jackson for ABI JSON parsing
import com.fasterxml.jackson.databind.ObjectMapper;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.FunctionReturnDecoder;
import org.web3j.abi.datatypes.*;
import org.web3j.abi.datatypes.generated.*;
import org.web3j.crypto.Hash;
import org.web3j.utils.Numeric;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public class ABIInputDecoder {

    // Method to decode input data given the ABI JSON and the input data
    public static Map<String, Object> decodeInput(String abiJson, String inputData) throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        List<Map<String, Object>> abiList = objectMapper.readValue(abiJson, new TypeReference<List<Map<String, Object>>>() {});
    
        // Get the method selector from the input data (first 4 bytes)
        String methodSelector = inputData.substring(0, 10); // 0x + 4 bytes for selector
    
        // Iterate through the ABI to find the function matching the method selector
        for (Map<String, Object> functionDefinition : abiList) {
            if ("function".equals(functionDefinition.get("type"))) {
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
                    Map<String, Object> args = new LinkedHashMap<>();
                    List<Map<String, Object>> inputs = (List<Map<String, Object>>) functionDefinition.get("inputs");
                    for (int i = 0; i < inputs.size(); i++) {
                        String name = (String) inputs.get(i).get("name");
                        if (name == null || name.isEmpty()) {
                            name = "param" + i; // Assign a default name if not provided
                        }
                        Object value = extractValue(decodedInput.get(i));
                        args.put(name, value);
                    }
    
                    output.put("args", args);
                    return output;
                }
            }
        }
    
        throw new IllegalArgumentException("No matching function for selector: " + methodSelector);
    }

    // Helper method to extract value from Type, handling nested structures
    private static Object extractValue(Type type) {
        if (type instanceof DynamicArray) {
            List<Object> values = new ArrayList<>();
            for (Object elem : ((DynamicArray<?>) type).getValue()) {
                values.add(extractValue((Type) elem));
            }
            return values;
        } else if (type instanceof StaticArray) {
            List<Object> values = new ArrayList<>();
            for (Object elem : ((StaticArray<?>) type).getValue()) {
                values.add(extractValue((Type) elem));
            }
            return values;
        } else if (type instanceof DynamicStruct) {
            List<Type> components = ((DynamicStruct) type).getValue();
            List<Object> values = new ArrayList<>();
            for (Type component : components) {
                values.add(extractValue(component));
            }
            return values;
        } else if (type instanceof StaticStruct) {
            List<Type> components = ((StaticStruct) type).getValue();
            List<Object> values = new ArrayList<>();
            for (Type component : components) {
                values.add(extractValue(component));
            }
            return values;
        } else if (type instanceof Address) {
            return ((Address) type).getValue();
        } else if (type instanceof Bytes || type instanceof DynamicBytes) {
            return Numeric.toHexString(((BytesType) type).getValue());
        } else {
            return type.getValue();
        }
    }

    // Method to build function signature (e.g., myFunction(address,uint256))
    private static String buildMethodSignature(Map<String, Object> functionDefinition) {
        StringBuilder signatureBuilder = new StringBuilder();
        signatureBuilder.append(functionDefinition.get("name")).append("(");

        List<Map<String, Object>> inputs = (List<Map<String, Object>>) functionDefinition.get("inputs");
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
        String hash = Hash.sha3String(methodSignature);
        return "0x" + hash.substring(2, 10); // Take first 4 bytes (8 hex chars) after "0x"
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

    // Convert Solidity types to TypeReference instances
    private static org.web3j.abi.TypeReference<?> getTypeReference(String solidityType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        if (solidityType.equals("address")) {
            return new org.web3j.abi.TypeReference<Address>() {};
        } else if (solidityType.equals("bool")) {
            return new org.web3j.abi.TypeReference<Bool>() {};
        } else if (solidityType.startsWith("uint")) {
            return new org.web3j.abi.TypeReference<Uint>() {};
        } else if (solidityType.startsWith("int")) {
            return new org.web3j.abi.TypeReference<Int>() {};
        } else if (solidityType.equals("string")) {
            return new org.web3j.abi.TypeReference<Utf8String>() {};
        } else if (solidityType.equals("bytes")) {
            return new org.web3j.abi.TypeReference<DynamicBytes>() {};
        } else if (solidityType.startsWith("bytes") && !solidityType.equals("bytes")) {
            int size = Integer.parseInt(solidityType.substring(5));
            return getBytesTypeReference(size);
        } else if (solidityType.endsWith("[]") || solidityType.matches("^.*\\[\\d+\\]$")) {
            // Handle arrays
            return getArrayTypeReference(solidityType, abiList);
        } else if (isStruct(solidityType, abiList)) {
            // Handle struct
            return getStructTypeReference(solidityType, abiList);
        } else {
            throw new ClassNotFoundException("Type not supported: " + solidityType);
        }
    }

    // Updated method to handle array type references
    private static org.web3j.abi.TypeReference<?> getArrayTypeReference(String solidityType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        String baseType;
        int arraySize = -1; // -1 indicates dynamic array

        if (solidityType.endsWith("[]")) {
            // Dynamic array
            baseType = solidityType.substring(0, solidityType.length() - 2);
        } else if (solidityType.matches("^.*\\[\\d+\\]$")) {
            // Fixed-size array
            int startIndex = solidityType.indexOf('[');
            int endIndex = solidityType.indexOf(']');
            baseType = solidityType.substring(0, startIndex);
            arraySize = Integer.parseInt(solidityType.substring(startIndex + 1, endIndex));
        } else {
            throw new ClassNotFoundException("Invalid array type: " + solidityType);
        }

        final org.web3j.abi.TypeReference<?> baseTypeReference = getTypeReference(baseType, abiList);

        if (arraySize == -1) {
            // Dynamic array
            final java.lang.reflect.Type arrayType = new ParameterizedTypeImpl(DynamicArray.class, baseTypeReference.getType());

            return new org.web3j.abi.TypeReference<DynamicArray<?>>() {
                @Override
                public java.lang.reflect.Type getType() {
                    return arrayType;
                }
            };
        } else {
            // Fixed-size array
            Class<?> arrayClass;
            try {
                arrayClass = Class.forName("org.web3j.abi.datatypes.generated.StaticArray" + arraySize);
            } catch (ClassNotFoundException e) {
                throw new RuntimeException("StaticArray" + arraySize + " not supported.");
            }

            final java.lang.reflect.Type arrayType = new ParameterizedTypeImpl(arrayClass, baseTypeReference.getType());

            return new org.web3j.abi.TypeReference<StaticArray<?>>() {
                @Override
                public java.lang.reflect.Type getType() {
                    return arrayType;
                }
            };
        }
    }

    // Helper class to create a ParameterizedType
    public static class ParameterizedTypeImpl implements java.lang.reflect.ParameterizedType {
        private final java.lang.reflect.Type rawType;
        private final java.lang.reflect.Type[] typeArguments;

        public ParameterizedTypeImpl(java.lang.reflect.Type rawType, java.lang.reflect.Type... typeArguments) {
            this.rawType = rawType;
            this.typeArguments = typeArguments;
        }

        @Override
        public java.lang.reflect.Type[] getActualTypeArguments() {
            return typeArguments;
        }

        @Override
        public java.lang.reflect.Type getRawType() {
            return rawType;
        }

        @Override
        public java.lang.reflect.Type getOwnerType() {
            return null;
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
            case 16:
                return new org.web3j.abi.TypeReference<Bytes16>() {};
            case 32:
                return new org.web3j.abi.TypeReference<Bytes32>() {};
            default:
                throw new ClassNotFoundException("Bytes" + size + " not supported.");
        }
    }

    // Utility method to check if a type is a struct by looking it up in the ABI list
    private static boolean isStruct(String solidityType, List<Map<String, Object>> abiList) {
        for (Map<String, Object> abiDefinition : abiList) {
            if ("struct".equals(abiDefinition.get("type")) && solidityType.equals(abiDefinition.get("name"))) {
                return true;
            }
        }
        return false;
    }

    // Utility method to handle struct type references
    private static org.web3j.abi.TypeReference<?> getStructTypeReference(String solidityType, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        // Find the struct definition in the ABI list
        for (Map<String, Object> abiDefinition : abiList) {
            if ("struct".equals(abiDefinition.get("type")) && solidityType.equals(abiDefinition.get("name"))) {
                // Get struct fields and decode each one
                List<org.web3j.abi.TypeReference<?>> structFields = new ArrayList<>();
                List<Map<String, Object>> fields = (List<Map<String, Object>>) abiDefinition.get("components");
                for (Map<String, Object> field : fields) {
                    String fieldType = (String) field.get("type");
                    structFields.add(getTypeReference(fieldType, abiList));
                }
                final java.lang.reflect.Type structType = new ParameterizedTypeImpl(DynamicStruct.class, structFields.stream().map(org.web3j.abi.TypeReference::getType).toArray(java.lang.reflect.Type[]::new));
                return new org.web3j.abi.TypeReference<DynamicStruct>() {
                    @Override
                    public java.lang.reflect.Type getType() {
                        return structType;
                    }
                };
            }
        }
        throw new ClassNotFoundException("Struct " + solidityType + " not found.");
    }

    // encode input data
    public static String encodeInput(String abiJson, String functionSignature, Map<String, Object> args) throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        List<Map<String, Object>> abiList = objectMapper.readValue(abiJson, new TypeReference<List<Map<String, Object>>>() {});
    
        // Find the function definition in the ABI by matching the function signature
        Map<String, Object> functionDefinition = null;
        for (Map<String, Object> abiEntry : abiList) {
            if ("function".equals(abiEntry.get("type"))) {
                // Build the function signature for this function
                String abiFunctionSignature = buildMethodSignature(abiEntry);
                if (functionSignature.equals(abiFunctionSignature)) {
                    functionDefinition = abiEntry;
                    break;
                }
            }
        }
    
        if (functionDefinition == null) {
            throw new IllegalArgumentException("Function " + functionSignature + " not found in ABI.");
        }
    
        // Build input parameters
        List<Type> inputParameters = buildInputParameters(functionDefinition, args, abiList);
    
        // Extract function name from the function signature
        String functionName = functionSignature.substring(0, functionSignature.indexOf('('));
    
        // Create the Function object
        Function function = new Function(functionName, inputParameters, Collections.emptyList());
    
        // Encode the function call
        String encodedFunction = FunctionEncoder.encode(function);
    
        return encodedFunction;
    }

    // Helper method to build input parameters
    private static List<Type> buildInputParameters(Map<String, Object> functionDefinition, Map<String, Object> args, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        List<Type> inputParameters = new ArrayList<>();
        List<Map<String, Object>> inputs = (List<Map<String, Object>>) functionDefinition.get("inputs");

        for (Map<String, Object> input : inputs) {
            String name = (String) input.get("name");
            String type = (String) input.get("type");
            Object value = args.get(name);

            if (value == null) {
                throw new IllegalArgumentException("Argument " + name + " is missing.");
            }

            Type parameter = getTypeInstance(type, value, abiList);
            inputParameters.add(parameter);
        }

        return inputParameters;
    }

    // Convert Solidity types to Type instances
    private static Type getTypeInstance(String solidityType, Object value, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        if ("address".equals(solidityType)) {
            return new Address((String) value);
        } else if ("bool".equals(solidityType)) {
            return new Bool(Boolean.parseBoolean(value.toString()));
        } else if (solidityType.startsWith("uint")) {
            int size = Integer.parseInt(solidityType.substring(4));
            return getUintTypeInstance(size, value);
        } else if (solidityType.startsWith("int")) {
            int size = Integer.parseInt(solidityType.substring(3));
            return getIntTypeInstance(size, value);
        } else if ("string".equals(solidityType)) {
            return new Utf8String((String) value);
        } else if ("bytes".equals(solidityType)) {
            return new DynamicBytes(Numeric.hexStringToByteArray((String) value));
        } else if (solidityType.startsWith("bytes") && !"bytes".equals(solidityType)) {
            int size = Integer.parseInt(solidityType.substring(5));
            return getBytesTypeInstance(size, value);
        } else if (solidityType.endsWith("[]") || solidityType.matches("^.*\\[\\d+\\]$")) {
            // Handle arrays
            return getArrayTypeInstance(solidityType, value, abiList);
        } else if (isStruct(solidityType, abiList)) {
            // Handle structs
            Map<String, Object> valueMap = (Map<String, Object>) value;
            return getStructTypeInstance(solidityType, valueMap, abiList);
        } else {
            throw new ClassNotFoundException("Type not supported: " + solidityType);
        }
    }

    // Utility method to handle array type instances
    private static Type<?> getArrayTypeInstance(String solidityType, Object value, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        String baseType;
        int arraySize = -1; // -1 indicates dynamic array

        if (solidityType.endsWith("[]")) {
            // Dynamic array
            baseType = solidityType.substring(0, solidityType.length() - 2);
        } else if (solidityType.matches("^.*\\[\\d+\\]$")) {
            // Fixed-size array
            int startIndex = solidityType.indexOf('[');
            int endIndex = solidityType.indexOf(']');
            baseType = solidityType.substring(0, startIndex);
            arraySize = Integer.parseInt(solidityType.substring(startIndex + 1, endIndex));
        } else {
            throw new ClassNotFoundException("Invalid array type: " + solidityType);
        }

        List<?> valueList = (List<?>) value;
        List<Type> arrayElements = new ArrayList<>();

        for (Object elem : valueList) {
            arrayElements.add(getTypeInstance(baseType, elem, abiList));
        }

        if (arraySize == -1) {
            // Dynamic array
            return new DynamicArray<>(arrayElements);
        } else {
            if (valueList.size() != arraySize) {
                throw new IllegalArgumentException("Expected array of size " + arraySize + " for type " + solidityType);
            }
            // Get the correct StaticArrayN class
            Class<?> staticArrayClass;
            try {
                staticArrayClass = Class.forName("org.web3j.abi.datatypes.generated.StaticArray" + arraySize);
            } catch (ClassNotFoundException e) {
                throw new RuntimeException("StaticArray" + arraySize + " not supported.");
            }

            // Get the constructor that accepts a List of Type
            Constructor<?> constructor;
            try {
                constructor = staticArrayClass.getConstructor(List.class);

                Type staticArrayInstance = (Type) constructor.newInstance(arrayElements);

                return staticArrayInstance;
            } catch (NoSuchMethodException | InstantiationException | IllegalAccessException | IllegalArgumentException
            | InvocationTargetException | SecurityException e) {
                // TODO Auto-generated catch block
                e.printStackTrace();
                throw new RuntimeException("StaticArray" + arraySize + " not supported.");
            }
            
            //return new StaticArray<Type>(arraySize, arrayElements);
        }
    }

    // Utility method to get Uint type instance
    private static Type getUintTypeInstance(int size, Object value) throws ClassNotFoundException {
        BigInteger bigIntValue = new BigInteger(value.toString());
        switch (size) {
            case 8:
                return new Uint8(bigIntValue);
            case 16:
                return new Uint16(bigIntValue);
            case 32:
                return new Uint32(bigIntValue);
            case 64:
                return new Uint64(bigIntValue);
            case 128:
                return new Uint128(bigIntValue);
            case 256:
                return new Uint256(bigIntValue);
            default:
                throw new ClassNotFoundException("Uint" + size + " not supported.");
        }
    }

    // Utility method to get Int type instance
    private static Type getIntTypeInstance(int size, Object value) throws ClassNotFoundException {
        BigInteger bigIntValue = new BigInteger(value.toString());
        switch (size) {
            case 8:
                return new Int8(bigIntValue);
            case 16:
                return new Int16(bigIntValue);
            case 32:
                return new Int32(bigIntValue);
            case 64:
                return new Int64(bigIntValue);
            case 128:
                return new Int128(bigIntValue);
            case 256:
                return new Int256(bigIntValue);
            default:
                throw new ClassNotFoundException("Int" + size + " not supported.");
        }
    }

    // Utility method to get fixed-size bytes type instance
    private static Type getBytesTypeInstance(int size, Object value) throws ClassNotFoundException {
        byte[] bytesValue = Numeric.hexStringToByteArray((String) value);
        switch (size) {
            case 1:
                return new Bytes1(bytesValue);
            case 2:
                return new Bytes2(bytesValue);
            case 3:
                return new Bytes3(bytesValue);
            case 4:
                return new Bytes4(bytesValue);
            case 5:
                return new Bytes5(bytesValue);
            case 6:
                return new Bytes6(bytesValue);
            case 7:
                return new Bytes7(bytesValue);
            case 8:
                return new Bytes8(bytesValue);
            case 16:
                return new Bytes16(bytesValue);
            case 32:
                return new Bytes32(bytesValue);
            default:
                throw new ClassNotFoundException("Bytes" + size + " not supported.");
        }
    }

    // Utility method to handle struct type instances
    private static Type getStructTypeInstance(String solidityType, Map<String, Object> value, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        // Find the struct definition in the ABI list
        for (Map<String, Object> abiDefinition : abiList) {
            if ("struct".equals(abiDefinition.get("type")) && solidityType.equals(abiDefinition.get("name"))) {
                List<Map<String, Object>> components = (List<Map<String, Object>>) abiDefinition.get("components");
                List<Type> structFields = new ArrayList<>();
                for (Map<String, Object> component : components) {
                    String fieldName = (String) component.get("name");
                    String fieldType = (String) component.get("type");
                    Object fieldValue = value.get(fieldName);
                    if (fieldValue == null) {
                        throw new IllegalArgumentException("Field " + fieldName + " is missing in struct " + solidityType);
                    }
                    structFields.add(getTypeInstance(fieldType, fieldValue, abiList));
                }
                return new DynamicStruct(structFields.toArray(new Type[0]));
            }
        }
        throw new ClassNotFoundException("Struct " + solidityType + " not found.");
    }

    /**
     * Decodes the output data of a function call given the ABI JSON, function signature, and output data.
     *
     * @param abiJson           The ABI JSON string.
     * @param functionSignature The function signature (e.g., "transfer(address,uint256)").
     * @param outputData        The output data hex string (e.g., "0x...").
     * @return A map containing the function name and decoded output values.
     * @throws Exception If decoding fails.
     */
    public static Map<String, Object> decodeOutput(String abiJson, String functionSignature, String outputData) throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        List<Map<String, Object>> abiList = objectMapper.readValue(abiJson, new TypeReference<List<Map<String, Object>>>() {});

        // Find the function definition in the ABI by matching the function signature
        Map<String, Object> functionDefinition = null;
        for (Map<String, Object> abiEntry : abiList) {
            if ("function".equals(abiEntry.get("type"))) {
                // Build the function signature for this function
                String abiFunctionSignature = buildMethodSignature(abiEntry);
                if (functionSignature.equals(abiFunctionSignature)) {
                    functionDefinition = abiEntry;
                    break;
                }
            }
        }

        if (functionDefinition == null) {
            throw new IllegalArgumentException("Function " + functionSignature + " not found in ABI.");
        }

        // Get output parameter types from ABI
        List<org.web3j.abi.TypeReference<?>> outputParameters = getOutputParameterTypes(functionDefinition, abiList);

        // Cast outputParameters to List<TypeReference<Type>>
        @SuppressWarnings("unchecked")
        List<org.web3j.abi.TypeReference<Type>> typeReferences = (List<org.web3j.abi.TypeReference<Type>>)(List<?>) outputParameters;

        // Decode the output data
        List<Type> decodedOutput = FunctionReturnDecoder.decode(outputData, typeReferences);

        // Create the output in the desired format
        Map<String, Object> output = new LinkedHashMap<>();

        // Get the output parameter names and create the "output" field
        Map<String, Object> outputValues = new LinkedHashMap<>();
        List<Map<String, Object>> outputs = (List<Map<String, Object>>) functionDefinition.get("outputs");
        for (int i = 0; i < outputs.size(); i++) {
            String name = (String) outputs.get(i).get("name");
            if (name == null || name.isEmpty()) {
                name = "output" + i; // Assign a default name if not provided
            }
            Object value = extractValue(decodedOutput.get(i));
            outputValues.put(name, value);
        }

        output.put("function", functionSignature);
        output.put("output", outputValues);
        return output;
    }

    // Method to get output parameter types from ABI
    private static List<org.web3j.abi.TypeReference<?>> getOutputParameterTypes(Map<String, Object> functionDefinition, List<Map<String, Object>> abiList) throws ClassNotFoundException {
        List<org.web3j.abi.TypeReference<?>> parameterTypes = new ArrayList<>();
        List<Map<String, Object>> outputs = (List<Map<String, Object>>) functionDefinition.get("outputs");

        for (Map<String, Object> output : outputs) {
            String type = (String) output.get("type");
            org.web3j.abi.TypeReference<?> typeReference = getTypeReference(type, abiList);
            parameterTypes.add(typeReference);
        }

        return parameterTypes;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) {
            System.out.println("Usage for decoding: ABIInputDecoder <ABI file path> <input data hex string>");
            System.out.println("Usage for encoding: ABIInputDecoder <ABI file path> <function name> <args JSON>");
            return;
        }

        String abiFilePath = args[0];
        String abiJson = new String(Files.readAllBytes(Paths.get(abiFilePath)));

        if (args.length == 2) {
            String inputData = args[1];

            // Decode the input data
            Map<String, Object> decodedData = decodeInput(abiJson, inputData);

            // Convert the result to JSON and print
            ObjectMapper mapper = new ObjectMapper();
            String jsonOutput = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(decodedData);
            System.out.println(jsonOutput);
        } else if (args.length == 3) {
            String functionName = args[1];
            String argsJson = args[2];

            // Parse the args JSON
            ObjectMapper mapper = new ObjectMapper();
            Map<String, Object> argsMap = mapper.readValue(argsJson, new TypeReference<Map<String, Object>>() {});

            // Encode the input data
            String encodedData = encodeInput(abiJson, functionName, argsMap);

            // Print the encoded data
            System.out.println(encodedData);
        }
    }
}
