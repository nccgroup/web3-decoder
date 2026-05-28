package com.nccgroup.web3decoder.detection;

import com.fasterxml.jackson.core.json.JsonReadFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.util.List;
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
            // Read as Object (yields List/Map graph) rather than JsonNode so that
            // CANONICAL's ORDER_MAP_ENTRIES_BY_KEYS actually sorts map keys at
            // serialisation time — JsonNode/ObjectNode preserves insertion order
            // and is unaffected by that feature.
            Object tree = LENIENT.readValue(candidate, Object.class);
            if (!(tree instanceof List)) return Optional.empty();
            return Optional.of(CANONICAL.writeValueAsString(tree));
        } catch (Exception e) {
            return Optional.empty();
        }
    }
}
