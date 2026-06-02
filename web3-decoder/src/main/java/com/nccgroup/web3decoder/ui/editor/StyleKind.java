package com.nccgroup.web3decoder.ui.editor;

/** The kind of highlighting a span of editor text should receive. */
public enum StyleKind {
    KEY, STRING, NUMBER, BOOL_NULL, PUNCTUATION, FUNCTION, ERROR, ADDRESS, HEX, PLAIN,
    SOURCE_CACHE, SOURCE_ETHERSCAN, SOURCE_FOURBYTE, SOURCE_BUILTIN,
    STATUS_OK, STATUS_SKIPPED, STATUS_PROXIED
}
