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
