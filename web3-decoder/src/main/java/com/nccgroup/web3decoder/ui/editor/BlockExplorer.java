package com.nccgroup.web3decoder.ui.editor;

/**
 * Maps chain ids to public block-explorer hosts (the user-facing "etherscan-style" UI,
 * not the API endpoint used for ABI fetches). Returns null for chains the extension
 * doesn't have an explorer URL pattern for, so callers can simply hide the link.
 *
 * <p>Kept deliberately small — the goal isn't an exhaustive registry, it's "do the
 * convenience link for the chains a Burp user is realistically auditing." New entries
 * are a one-line switch case and don't need a config round-trip.
 */
final class BlockExplorer {

    private BlockExplorer() {
    }

    /** Returns the explorer's address page URL for the given chain, or null if unknown. */
    static String addressUrl(int chainId, String address) {
        String base = baseUrl(chainId);
        if (base == null || address == null || address.isEmpty()) return null;
        return base + "/address/" + address;
    }

    private static String baseUrl(int chainId) {
        switch (chainId) {
            case 1:         return "https://etherscan.io";
            case 11155111:  return "https://sepolia.etherscan.io";
            case 17000:     return "https://holesky.etherscan.io";
            case 560048:    return "https://hoodi.etherscan.io";
            case 56:        return "https://bscscan.com";
            case 97:        return "https://testnet.bscscan.com";
            case 137:       return "https://polygonscan.com";
            case 80002:     return "https://amoy.polygonscan.com";
            case 10:        return "https://optimistic.etherscan.io";
            case 11155420:  return "https://sepolia-optimism.etherscan.io";
            case 42161:     return "https://arbiscan.io";
            case 421614:    return "https://sepolia.arbiscan.io";
            case 8453:      return "https://basescan.org";
            case 84532:     return "https://sepolia.basescan.org";
            case 43114:     return "https://snowtrace.io";
            case 43113:     return "https://testnet.snowtrace.io";
            case 250:       return "https://ftmscan.com";
            case 100:       return "https://gnosisscan.io";
            case 59144:     return "https://lineascan.build";
            case 59141:     return "https://sepolia.lineascan.build";
            case 81457:     return "https://blastscan.io";
            case 168587773: return "https://sepolia.blastscan.io";
            case 534352:    return "https://scrollscan.com";
            case 534351:    return "https://sepolia.scrollscan.com";
            case 5000:      return "https://mantlescan.xyz";
            case 5003:      return "https://sepolia.mantlescan.xyz";
            default:        return null;
        }
    }
}
