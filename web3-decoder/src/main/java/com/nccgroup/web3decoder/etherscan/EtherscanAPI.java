package com.nccgroup.web3decoder.etherscan;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.MontoyaApi;
import org.json.JSONObject;
import org.json.JSONTokener;
import java.io.IOException;
import java.util.Optional;

import com.nccgroup.web3decoder.persistence.CachedAbis;

public class EtherscanAPI {

    private final MontoyaApi api;
    private final Logging logging;
    private final int chainId;
    private final String apiKey;
    private final String blockExplorer;
    private final CachedAbis cachedABIs; // Instance of CachedABIs

    /**
     * Constructs the EtherscanAPI with necessary configurations.
     *
     * @param api           The Montoya API instance.
     * @param chainId       The chain ID corresponding to the blockchain network.
     * @param blockExplorer The block explorer's hostname (e.g., etherscan.io).
     * @param apiKey        The API key for accessing the block explorer.
     */
    public EtherscanAPI(MontoyaApi api, int chainId, String blockExplorer, String apiKey) {
        this.api = api;
        this.logging = api.logging();
        this.chainId = chainId;
        this.blockExplorer = blockExplorer;
        this.apiKey = apiKey;
        this.cachedABIs = new CachedAbis(api); // Initialize CachedABIs
    }

    /**
     * Retrieves the ABI for the given contract address.
     * Utilizes cached ABIs if available; otherwise, fetches from the blockchain explorer and caches it.
     *
     * @param contractAddress The contract address.
     * @return An Optional containing the ABI if successful, otherwise empty.
     * @throws IOException If an I/O error occurs.
     */
    public Optional<String> getAbi(String contractAddress) throws IOException {
        // First, try to get the ABI from the cache
        Optional<String> cachedAbi = cachedABIs.getAbi(chainId, contractAddress);
        if (cachedAbi.isPresent()) {
            logging.logToOutput("ABI retrieved from cache for contract: " + contractAddress);
            return cachedAbi;
        }

        // If not cached, fetch ABI from blockchain explorer
        String url = String.format("/api?module=contract&action=getabi&address=%s&apikey=%s", contractAddress, apiKey);

        HttpService service = HttpService.httpService("https://" + blockExplorer);
        // Create an HTTP GET request for the given URL
        HttpRequest request = HttpRequest.httpRequest(service, "GET " + url + " HTTP/1.1\r\nHost: " + service.host() + "\r\n\r\n");

        HttpRequestResponse requestResponse = api.http().sendRequest(request);
        HttpResponse response = requestResponse.response();

        if (response.statusCode() == 200) {
            JSONObject jsonResponse = new JSONObject(new JSONTokener(response.bodyToString()));
            if ("1".equals(jsonResponse.getString("status"))) {
                String abi = jsonResponse.getString("result");
                // Save ABI to cache for future use
                cachedABIs.saveAbi(chainId, contractAddress, abi);
                logging.logToOutput("ABI fetched and cached for contract: " + contractAddress);
                return Optional.of(abi);
            } else {
                logging.logToOutput("ABI not found for contract: " + contractAddress);
                return Optional.empty();
            }
        }

        logging.logToError("Failed to fetch ABI for contract: " + contractAddress + ". HTTP Status: " + response.statusCode());
        return Optional.empty();
    }
}
