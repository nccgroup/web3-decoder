package com.nccgroup.web3decoder.abi;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.MontoyaApi;

import org.json.JSONObject;
import org.json.JSONTokener;

public class EtherscanAbiProvider implements IAbiProvider {

    private final MontoyaApi api;
    private final Logging logging;
    private final String apiKey;
    private final String blockExplorer;

    /**
     * Constructs the EtherscanAbiProvider with necessary configurations.
     *
     * @param api           The Montoya API instance.
     * @param blockExplorer The block explorer's hostname (e.g., etherscan.io).
     * @param apiKey        The API key for accessing the block explorer.
     */
    public EtherscanAbiProvider(MontoyaApi api, String blockExplorer, String apiKey) {
        this.api = api;
        this.logging = api.logging();
        this.apiKey = apiKey;
        this.blockExplorer = blockExplorer;
    }

    @Override
    public String getAbi(String contractAddress) {
        try {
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
                    logging.logToOutput("ABI fetched from Etherscan for contract: " + contractAddress);
                    return abi;
                } else {
                    logging.logToOutput("ABI not found on Etherscan for contract: " + contractAddress);
                    return null;
                }
            }

            logging.logToError("Failed to fetch ABI from Etherscan for contract: " + contractAddress + ". HTTP Status: " + response.statusCode());
            return null;
        } catch (Exception e) {
            logging.logToError("Exception while fetching ABI from Etherscan for contract: " + contractAddress + ". Error: " + e.getMessage());
            return null;
        }
    }
}