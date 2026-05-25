package com.nccgroup.web3decoder;

import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import com.nccgroup.web3decoder.ui.MainChainsPanel;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class Web3DecoderExtension implements BurpExtension
{
    private MontoyaApi api;
    private ExtensionConfig config;

    @Override
    public void initialize(MontoyaApi api)
    {
        this.api = api;
        this.config = new ExtensionConfig(api);

        api.extension().setName("Web3 Decoder");
        Web3EditorTabProvider web3EditorTabProvider = new Web3EditorTabProvider(api, config);
        api.userInterface().registerHttpRequestEditorProvider(web3EditorTabProvider);
        api.userInterface().registerHttpResponseEditorProvider(web3EditorTabProvider);
        api.http().registerHttpHandler(new com.nccgroup.web3decoder.annotation.Web3HistoryAnnotator(api, config));
        initializeUI();
    }


    /**
     * Initializes the user interface by adding the ChainsTablePanel as a new tab.
     */
    private void initializeUI() {
        // Create the ChainsTablePanel
        MainChainsPanel mainPanel = new MainChainsPanel(api, config);

        // Add the Tab to Burp's UI
        api.userInterface().registerSuiteTab("Web3", mainPanel);

        api.logging().logToOutput("Chains Manager tab added to Burp UI.");
    }
}
