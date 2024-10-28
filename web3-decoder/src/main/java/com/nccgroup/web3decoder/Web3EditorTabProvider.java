package com.nccgroup.web3decoder;

import org.bouncycastle.asn1.x509.Extension;

import com.nccgroup.web3decoder.persistence.ExtensionConfig;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;

class Web3EditorTabProvider implements HttpRequestEditorProvider
{
    private final MontoyaApi api;
    private final ExtensionConfig config;

    Web3EditorTabProvider(MontoyaApi api, ExtensionConfig config)
    {
        this.api = api;
        this.config = config;
    }

    @Override
    public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext creationContext)
    {
        return new Web3Editor(api, config, creationContext);
    }
}
