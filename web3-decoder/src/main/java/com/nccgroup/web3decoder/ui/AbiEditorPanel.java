// File: AbiEditorPanel.java
package com.nccgroup.web3decoder.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.RawEditor;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;

import javax.swing.*;
import java.awt.*;

public class AbiEditorPanel extends JPanel {
    private final RawEditor abiEditor;
    private JButton saveButton;
    private JLabel chainAndContractLabel; // Label for chain ID and contract address

    private int currentChainId = -1;
    private String currentContractAddress = null;
    private AbiSaveListener abiSaveListener;

    /**
     * Listener interface for ABI save events.
     */
    public interface AbiSaveListener {
        void onAbiSave(int chainId, String contractAddress, String abi);
    }

    /**
     * Sets the AbiSaveListener.
     *
     * @param listener The listener to set.
     */
    public void setAbiSaveListener(AbiSaveListener listener) {
        this.abiSaveListener = listener;
    }

    /**
     * Constructs the AbiEditorPanel.
     *
     * @param api The MontoyaApi instance.
     */
    public AbiEditorPanel(MontoyaApi api) {
        this.abiEditor = api.userInterface().createRawEditor();
        initializeUI();
    }

    /**
     * Initializes the UI components for the AbiEditorPanel.
     */
    private void initializeUI() {
        setLayout(new BorderLayout());

        // Panel to hold editor label and chain/contract info
        JPanel headerPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 5));

        // Label for the ABI Editor
        JLabel editorLabel = new JLabel("ABI Editor:");
        editorLabel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        editorLabel.setFont(editorLabel.getFont().deriveFont(Font.BOLD));
        headerPanel.add(editorLabel);

        // Label to display Chain ID and Contract Address
        chainAndContractLabel = new JLabel();
        headerPanel.add(chainAndContractLabel);

        add(headerPanel, BorderLayout.NORTH);

        // ABI Editor Setup
        abiEditor.setEditable(true);
        add(abiEditor.uiComponent(), BorderLayout.CENTER);

        // Panel for Save Button
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));

        saveButton = new JButton("Save");
        saveButton.setToolTipText("Save the edited ABI.");
        saveButton.setEnabled(false); // Initially disabled
        saveButton.addActionListener(e -> saveAbi());
        buttonPanel.add(saveButton);

        add(buttonPanel, BorderLayout.SOUTH);
    }

    /**
     * Sets the ABI details to be displayed and edited in the editor.
     *
     * @param chainId         The chain ID of the ABI.
     * @param contractAddress The contract address of the ABI.
     * @param abi             The ABI string to display.
     */
    public void setAbi(int chainId, String contractAddress, String abi) {
        this.currentChainId = chainId;
        this.currentContractAddress = contractAddress;

        // Format the ABI JSON for pretty display
        String formattedAbi = formatJson(abi);

        // Set the ABI content in the editor
        abiEditor.setContents(ByteArray.byteArray(formattedAbi.getBytes()));
        abiEditor.setEditable(true);

        // Enable or disable the Save button based on whether a valid ABI is loaded
        if (chainId != -1 && contractAddress != null && !contractAddress.isEmpty()) {
            saveButton.setEnabled(true);
            chainAndContractLabel.setText("Chain ID: " + chainId + ", Contract: " + contractAddress);
        } else {
            saveButton.setEnabled(false);
            chainAndContractLabel.setText("");
        }
    }

    /**
     * Show a detected ABI in read-only mode (no chain/address context to save against).
     * Header label describes the origin so the user can see what they're looking at.
     */
    public void setDetectedAbi(String fingerprint, String firstSeenUrl, String abi) {
        this.currentChainId = -1;
        this.currentContractAddress = null;
        String formattedAbi = formatJson(abi);
        abiEditor.setContents(ByteArray.byteArray(formattedAbi.getBytes()));
        abiEditor.setEditable(false);
        saveButton.setEnabled(false);
        String shortFp = fingerprint == null || fingerprint.length() < 12
                ? String.valueOf(fingerprint)
                : fingerprint.substring(0, 12) + "…";
        String urlSuffix = (firstSeenUrl == null || firstSeenUrl.isEmpty())
                ? ""
                : " (from " + firstSeenUrl + ")";
        chainAndContractLabel.setText("Detected ABI: " + shortFp + urlSuffix);
    }

    /**
     * Saves the edited ABI.
     */
    private void saveAbi() {
        if (abiSaveListener != null) {
            byte[] editedAbiBytes = abiEditor.getContents().getBytes();
            String editedAbi = new String(editedAbiBytes).trim();

            // Validate that the edited ABI is valid JSON
            if (!isValidJson(editedAbi)) {
                JOptionPane.showMessageDialog(this, "Invalid ABI format. Please ensure it is valid JSON.", 
                                        "Input Error", JOptionPane.ERROR_MESSAGE);
                return;
            }

            // Minify the JSON before saving
            String minifiedAbi = minifyJson(editedAbi);

            abiSaveListener.onAbiSave(currentChainId, currentContractAddress, minifiedAbi);
        }
    }

    /**
     * Formats a JSON string with indentation for pretty display.
     *
     * @param jsonStr The JSON string to format.
     * @return The formatted JSON string.
     */
    private String formatJson(String jsonStr) {
        try {
            ObjectMapper mapper = new ObjectMapper();
            Object json = mapper.readValue(jsonStr, Object.class);
            ObjectWriter writer = mapper.writerWithDefaultPrettyPrinter();
            return writer.writeValueAsString(json);
        } catch (Exception e) {
            // If formatting fails, return the original string
            return jsonStr;
        }
    }

    /**
     * Minifies a JSON string by removing unnecessary whitespace.
     *
     * @param jsonStr The JSON string to minify.
     * @return The minified JSON string.
     */
    private String minifyJson(String jsonStr) {
        try {
            ObjectMapper mapper = new ObjectMapper();
            Object json = mapper.readValue(jsonStr, Object.class);
            return mapper.writeValueAsString(json);
        } catch (Exception e) {
            // If minifying fails, return the original string
            return jsonStr;
        }
    }

    /**
     * Validates whether a string is valid JSON.
     *
     * @param jsonStr The JSON string to validate.
     * @return true if valid JSON, false otherwise.
     */
    private boolean isValidJson(String jsonStr) {
        try {
            new ObjectMapper().readTree(jsonStr);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
