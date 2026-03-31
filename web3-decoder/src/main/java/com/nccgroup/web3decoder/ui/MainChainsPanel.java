// File: MainChainsPanel.java
package com.nccgroup.web3decoder.ui;

import com.nccgroup.web3decoder.persistence.CachedAbis;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.contextmenu.ComponentEvent;

import javax.swing.*;
import java.awt.*;
import java.awt.event.*;

/**
 * The main UI component that holds the layout for Chains and Cached ABIs management.
 * It integrates ChainsListPanel, CachedAbisListPanel, and AbiEditorPanel.
 */
public class MainChainsPanel extends JPanel {
    private final MontoyaApi api;
    private final ExtensionConfig config;
    private final CachedAbis cachedAbis;

    private final ChainsListPanel chainsListPanel;
    private final CachedAbisListPanel cachedAbisListPanel;
    private final AbiEditorPanel abiEditorPanel;
    private final CalldataCodecPanel calldataCodecPanel;

    /**
     * Constructs the MainChainsPanel.
     *
     * @param api    The Montoya API instance.
     * @param config The ExtensionConfig instance for data access.
     */
    public MainChainsPanel(MontoyaApi api, ExtensionConfig config) {
        this.api = api;
        this.config = config;
        this.cachedAbis = new CachedAbis(api); // Initialize CachedABIs

        // Initialize sub-panels
        this.chainsListPanel = new ChainsListPanel(api, config);
        this.cachedAbisListPanel = new CachedAbisListPanel(api, config, cachedAbis);
        this.abiEditorPanel = new AbiEditorPanel(api);
        this.calldataCodecPanel = new CalldataCodecPanel(api, config, cachedAbis);

        initializeUI();
        loadData();

        // Add a component listener to refresh data when the panel becomes visible
        addComponentListener(new ComponentAdapter() {
            @Override
            public void componentShown(java.awt.event.ComponentEvent e) {
                refreshCachedAbisList();
            }
        });
    }

    // Method to refresh the cached ABIs list
    private void refreshCachedAbisList() {
        cachedAbisListPanel.loadData();
    }


    /**
     * Initializes the UI layout by arranging the ChainsListPanel, CachedAbisListPanel, and AbiEditorPanel.
     */
    private void initializeUI() {
        setLayout(new GridLayout(1, 2)); // Two columns

        // Left panel with two rows (Chains Management and Cached ABIs)
        JPanel leftPanel = new JPanel();
        leftPanel.setLayout(new GridLayout(2, 1)); // Two rows in the first column

        // Create titled panels for ChainsListPanel and CachedAbisListPanel
        JPanel chainsPanelWithTitle = createTitledPanel("Chains Management", chainsListPanel);
        JPanel cachedAbisPanelWithTitle = createTitledPanel("Cached ABIs", cachedAbisListPanel);

        // Add Chains Management and Cached ABIs panels to the left column
        leftPanel.add(chainsPanelWithTitle);
        leftPanel.add(cachedAbisPanelWithTitle);

        JPanel rightPanel = new JPanel(new GridLayout(2, 1));
        rightPanel.add(createTitledPanel("ABI Editor", abiEditorPanel));
        rightPanel.add(createTitledPanel("Calldata Decode / Re-encode", calldataCodecPanel));

        // Add both left and right panels to the main layout
        add(leftPanel);
        add(rightPanel);

        // Set AbiSelectionListener
        cachedAbisListPanel.setAbiSelectionListener((chainId, contractAddress, abi) -> {
            abiEditorPanel.setAbi(chainId, contractAddress, abi);
            calldataCodecPanel.setContext(chainId, contractAddress, abi);
        });

        // Set AbiSaveListener
        abiEditorPanel.setAbiSaveListener(cachedAbisListPanel);
    }

    /**
     * Loads data into ChainsListPanel and CachedAbisListPanel.
     */
    private void loadData() {
        chainsListPanel.loadData();
        cachedAbisListPanel.loadData();
    }

    /**
     * Utility method to create a titled panel.
     *
     * @param title The title to set above the panel.
     * @param panel The main panel to be titled.
     * @return A JPanel containing the title and the main panel.
     */
    private JPanel createTitledPanel(String title, JPanel panel) {
        JPanel titledPanel = new JPanel(new BorderLayout());
        
        // Add a title label at the top
        JLabel titleLabel = new JLabel(title, SwingConstants.CENTER);
        titleLabel.setBorder(BorderFactory.createEmptyBorder(5, 0, 5, 0));
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD));
        
        titledPanel.add(titleLabel, BorderLayout.NORTH);
        titledPanel.add(panel, BorderLayout.CENTER);

        return titledPanel;
    }
}
