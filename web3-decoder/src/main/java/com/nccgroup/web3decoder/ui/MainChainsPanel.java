// File: MainChainsPanel.java
package com.nccgroup.web3decoder.ui;

import com.nccgroup.web3decoder.persistence.CachedAbis;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import java.awt.*;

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

        initializeUI();
        loadData();
    }

    /**
     * Initializes the UI layout by arranging the ChainsListPanel, CachedAbisListPanel, and AbiEditorPanel.
     */
    private void initializeUI() {
        setLayout(new BorderLayout());

        // Create titled panels for ChainsListPanel and CachedAbisListPanel
        JPanel chainsPanelWithTitle = createTitledPanel("Chains Management", chainsListPanel);
        JPanel cachedAbisPanelWithTitle = createTitledPanel("Cached ABIs", cachedAbisListPanel);

        // Create the horizontal split pane for ChainsListPanel and CachedAbisListPanel
        JSplitPane horizontalSplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        horizontalSplitPane.setResizeWeight(0.5); // Equal space allocation
        horizontalSplitPane.setDividerLocation(0.5);

        // Add ChainsListPanel with title to the left
        horizontalSplitPane.setLeftComponent(chainsPanelWithTitle);

        // Add CachedAbisListPanel with title to the right
        horizontalSplitPane.setRightComponent(cachedAbisPanelWithTitle);

        // Create the vertical split pane to divide the window into top (splitPane) and bottom (AbiEditorPanel)
        JSplitPane verticalSplitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        verticalSplitPane.setResizeWeight(0.2); 
        verticalSplitPane.setDividerLocation(0.2);

        // Add the horizontal split pane to the top of the vertical split pane
        verticalSplitPane.setTopComponent(horizontalSplitPane);

        // Add the AbiEditorPanel to the bottom of the vertical split pane
        verticalSplitPane.setBottomComponent(abiEditorPanel);

        // Add the vertical split pane to the main panel
        add(verticalSplitPane, BorderLayout.CENTER);

        // Set AbiSelectionListener
        cachedAbisListPanel.setAbiSelectionListener((chainId, contractAddress, abi) -> {
            abiEditorPanel.setAbi(chainId, contractAddress, abi);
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
