// File: ChainsListPanel.java
package com.nccgroup.web3decoder.ui;

import com.nccgroup.web3decoder.persistence.ChainInfo;
import com.nccgroup.web3decoder.persistence.ExtensionConfig;
import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.Map;

/**
 * A JPanel containing a JTable to display and manage blockchain chains.
 * It allows users to add new chains, remove existing ones, and edit API keys securely.
 * The table adjusts its height based on the number of chains to optimize space usage.
 *
 * Enhancements:
 * - Removed the "Edit" button from each row.
 * - Added a single "Edit API Key for Selected Chain" button below the table.
 * - Enhanced API Key Status visibility with bold colored text.
 * - Centered the buttons below the table.
 * - Maintained table borders and alternating row background colors.
 * - Reduced spacing between the table and the buttons.
 * - Added double-click functionality on the "API Key Status" column to edit API keys.
 */
public class ChainsListPanel extends JPanel {
    private final ExtensionConfig config;
    private final MontoyaApi api;
    private final ChainsTableModel tableModel;
    private final JTable table;
    private JButton addChainButton;
    private JButton removeChainButton;
    private JButton editApiKeyButton;
    private JScrollPane scrollPane;

    /**
     * Constructs the ChainsListPanel.
     *
     * @param api    The Montoya API instance.
     * @param config The ExtensionConfig instance for data access.
     */
    public ChainsListPanel(MontoyaApi api, ExtensionConfig config) {
        this.api = api;
        this.config = config;
        this.tableModel = new ChainsTableModel();
        this.table = new JTable(tableModel);
        initializeUI();
        loadData();
    }

    /**
     * Initializes the UI components.
     */
    private void initializeUI() {
        // Set BoxLayout with vertical alignment
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));

        // Define column names and indices
        // Columns: Chain ID, Name, Explorer, API Key Status
        String[] columnNames = {"Chain ID", "Name", "Explorer", "API Key Status"};
        tableModel.setColumnNames(columnNames);

        // Set table properties
        table.setFillsViewportHeight(true);
        table.setAutoCreateRowSorter(true); // Enable sorting
        table.setRowHeight(25); // Set a preferred row height
        table.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS); // Enable auto-resizing of columns
        table.setBorder(BorderFactory.createLineBorder(Color.GRAY)); // Add table border

        // Set column widths
        TableColumn chainIdColumn = table.getColumnModel().getColumn(0);
        chainIdColumn.setPreferredWidth(80);

        TableColumn nameColumn = table.getColumnModel().getColumn(1);
        nameColumn.setPreferredWidth(150);

        TableColumn explorerColumn = table.getColumnModel().getColumn(2);
        explorerColumn.setPreferredWidth(200);

        TableColumn apiKeyStatusColumn = table.getColumnModel().getColumn(3); // API Key Status column
        apiKeyStatusColumn.setPreferredWidth(150);

        // Set custom renderer for the API Key Status column
        apiKeyStatusColumn.setCellRenderer(new ApiKeyStatusRenderer());

        // Initialize the scroll pane
        scrollPane = new JScrollPane(table);
        scrollPane.setAlignmentX(Component.CENTER_ALIGNMENT); // Center the scroll pane
        add(scrollPane);

        // Add double-click functionality to the "API Key Status" column
        addDoubleClickListener();

        // Create a rigid area for spacing between table and buttons
        add(Box.createRigidArea(new Dimension(0, 5))); // Reduced from 10 to 5 pixels

        // Create a panel for buttons with centered alignment
        JPanel buttonPanel = new JPanel();
        buttonPanel.setLayout(new FlowLayout(FlowLayout.CENTER, 10, 0)); // Centered with 10px horizontal gap
        addChainButton = new JButton("Add Chain");
        removeChainButton = new JButton("Remove Selected Chain");
        editApiKeyButton = new JButton("Edit API Key for Selected Chain");

        // Add tooltips for better UX
        addChainButton.setToolTipText("Click to add a new blockchain chain.");
        removeChainButton.setToolTipText("Click to remove the selected blockchain chain.");
        editApiKeyButton.setToolTipText("Click to edit the API key for the selected blockchain chain.");

        buttonPanel.add(addChainButton);
        buttonPanel.add(removeChainButton);
        buttonPanel.add(editApiKeyButton);

        buttonPanel.setAlignmentX(Component.CENTER_ALIGNMENT); // Center the button panel
        add(buttonPanel);

        // Add glue to push components to top and prevent stretching
        add(Box.createVerticalGlue());

        // Add action listeners to the buttons
        addChainButton.addActionListener(e -> showAddChainDialog());
        removeChainButton.addActionListener(e -> removeSelectedChain());
        editApiKeyButton.addActionListener(e -> editApiKeyForSelectedChain());
    }

    /**
     * Adds a mouse listener to the "API Key Status" column to handle double-click events.
     */
    private void addDoubleClickListener() {
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                // Detect double-click
                if (e.getClickCount() == 2 && !e.isConsumed()) {
                    e.consume();

                    // Get the point where the click occurred
                    Point point = e.getPoint();

                    // Get the row and column index of the click
                    int row = table.rowAtPoint(point);
                    int column = table.columnAtPoint(point);

                    // Check if the double-click is on the "API Key Status" column
                    int apiKeyStatusColumnIndex = tableModel.getColumnIndex("API Key Status");
                    if (column == apiKeyStatusColumnIndex) {
                        // Select the row
                        table.setRowSelectionInterval(row, row);

                        // Trigger the edit API key action
                        editApiKeyForSelectedChain();
                    }
                }
            }
        });
    }

    /**
     * Loads data from the ExtensionConfig into the table model and adjusts table size.
     */
    public void loadData() {
        Map<Integer, ChainInfo> chainsMap = config.getAllChains();
        List<ChainInfo> chainsList = List.copyOf(chainsMap.values());
        tableModel.setChains(chainsList);
        adjustTableHeight();
    }

    /**
     * Adjusts the table's preferred height based on the number of rows.
     * Ensures that the table does not exceed a maximum height to maintain usability.
     */
    private void adjustTableHeight() {
        int rowCount = table.getRowCount();
        int rowHeight = table.getRowHeight();
        int tableHeaderHeight = table.getTableHeader().getPreferredSize().height + 10;
        int maxVisibleRows = 20; // Maximum number of rows to display without scrolling
        int visibleRows = Math.min(rowCount, maxVisibleRows);
        int newHeight = (rowHeight * visibleRows) + tableHeaderHeight;

        // Calculate the width based on preferred scroll pane viewport width
        int width = table.getPreferredScrollableViewportSize().width;

        // Set the preferred size of the scroll pane based on the calculated height
        Dimension tableSize = new Dimension(width, newHeight);
        scrollPane.setPreferredSize(tableSize);
        scrollPane.setMaximumSize(tableSize); // Prevent stretching

        // Revalidate and repaint to apply changes
        revalidate();
        repaint();
    }

    /**
     * Displays a dialog to add a new chain.
     */
    private void showAddChainDialog() {
        JTextField chainIdField = new JTextField();
        JTextField nameField = new JTextField();
        JTextField explorerField = new JTextField();
        JTextField apiKeyField = new JTextField();

        Object[] message = {
                "Chain ID (integer):", chainIdField,
                "Name:", nameField,
                "Explorer URL:", explorerField,
                "Explorer API Key (optional):", apiKeyField
        };

        int option = JOptionPane.showConfirmDialog(this, message, "Add New Chain", JOptionPane.OK_CANCEL_OPTION);
        if (option == JOptionPane.OK_OPTION) {
            try {
                int chainId = Integer.parseInt(chainIdField.getText().trim());
                String name = nameField.getText().trim();
                String explorer = explorerField.getText().trim();
                String apiKey = apiKeyField.getText().trim();

                if (name.isEmpty() || explorer.isEmpty()) {
                    JOptionPane.showMessageDialog(this, "Name and Explorer URL cannot be empty.", "Input Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }

                if (config.getChain(chainId) != null) {
                    JOptionPane.showMessageDialog(this, "A chain with this Chain ID already exists.", "Duplicate Chain ID", JOptionPane.ERROR_MESSAGE);
                    return;
                }

                config.addOrUpdateChain(chainId, name, explorer, apiKey.isEmpty() ? "" : apiKey);

                loadData();
                tableModel.fireTableDataChanged();

                JOptionPane.showMessageDialog(this, "Chain added successfully.", "Success", JOptionPane.INFORMATION_MESSAGE);
                api.logging().logToOutput("Added new chain with ID " + chainId + ".");
            } catch (NumberFormatException ex) {
                JOptionPane.showMessageDialog(this, "Chain ID must be an integer.", "Input Error", JOptionPane.ERROR_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "An error occurred while adding the chain.", "Error", JOptionPane.ERROR_MESSAGE);
                api.logging().logToError("Error adding new chain: " + ex.getMessage());
            }
        }
    }

    /**
     * Removes the selected chain from the table and persistence.
     */
    private void removeSelectedChain() {
        int selectedRow = table.getSelectedRow();
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this, "Please select a chain to remove.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int modelRow = table.convertRowIndexToModel(selectedRow);
        ChainInfo chain = tableModel.getChainAt(modelRow);

        if (chain == null) {
            JOptionPane.showMessageDialog(this, "Selected chain does not exist.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        int confirm = JOptionPane.showConfirmDialog(this,
                "Are you sure you want to remove the chain: " + chain.getName() + " (ID: " + chain.getChainId() + ")?",
                "Confirm Removal",
                JOptionPane.YES_NO_OPTION);

        if (confirm == JOptionPane.YES_OPTION) {
            config.removeChain(chain.getChainId());

            loadData();
            tableModel.fireTableDataChanged();

            JOptionPane.showMessageDialog(this, "Chain removed successfully.", "Success", JOptionPane.INFORMATION_MESSAGE);
            api.logging().logToOutput("Removed chain with ID " + chain.getChainId() + ".");
        }
    }

    /**
     * Edits the API key for the selected chain.
     * This method is triggered by the "Edit API Key for Selected Chain" button.
     */
    private void editApiKeyForSelectedChain() {
        int selectedRow = table.getSelectedRow();
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this, "Please select a chain to edit its API key.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int modelRow = table.convertRowIndexToModel(selectedRow);
        ChainInfo chain = tableModel.getChainAt(modelRow);

        if (chain == null) {
            JOptionPane.showMessageDialog(this, "Selected chain does not exist.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        showEditApiKeyDialog(chain);
    }

    /**
     * Displays a dialog to edit the API key for a specific chain.
     *
     * @param chain The ChainInfo object to edit.
     */
    private void showEditApiKeyDialog(ChainInfo chain) {
        JPasswordField apiKeyField = new JPasswordField(chain.getExplorerAPIKey());

        Object[] message = {
                "Editing API Key for Chain: " + chain.getName() + " (ID: " + chain.getChainId() + ")",
                "Explorer API Key:", apiKeyField
        };

        int option = JOptionPane.showConfirmDialog(this, message, "Edit API Key", JOptionPane.OK_CANCEL_OPTION);
        if (option == JOptionPane.OK_OPTION) {
            String apiKey = new String(apiKeyField.getPassword()).trim();

            // Optionally, you can add validation for the API key format here

            config.updateExplorerAPIKey(chain.getChainId(), apiKey);

            loadData();
            tableModel.fireTableDataChanged();

            JOptionPane.showMessageDialog(this, "API Key updated successfully.", "Success", JOptionPane.INFORMATION_MESSAGE);
            api.logging().logToOutput("Updated API Key for chain ID " + chain.getChainId() + ".");
        }
    }

    /**
     * A custom TableModel for the chains table.
     * It handles the data representation and manipulation for the JTable.
     */
    private class ChainsTableModel extends AbstractTableModel {
        private String[] columnNames = {"Chain ID", "Name", "Explorer", "API Key Status"};
        private List<ChainInfo> chains;

        /**
         * Sets the column names for the table.
         *
         * @param columnNames An array of column names.
         */
        public void setColumnNames(String[] columnNames) {
            this.columnNames = columnNames;
            fireTableStructureChanged();
        }

        /**
         * Sets the list of chains to be displayed in the table.
         *
         * @param chains A list of ChainInfo objects.
         */
        public void setChains(List<ChainInfo> chains) {
            this.chains = chains;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return chains == null ? 0 : chains.size();
        }

        @Override
        public int getColumnCount() {
            return columnNames.length;
        }

        @Override
        public String getColumnName(int col) {
            return columnNames[col];
        }

        @Override
        public Object getValueAt(int row, int col) {
            ChainInfo chain = chains.get(row);
            switch (col) {
                case 0:
                    return chain.getChainId();
                case 1:
                    return chain.getName();
                case 2:
                    return chain.getExplorer();
                case 3:
                    return chain.getExplorerAPIKey().isEmpty() ? "Not Set" : "Set";
                default:
                    return null;
            }
        }

        @Override
        public boolean isCellEditable(int row, int col) {
            // All cells are non-editable except possibly future enhancements
            return false;
        }

        @Override
        public Class<?> getColumnClass(int col) {
            if (col == 0) {
                return Integer.class;
            }
            return String.class;
        }

        /**
         * Retrieves the ChainInfo object at the specified row.
         *
         * @param row The row index.
         * @return The corresponding ChainInfo object.
         */
        public ChainInfo getChainAt(int row) {
            if (chains == null || row < 0 || row >= chains.size()) {
                return null;
            }
            return chains.get(row);
        }

        /**
         * Gets the index of a column by its name.
         *
         * @param columnName The name of the column.
         * @return The index of the column, or -1 if not found.
         */
        public int getColumnIndex(String columnName) {
            for (int i = 0; i < columnNames.length; i++) {
                if (columnNames[i].equals(columnName)) {
                    return i;
                }
            }
            return -1;
        }
    }

    /**
     * A custom TableCellRenderer to render the API Key Status with enhanced visibility.
     * "Set" is displayed in bold green text, and "Not Set" in bold red text.
     * It preserves the table's default row background colors and borders to maintain dark theme compatibility.
     */
    private class ApiKeyStatusRenderer extends DefaultTableCellRenderer {

        public ApiKeyStatusRenderer() {
            setOpaque(true);
            setHorizontalAlignment(SwingConstants.CENTER);
            setFont(getFont().deriveFont(Font.BOLD));
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                                                       boolean isSelected, boolean hasFocus, int row, int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            String status = (String) value;
            if ("Set".equals(status)) {
                setText(status);
                setForeground(new Color(0, 200, 0)); // Bright Green for better visibility in dark theme
            } else {
                setText(status);
                setForeground(new Color(255, 100, 100)); // Light Red for better visibility in dark theme
            }

            // Background is handled by the table's default renderer to maintain LAF compatibility
            return this;
        }
    }
}
