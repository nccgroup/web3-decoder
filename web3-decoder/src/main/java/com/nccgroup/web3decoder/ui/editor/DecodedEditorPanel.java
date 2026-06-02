package com.nccgroup.web3decoder.ui.editor;

import burp.api.montoya.logging.Logging;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import javax.swing.UIManager;
import javax.swing.border.EmptyBorder;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;

/**
 * Composite editor pane that wraps the existing {@link Web3JsonEditor} (the editable
 * source of truth) with a read-only {@link StructuredDecodedView} and a top control bar:
 *
 * <ul>
 *   <li>NORTH: summary chips (chain · function · to) + segmented JSON / Structured toggle
 *       + Expand all / Collapse all (active only in Structured mode).</li>
 *   <li>CENTER: a {@link CardLayout} switching between the Structured tree (default) and
 *       the JSON editor.</li>
 * </ul>
 *
 * The JSON editor is the single source of truth — every {@link #setText(String)} forwards
 * to it AND rebuilds the structured projection from the same text. Toggling to Structured
 * re-parses from {@link Web3JsonEditor#getText()} so edits made in the JSON card are
 * always reflected. The structured view never feeds the re-encode path; callers should
 * keep calling {@link #getText()} which returns the JSON editor's text verbatim.
 */
public final class DecodedEditorPanel {

    private static final String CARD_STRUCTURED = "structured";
    private static final String CARD_JSON = "json";

    private final ObjectMapper mapper = new ObjectMapper();
    private final Web3JsonEditor jsonEditor;
    private final StructuredDecodedView structuredView = new StructuredDecodedView();
    private final SummaryBar summary = new SummaryBar();
    private final JToggleButton structuredBtn = new JToggleButton("Structured · read-only", true);
    private final JToggleButton jsonBtn = new JToggleButton("JSON · editable");
    private final JButton expandBtn = new JButton("Expand all");
    private final JButton collapseBtn = new JButton("Collapse all");
    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);

    private final JPanel panel = new JPanel(new BorderLayout()) {
        @Override
        public void updateUI() {
            super.updateUI();
            // updateUI() fires from JPanel's own constructor before the outer `panel`
            // field is assigned. applyTheme() dereferences `panel`, so skip until it's
            // set; the constructor's explicit applyTheme() handles initial theming.
            // After construction this runs on genuine Look-and-Feel (light/dark) changes.
            if (panel != null) {
                applyTheme();
            }
        }
    };

    private EditorTheme theme = EditorTheme.resolve();
    private String currentText = "";
    private int chainHint = -1;
    private String currentCard = CARD_STRUCTURED;

    public DecodedEditorPanel(boolean editable, Logging logging) {
        this.jsonEditor = new Web3JsonEditor(editable, logging);

        body.add(structuredView, CARD_STRUCTURED);
        body.add(jsonEditor.getComponent(), CARD_JSON);

        wireToggles();
        wireExpandCollapse();

        JPanel topBar = buildTopBar();
        panel.add(topBar, BorderLayout.NORTH);
        panel.add(body, BorderLayout.CENTER);

        showCard(CARD_STRUCTURED);
        applyTheme();
    }

    // ---- public API (mirrors what callers used from Web3JsonEditor) ----

    public Component getComponent() {
        return panel;
    }

    public void setText(String text) {
        this.currentText = text != null ? text : "";
        jsonEditor.setText(currentText);
        structuredView.setSource(currentText);
        refreshSummary();
    }

    public String getText() {
        // The JSON editor is the source of truth — re-encode paths read this verbatim.
        return jsonEditor.getText();
    }

    public void setEditable(boolean editable) {
        jsonEditor.setEditable(editable);
    }

    public boolean isModified() {
        return jsonEditor.isModified();
    }

    public String getSelectedText() {
        return jsonEditor.getSelectedText();
    }

    public int selectionStart() {
        return jsonEditor.selectionStart();
    }

    /** Hint the displayed chain id; pass &lt;= 0 to hide the chain chip. */
    public void setChainHint(int chainId) {
        this.chainHint = chainId;
        refreshSummary();
    }

    // ---- internals ----

    private void wireToggles() {
        ButtonGroup group = new ButtonGroup();
        group.add(structuredBtn);
        group.add(jsonBtn);
        structuredBtn.addActionListener(e -> showCard(CARD_STRUCTURED));
        jsonBtn.addActionListener(e -> showCard(CARD_JSON));
        for (JToggleButton b : new JToggleButton[] { structuredBtn, jsonBtn }) {
            b.setFocusPainted(false);
            b.setMargin(new java.awt.Insets(3, 11, 3, 11));
        }
    }

    private void wireExpandCollapse() {
        expandBtn.addActionListener(e -> structuredView.expandAll());
        collapseBtn.addActionListener(e -> structuredView.collapseAll());
        for (JButton b : new JButton[] { expandBtn, collapseBtn }) {
            b.setFocusPainted(false);
            b.setMargin(new java.awt.Insets(3, 10, 3, 10));
        }
    }

    private void showCard(String name) {
        this.currentCard = name;
        if (CARD_STRUCTURED.equals(name)) {
            // Re-parse current JSON text so edits made on the JSON card show up.
            structuredView.setSource(jsonEditor.getText());
            refreshSummary();
        }
        cards.show(body, name);
        boolean structured = CARD_STRUCTURED.equals(name);
        expandBtn.setEnabled(structured);
        collapseBtn.setEnabled(structured);
        structuredBtn.setSelected(structured);
        jsonBtn.setSelected(!structured);
    }

    private void refreshSummary() {
        String fn = null;
        String to = null;
        try {
            String text = jsonEditor.getText();
            if (text != null && !text.isEmpty()) {
                String trimmed = text.trim();
                if (!trimmed.isEmpty() && (trimmed.charAt(0) == '{' || trimmed.charAt(0) == '[')) {
                    JsonNode root = mapper.readTree(text);
                    if (root != null && root.isObject()) {
                        JsonNode fnNode = root.get("function");
                        if (fnNode != null && fnNode.isTextual()) fn = fnNode.asText();
                        JsonNode toNode = root.get("to");
                        if (toNode != null && toNode.isTextual()) to = toNode.asText();
                    }
                }
            }
        } catch (Exception ignored) {
            // Malformed JSON: leave summary empty.
        }
        summary.update(chainHint, fn, to);
    }

    private JPanel buildTopBar() {
        JPanel top = new JPanel(new BorderLayout(10, 0));
        top.setBorder(new EmptyBorder(7, 12, 7, 12));

        top.add(summary, BorderLayout.WEST);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        right.setOpaque(false);

        JPanel seg = new JPanel(new GridLayout(1, 2, 0, 0));
        seg.setBorder(BorderFactory.createLineBorder(UIManager.getColor("Component.borderColor") != null
                ? UIManager.getColor("Component.borderColor")
                : new Color(80, 84, 88)));
        seg.add(jsonBtn);
        seg.add(structuredBtn);
        right.add(seg);
        right.add(expandBtn);
        right.add(collapseBtn);

        top.add(right, BorderLayout.EAST);
        return top;
    }

    private void applyTheme() {
        theme = EditorTheme.resolve();
        Color bg = panelBg();
        panel.setBackground(bg);
        for (Component c : panel.getComponents()) {
            if (c instanceof JPanel) {
                c.setBackground(bg);
                ((JPanel) c).setOpaque(true);
                for (Component cc : ((JPanel) c).getComponents()) {
                    if (cc instanceof JPanel) cc.setBackground(bg);
                }
            }
        }
        summary.applyTheme(theme);
        panel.repaint();
    }

    private Color panelBg() {
        Color c = UIManager.getColor("Panel.background");
        return c != null ? c : theme.background;
    }

    // ---- inner classes ----

    /** Left-side cluster: chain chip + function signature + abbreviated "to" address. */
    static final class SummaryBar extends JPanel {

        private final JLabel chainChip = new JLabel();
        private final JLabel fnLabel = new JLabel();
        private final JLabel toLabel = new JLabel();

        SummaryBar() {
            super(new FlowLayout(FlowLayout.LEFT, 9, 0));
            setOpaque(false);
            chainChip.setOpaque(true);
            chainChip.setBorder(new EmptyBorder(2, 9, 2, 9));
            chainChip.setVisible(false);
            fnLabel.setVisible(false);
            toLabel.setVisible(false);
            add(chainChip);
            add(fnLabel);
            add(toLabel);
        }

        void applyTheme(EditorTheme theme) {
            chainChip.setBackground(blendChip(theme));
            chainChip.setForeground(theme.foreground);
            chainChip.setFont(deriveUiFont(Font.BOLD, -2));

            Font mono = theme.font;
            fnLabel.setForeground(theme.color(StyleKind.FUNCTION));
            fnLabel.setFont(mono.deriveFont(Font.BOLD));
            toLabel.setForeground(theme.color(StyleKind.ADDRESS));
            toLabel.setFont(mono);
        }

        void update(int chainId, String functionSignature, String toAddress) {
            if (chainId > 0) {
                chainChip.setText("CHAIN " + chainId);
                chainChip.setVisible(true);
            } else {
                chainChip.setText("");
                chainChip.setVisible(false);
            }
            if (functionSignature != null && !functionSignature.isEmpty()) {
                fnLabel.setText(functionSignature);
                fnLabel.setVisible(true);
            } else {
                fnLabel.setText("");
                fnLabel.setVisible(false);
            }
            if (toAddress != null && !toAddress.isEmpty()) {
                toLabel.setText("→ " + abbreviateAddress(toAddress));
                toLabel.setVisible(true);
            } else {
                toLabel.setText("");
                toLabel.setVisible(false);
            }
            revalidate();
            repaint();
        }

        String chainText() {
            return chainChip.getText();
        }

        String functionText() {
            return fnLabel.getText();
        }

        String toText() {
            return toLabel.getText();
        }

        private static String abbreviateAddress(String addr) {
            if (addr == null || addr.length() <= 12) return addr;
            return addr.substring(0, 6) + "…" + addr.substring(addr.length() - 4);
        }

        private static Color blendChip(EditorTheme theme) {
            Color base = UIManager.getColor("Component.borderColor");
            if (base != null) return base;
            Color fg = theme.foreground;
            return new Color(fg.getRed(), fg.getGreen(), fg.getBlue(), 32);
        }

        private static Font deriveUiFont(int style, int sizeDelta) {
            Font base = UIManager.getFont("Label.font");
            int size = base != null ? Math.max(10, base.getSize() + sizeDelta) : 11;
            String family = base != null ? base.getFamily() : "Dialog";
            return new Font(family, style, size);
        }
    }

    // ---- test hooks (package-private) ----

    StructuredDecodedView structuredViewForTesting() {
        return structuredView;
    }

    Web3JsonEditor jsonEditorForTesting() {
        return jsonEditor;
    }

    SummaryBar summaryForTesting() {
        return summary;
    }

    String currentCardForTesting() {
        return currentCard;
    }

    JToggleButton structuredButtonForTesting() {
        return structuredBtn;
    }

    JToggleButton jsonButtonForTesting() {
        return jsonBtn;
    }

    JButton expandButtonForTesting() {
        return expandBtn;
    }

    JButton collapseButtonForTesting() {
        return collapseBtn;
    }

    void showCardForTesting(String name) {
        showCard(name);
    }
}
