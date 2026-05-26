package com.nccgroup.web3decoder.ui.editor;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.JToggleButton;
import javax.swing.KeyStroke;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;

import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Find bar: highlight-all, prev/next, case and regex toggles. Painted on the pane's Highlighter. */
final class SearchBar extends JPanel {

    private final JTextPane textPane;
    private final JsonSearchEngine engine = new JsonSearchEngine();
    private EditorTheme theme;

    private final JTextField queryField = new JTextField(22);
    private final JLabel countLabel = new JLabel("0/0");
    private final JToggleButton caseButton = new JToggleButton("Aa");
    private final JToggleButton regexButton = new JToggleButton(".*");
    private final JButton prevButton = new JButton("▲");
    private final JButton nextButton = new JButton("▼");

    private List<Range> matches = new ArrayList<>();
    private final List<Object> tags = new ArrayList<>();
    private int current = -1;

    SearchBar(JTextPane textPane, EditorTheme theme) {
        super(new FlowLayout(FlowLayout.LEFT, 4, 2));
        this.textPane = textPane;
        this.theme = theme;
        // The bar is always visible (like Burp's native editor search), so there is
        // nothing to discover; Ctrl/Cmd-F just moves focus into the query field.
        build();
    }

    private void build() {
        setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        caseButton.setToolTipText("Case sensitive");
        regexButton.setToolTipText("Regular expression");
        prevButton.setToolTipText("Previous match (Shift+Enter)");
        nextButton.setToolTipText("Next match (Enter)");

        add(new JLabel("Find:"));
        add(queryField);
        add(countLabel);
        add(prevButton);
        add(nextButton);
        add(caseButton);
        add(regexButton);

        queryField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { recompute(); }
            public void removeUpdate(DocumentEvent e) { recompute(); }
            public void changedUpdate(DocumentEvent e) { recompute(); }
        });
        caseButton.addActionListener(e -> recompute());
        regexButton.addActionListener(e -> recompute());
        prevButton.addActionListener(e -> navigate(-1));
        nextButton.addActionListener(e -> navigate(1));

        queryField.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    navigate(e.isShiftDown() ? -1 : 1);
                    e.consume();
                } else if (e.getKeyCode() == KeyEvent.VK_ESCAPE) {
                    clearAndReturnFocus();
                    e.consume();
                }
            }
        });

        // Esc clears the query (dropping highlights) and returns focus to the editor;
        // the bar itself stays visible.
        getInputMap(WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "web3-clear-search");
        getActionMap().put("web3-clear-search", new AbstractAction() {
            public void actionPerformed(ActionEvent e) {
                clearAndReturnFocus();
            }
        });
    }

    /** Move focus into the query field (e.g. on Ctrl/Cmd-F) and re-highlight the query. */
    void open() {
        queryField.requestFocusInWindow();
        queryField.selectAll();
        recompute();
    }

    /** Esc: clear the query (drops highlights) and hand focus back to the editor. */
    private void clearAndReturnFocus() {
        queryField.setText(""); // triggers recompute() via the document listener
        textPane.requestFocusInWindow();
    }

    /** Re-run the current query (e.g. after the document text changed). */
    void refresh() {
        recompute();
    }

    void setTheme(EditorTheme theme) {
        this.theme = theme;
        repaintHighlights();
    }

    private void recompute() {
        clearTags();
        String q = queryField.getText();
        matches = engine.find(textPane.getText(), q, caseButton.isSelected(), regexButton.isSelected());

        boolean validRegex = true;
        if (regexButton.isSelected() && !q.isEmpty()) {
            try {
                Pattern.compile(q);
            } catch (PatternSyntaxException ex) {
                validRegex = false;
            }
        }
        queryField.setBackground(validRegex
                ? UIManager.getColor("TextField.background")
                : new Color(150, 70, 70));

        current = matches.isEmpty() ? -1 : 0;
        repaintHighlights();
        scrollToCurrent();
        updateCount();
    }

    private void navigate(int delta) {
        if (matches.isEmpty()) return;
        current = (current + delta + matches.size()) % matches.size();
        repaintHighlights();
        scrollToCurrent();
        updateCount();
    }

    private void clearTags() {
        Highlighter h = textPane.getHighlighter();
        for (Object t : tags) h.removeHighlight(t);
        tags.clear();
    }

    private void repaintHighlights() {
        clearTags();
        Highlighter h = textPane.getHighlighter();
        Highlighter.HighlightPainter normal = new DefaultHighlighter.DefaultHighlightPainter(theme.searchMatch);
        Highlighter.HighlightPainter strong = new DefaultHighlighter.DefaultHighlightPainter(theme.currentMatch);
        int len = textPane.getDocument().getLength();
        for (int i = 0; i < matches.size(); i++) {
            Range r = matches.get(i);
            if (r.start < 0 || r.end > len) continue;
            try {
                tags.add(h.addHighlight(r.start, r.end, i == current ? strong : normal));
            } catch (BadLocationException ignored) {
            }
        }
    }

    private void scrollToCurrent() {
        if (current < 0 || current >= matches.size()) return;
        try {
            Rectangle2D r = textPane.modelToView2D(matches.get(current).start);
            if (r != null) {
                Rectangle bounds = new Rectangle((int) r.getX(), (int) r.getY(),
                        (int) r.getWidth(), (int) r.getHeight());
                textPane.scrollRectToVisible(bounds);
            }
        } catch (BadLocationException ignored) {
        }
    }

    private void updateCount() {
        countLabel.setText(matches.isEmpty() ? "0/0" : (current + 1) + "/" + matches.size());
    }
}
