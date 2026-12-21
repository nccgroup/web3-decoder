package com.nccgroup.web3decoder.ui.editor;

import org.junit.jupiter.api.Test;

import javax.swing.JLabel;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Typing in the find bar schedules one search instead of running it per keystroke. */
class SearchBarDebounceTest {

    @Test
    void typingDefersTheSearchUntilThePause() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTextPane pane = new JTextPane();
            pane.setText("amount amount amount");
            SearchBar bar = new SearchBar(pane, EditorTheme.resolve());
            JTextField field = find(bar, JTextField.class);
            JLabel count = find(bar, JLabel.class);

            field.setText("amo");
            field.setText("amount");
            assertTrue(bar.isSearchPending(), "keystrokes should only arm the debounce timer");
            assertEquals("0 highlights", count.getText(), "no search may run before the pause");

            bar.refresh(); // explicit refresh runs now and cancels the pending search
            assertFalse(bar.isSearchPending());
            assertEquals("3 highlights", count.getText());
        });
    }

    @Test
    void editingTheDocumentDefersTheRefresh() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTextPane pane = new JTextPane();
            SearchBar bar = new SearchBar(pane, EditorTheme.resolve());
            bar.refreshLater();
            assertTrue(bar.isSearchPending());
        });
    }

    private static <T extends Component> T find(Container root, Class<T> type) {
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) return type.cast(c);
            if (c instanceof Container child) {
                T found = find(child, type);
                if (found != null) return found;
            }
        }
        return null;
    }
}
