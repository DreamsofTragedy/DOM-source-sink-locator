package com.example.burp;

import javax.swing.RowFilter;
import javax.swing.table.DefaultTableModel;
import java.util.function.Predicate;

/** Display-only filter; unknown or invalid resource URLs never count as in scope. */
final class ScopeResultsFilter {
    private ScopeResultsFilter() {}

    static RowFilter<DefaultTableModel, Integer> forResourceColumn(int column, Predicate<String> inScope) {
        return new RowFilter<>() {
            @Override public boolean include(Entry<? extends DefaultTableModel, ? extends Integer> entry) {
                Object value = entry.getValue(column);
                if (!(value instanceof String url) || url.isBlank()) return false;
                try {
                    // Burp is the authority for URL parsing and scope rules.
                    if (!url.regionMatches(true, 0, "http://", 0, 7)
                            && !url.regionMatches(true, 0, "https://", 0, 8)) return false;
                    return inScope.test(url);
                } catch (RuntimeException ex) {
                    return false;
                }
            }
        };
    }
}
