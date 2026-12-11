package com.example.burp;

import javax.swing.*;
import javax.swing.table.*;
import java.util.HashSet;
import java.util.Set;

/** Standalone test of the Swing filtering and view-to-model mapping, no Burp required. */
public class ScopeResultsFilterSmokeTest {
    public static void main(String[] args) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var model = new DefaultTableModel(new String[]{"Finding", "Resource URL"}, 0);
            var table = new JTable(model);
            var sorter = new TableRowSorter<DefaultTableModel>(model);
            table.setRowSorter(sorter);
            table.removeColumn(table.getColumnModel().getColumn(1));
            String included = "https://example.test:8443/app?q=a:b";
            String excluded = "https://example.test:8443/private";
            Set<String> scope = new HashSet<>(Set.of(included));
            model.addRow(new Object[]{"excluded", excluded});
            model.addRow(new Object[]{"included", included});
            model.addRow(new Object[]{"unknown", null});
            model.addRow(new Object[]{"invalid", "Proxy response #123"});
            sorter.setRowFilter(ScopeResultsFilter.forResourceColumn(1, scope::contains));
            check(table.getRowCount() == 1 && model.getRowCount() == 4, "initial filter preserves rows");
            check(table.convertRowIndexToModel(0) == 1, "copy/export row mapping");
            model.addRow(new Object[]{"new in scope", included});
            model.addRow(new Object[]{"new out of scope", "https://outside.test/"});
            check(table.getRowCount() == 2 && model.getRowCount() == 6, "new rows filtered");
            scope.add(excluded);
            sorter.setRowFilter(ScopeResultsFilter.forResourceColumn(1, scope::contains));
            check(table.getRowCount() == 3, "scope change refresh");
            sorter.setRowFilter(ScopeResultsFilter.forResourceColumn(1, url -> { throw new IllegalArgumentException(); }));
            check(table.getRowCount() == 0, "scope lookup errors fail closed");
            sorter.setRowFilter(null);
            check(table.getRowCount() == 6, "unchecking restores rows");
            model.setRowCount(0);
            check(table.getRowCount() == 0, "clear still works");
            System.out.println("PASS: scope filter, row mapping, new rows, scope refresh, error handling, restore, clear");
        });
    }
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
