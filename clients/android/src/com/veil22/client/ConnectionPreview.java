package com.veil22.client;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/** Project the control API's newest-first history to the 30 visible row slots. */
final class ConnectionPreview {
    private ConnectionPreview() {}

    static <T> List<T> rows(int count, IntFunction<T> rowAt) {
        int n = Math.min(count, 30);
        List<T> rows = new ArrayList<>(n);
        for (int k = 0; k < n; k++) {
            T row = rowAt.apply(k);
            if (row != null) rows.add(row);
        }
        return rows;
    }
}
