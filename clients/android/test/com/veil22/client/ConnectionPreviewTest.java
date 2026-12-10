package com.veil22.client;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class ConnectionPreviewTest {
    public static void main(String[] args) {
        for (int count = 0; count <= 256; count++) {
            for (int skip = 0; skip < 5; skip++) {
                List<Integer> wire = new ArrayList<>();
                for (int id = count; id > 0; id--) {
                    wire.add(skip > 1 && id % skip == 0 ? null : id);
                }
                List<Integer> want = new ArrayList<>(wire.subList(0, Math.min(30, count)));
                want.removeIf(Objects::isNull);
                int[] calls = {0};
                List<Integer> got = ConnectionPreview.rows(count, i -> {
                    calls[0]++;
                    return wire.get(i);
                });
                if (!got.equals(want) || calls[0] != Math.min(30, count)) {
                    throw new AssertionError("count=" + count + " got=" + got + " expected=" + want);
                }
            }
        }
        System.out.println("1285 newest-first projections passed");
    }
}
