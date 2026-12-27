package com.rebirthroot;

import java.util.Locale;

/** Locale-stable search keys for the non-privileged installed-app picker. */
final class AppSearch {
    private AppSearch() {}

    static String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    static String key(String label, String packageName) {
        return normalize(label) + "\n" + normalize(packageName);
    }

    static boolean matches(String key, String normalizedQuery) {
        return key.contains(normalizedQuery);
    }
}
