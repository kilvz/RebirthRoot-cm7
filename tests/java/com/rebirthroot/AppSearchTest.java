package com.rebirthroot;

import java.util.Locale;

public final class AppSearchTest {
    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        Locale original = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            require(AppSearch.normalize(" KERNELSU ").equals("kernelsu"),
                    "case and whitespace normalization");
            String key = AppSearch.key("KernelSU Next", "com.rifsxd.ksunext");
            require(AppSearch.matches(key, AppSearch.normalize("KERNELSU")), "label search");
            require(AppSearch.matches(key, AppSearch.normalize("RIFSXD")), "package search");
            require(!AppSearch.matches(key, AppSearch.normalize("bakasU")), "different manager");
            require(AppSearch.matches(key, AppSearch.normalize(null)), "empty search");
            require(AppSearch.key(null, null).equals("\n"), "missing values");
        } finally {
            Locale.setDefault(original);
        }
        System.out.println("AppSearch tests passed");
    }
}
