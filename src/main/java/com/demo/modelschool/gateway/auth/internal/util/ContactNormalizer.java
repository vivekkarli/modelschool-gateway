package com.demo.modelschool.gateway.auth.internal.util;

import java.util.Locale;

public final class ContactNormalizer {

    private ContactNormalizer() {}

    public static String normalizeEmail(String email) {
        if (email == null) {
            return null;
        }
        String trimmed = email.trim().toLowerCase(Locale.ROOT);
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static String normalizePhone(String phone) {
        if (phone == null) {
            return null;
        }
        String cleaned = phone.replaceAll("[\\s\\-()]", "");
        return cleaned.isEmpty() ? null : cleaned;
    }
}
