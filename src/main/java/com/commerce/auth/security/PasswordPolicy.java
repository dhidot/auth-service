package com.commerce.auth.security;

/*
@Author Didot
Created on 05/12/2026
@Last Modified on 05/12/2026
Version 1.0
*/

import com.commerce.auth.exception.BadRequestException;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Checks a new password beyond the format rules on RegisterRequest
 * (length, upper, lower, digit), which "Password1" already passes.
 *
 * <ul>
 *   <li>Rejects passwords from a list of ~25,000 leaked passwords, compared
 *       in lowercase so "Password1" is caught by "password1".</li>
 *   <li>Rejects passwords that contain the username or the part of the
 *       email before "@" (when that part has 4+ characters).</li>
 * </ul>
 *
 * The list is loaded once at startup; a missing or tiny list stops the
 * service, so the check can never be switched off by accident.
 */
@Component
public class PasswordPolicy {

    static final String LIST = "security/common-passwords.txt";
    static final String TOO_COMMON =
            "This password is too common. Please choose a different one.";
    static final String CONTAINS_NAME =
            "Password must not contain your username or email.";

    private static final int MIN_ENTRIES = 10_000;
    private static final int MIN_NAME_LENGTH = 4;

    private final Set<String> common;

    public PasswordPolicy() {
        this.common = load();
    }

    public void check(String password, String username, String email) {
        String lower = password.toLowerCase(Locale.ROOT);

        if (common.contains(lower)) {
            throw new BadRequestException(TOO_COMMON);
        }
        if (containsName(lower, username) || containsName(lower, emailName(email))) {
            throw new BadRequestException(CONTAINS_NAME);
        }
    }

    private static boolean containsName(String lowerPassword, String name) {
        if (name == null) {
            return false;
        }
        String lowerName = name.trim().toLowerCase(Locale.ROOT);
        return lowerName.length() >= MIN_NAME_LENGTH && lowerPassword.contains(lowerName);
    }

    private static String emailName(String email) {
        if (email == null) {
            return null;
        }
        int at = email.indexOf('@');
        return at > 0 ? email.substring(0, at) : null;
    }

    private static Set<String> load() {
        Set<String> words = new HashSet<>(32_768);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ClassPathResource(LIST).getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isEmpty() && !line.startsWith("#")) {
                    words.add(line);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + LIST, e);
        }
        if (words.size() < MIN_ENTRIES) {
            throw new IllegalStateException(LIST + " has only " + words.size() + " entries");
        }
        return Set.copyOf(words);
    }
}
