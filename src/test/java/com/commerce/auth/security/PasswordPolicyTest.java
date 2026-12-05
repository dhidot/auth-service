package com.commerce.auth.security;

import com.commerce.auth.exception.BadRequestException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasswordPolicyTest {

    private static final PasswordPolicy policy = new PasswordPolicy();

    @ParameterizedTest
    @ValueSource(strings = {"Password1", "PASSWORD123", "Qwerty123", "Welcome1", "Abc12345", "iLoveYou1"})
    void rejectsCommonPasswordsInAnyCase(String password) {
        assertThatThrownBy(() -> policy.check(password, "jane_doe", "jane@example.com"))
                .isInstanceOf(BadRequestException.class)
                .hasMessage(PasswordPolicy.TOO_COMMON);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Jane_Doe2026x", "xxJANE_DOE9y", "Janesmith77Q"})
    void rejectsPasswordsThatContainTheUsernameOrEmailName(String password) {
        String email = password.startsWith("Janesmith") ? "janesmith@example.com" : "other@example.com";
        assertThatThrownBy(() -> policy.check(password, "jane_doe", email))
                .isInstanceOf(BadRequestException.class)
                .hasMessage(PasswordPolicy.CONTAINS_NAME);
    }

    @Test
    void shortNamesAreNotChecked() {
        // "ali" and "bo" are too short to be a useful signal and would
        // block many good passwords.
        assertThatCode(() -> policy.check("Kalimat9Hijau", "ali", "bo@example.com"))
                .doesNotThrowAnyException();
    }

    @Test
    void acceptsAStrongPassword() {
        assertThatCode(() -> policy.check("Correct7Horse!Battery", "jane_doe", "jane@example.com"))
                .doesNotThrowAnyException();
    }
}
