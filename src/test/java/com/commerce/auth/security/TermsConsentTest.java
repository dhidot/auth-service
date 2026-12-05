package com.commerce.auth.security;

import com.commerce.auth.exception.BadRequestException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TermsConsentTest {

    private final TermsConsent consent = new TermsConsent("2026-12-05");

    @Test
    void acceptsTheCurrentVersion() {
        assertThat(consent.check("2026-12-05")).isEqualTo("2026-12-05");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"2026-01-01", "latest", "2026-12-05 "})
    void rejectsAnyOtherVersion(String version) {
        assertThatThrownBy(() -> consent.check(version))
                .isInstanceOf(BadRequestException.class)
                .hasMessage(TermsConsent.NOT_ACCEPTED);
    }
}
