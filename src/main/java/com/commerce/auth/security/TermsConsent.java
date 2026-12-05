package com.commerce.auth.security;

/*
@Author Didot
Created on 05/12/2026
@Last Modified on 05/12/2026
Version 1.0
*/

import com.commerce.auth.exception.BadRequestException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Sign-up must agree to the current Terms and Privacy Policy.
 *
 * The frontend sends the version (a date, e.g. "2026-12-05") of the pages
 * the user ticked the box for. Only the current version is accepted, so an
 * old open sign-up page cannot create an account under old terms.
 * Change TERMS_VERSION here and in the frontend together.
 */
@Component
public class TermsConsent {

    static final String NOT_ACCEPTED =
            "Please accept the latest Terms and Privacy Policy.";

    private final String currentVersion;

    public TermsConsent(@Value("${careertrack.terms.version}") String currentVersion) {
        this.currentVersion = currentVersion;
    }

    public String check(String acceptedVersion) {
        if (!currentVersion.equals(acceptedVersion)) {
            throw new BadRequestException(NOT_ACCEPTED);
        }
        return currentVersion;
    }
}
