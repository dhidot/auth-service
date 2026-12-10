package com.commerce.auth.captcha;

/** Checks the CAPTCHA token sent with a sign-up. */
public interface CaptchaVerifier {

    /**
     * Returns when the token is valid, or when CAPTCHA is turned off.
     * Throws BadRequestException for a missing or rejected token, and
     * ServiceUnavailableException when the check itself cannot be done.
     */
    void verify(String token);
}
