package com.commerce.auth.captcha;

import com.commerce.auth.exception.BadRequestException;
import com.commerce.auth.exception.ServiceUnavailableException;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.time.Duration;
import java.util.List;

/**
 * Cloudflare Turnstile. The browser solves the widget and gets a token; this
 * class asks Cloudflare whether the token is real. Each token works once and
 * for 5 minutes.
 *
 * Without TURNSTILE_SECRET_KEY the check is off (local development and tests),
 * and a warning is logged at startup.
 */
@Component
public class TurnstileCaptchaVerifier implements CaptchaVerifier {

    public static final String MISSING_OR_REJECTED = "Please confirm you are human, then try again.";
    public static final String UNAVAILABLE = "We could not check that you are human. Please try again in a moment.";

    /** The action name the sign-up widget sends, so a token from another form is refused. */
    static final String ACTION = "register";

    private static final Logger log = LoggerFactory.getLogger(TurnstileCaptchaVerifier.class);

    private final String secret;
    private final String expectedHostname;
    private final RestClient restClient;

    public TurnstileCaptchaVerifier(
            RestClient.Builder restClientBuilder,
            @Value("${careertrack.captcha.secret-key:}") String secret,
            @Value("${careertrack.captcha.hostname:}") String expectedHostname,
            @Value("${careertrack.captcha.verify-url:https://challenges.cloudflare.com/turnstile/v0/siteverify}")
            String verifyUrl
    ) {
        this.secret = secret == null ? "" : secret.trim();
        this.expectedHostname = expectedHostname == null ? "" : expectedHostname.trim();
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(3));
        requestFactory.setReadTimeout(Duration.ofSeconds(5));
        this.restClient = restClientBuilder.baseUrl(verifyUrl).requestFactory(requestFactory).build();
        if (this.secret.isEmpty()) {
            log.warn("TURNSTILE_SECRET_KEY is not set: sign-ups are not protected by CAPTCHA");
        }
    }

    public boolean enabled() {
        return !secret.isEmpty();
    }

    @Override
    public void verify(String token) {
        if (!enabled()) {
            return;
        }
        // Cloudflare tokens are at most 2048 characters.
        if (token == null || token.isBlank() || token.length() > 2048) {
            throw new BadRequestException(MISSING_OR_REJECTED);
        }

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("secret", secret);
        form.add("response", token);

        SiteverifyResponse answer;
        try {
            answer = restClient.post()
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(SiteverifyResponse.class);
        } catch (RestClientException ex) {
            // Fail closed: without the check, bots could sign up while Cloudflare is down.
            log.warn("Turnstile check failed: {}", ex.getClass().getSimpleName());
            throw new ServiceUnavailableException(UNAVAILABLE);
        }

        if (answer == null || !answer.success()) {
            log.info("Turnstile refused a sign-up token: {}", answer == null ? "empty answer" : answer.errorCodes());
            throw new BadRequestException(MISSING_OR_REJECTED);
        }
        if (answer.action() != null && !ACTION.equals(answer.action())) {
            log.info("Turnstile token was made for another action");
            throw new BadRequestException(MISSING_OR_REJECTED);
        }
        if (!expectedHostname.isEmpty() && !expectedHostname.equalsIgnoreCase(answer.hostname())) {
            log.info("Turnstile token was made on another site");
            throw new BadRequestException(MISSING_OR_REJECTED);
        }
    }

    record SiteverifyResponse(
            boolean success,
            @JsonProperty("error-codes") List<String> errorCodes,
            String hostname,
            String action
    ) {
    }
}
