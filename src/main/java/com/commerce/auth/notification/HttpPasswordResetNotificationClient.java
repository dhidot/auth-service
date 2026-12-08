package com.commerce.auth.notification;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Duration;

@Component
@ConditionalOnProperty(prefix = "careertrack.notification", name = "enabled", havingValue = "true", matchIfMissing = false)
public final class HttpPasswordResetNotificationClient implements PasswordResetNotificationClient {

    private final RestClient restClient;
    private final String internalApiKey;
    private final String resetPageUrl;

    public HttpPasswordResetNotificationClient(
            RestClient.Builder restClientBuilder,
            @Value("${careertrack.notification.base-url:http://localhost:8082}") String serviceUrl,
            @Value("${careertrack.notification.internal-api-key:}") String apiKey,
            @Value("${careertrack.notification.reset-password-page-url:http://localhost:3000/reset-password}") String pageUrl
    ) {
        if (apiKey == null || apiKey.length() < 32) {
            throw new IllegalStateException("NOTIFICATION_INTERNAL_API_KEY must contain at least 32 characters");
        }
        HttpVerificationNotificationClient.checkUrl(serviceUrl, "Notification service URL", true);
        HttpVerificationNotificationClient.checkUrl(pageUrl, "Reset password page URL", false);
        this.internalApiKey = apiKey;
        this.resetPageUrl = pageUrl;

        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(2));
        requestFactory.setReadTimeout(Duration.ofSeconds(4));
        this.restClient = restClientBuilder.baseUrl(serviceUrl)
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public void send(String email, String username, String rawToken, long expiresInMinutes) {
        if (rawToken == null || !rawToken.matches("[A-Za-z0-9_-]{43}")) {
            throw new IllegalArgumentException("Invalid reset token format");
        }
        // The token goes after "#", so browsers never send it to a server or put it in logs.
        String link = resetPageUrl + "#token=" + rawToken;
        restClient.post()
                .uri("/internal/notifications/password-reset")
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-Internal-Api-Key", internalApiKey)
                .body(new PasswordResetEmailPayload(email, username, link, expiresInMinutes))
                .retrieve()
                .toBodilessEntity();
    }
}
