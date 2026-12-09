package com.commerce.auth.career;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;

@Component
public final class HttpCareerDataClient implements CareerDataClient {

    private final RestClient restClient;

    public HttpCareerDataClient(
            RestClient.Builder restClientBuilder,
            @Value("${careertrack.career.base-url:http://localhost:8083}") String serviceUrl
    ) {
        checkUrl(serviceUrl);
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofSeconds(2));
        // Deleting many rows and a file in R2 can take a moment.
        requestFactory.setReadTimeout(Duration.ofSeconds(15));
        this.restClient = restClientBuilder.baseUrl(serviceUrl).requestFactory(requestFactory).build();
    }

    @Override
    public void deleteAllData(String accessToken) {
        // Any answer other than 2xx throws, so the account is kept.
        restClient.delete()
                .uri("/api/career/account")
                .header("Authorization", "Bearer " + accessToken)
                .retrieve()
                .toBodilessEntity();
    }

    /** HTTPS, or HTTP to localhost or a Docker service name (private network). */
    private static void checkUrl(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("CAREER_SERVICE_URL is invalid");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean privateHost = host.equals("localhost") || host.equals("127.0.0.1") || host.matches("[a-z0-9-]+");
        if (host.isBlank() || !(scheme.equals("https") || (scheme.equals("http") && privateHost))
                || uri.getUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalStateException(
                    "CAREER_SERVICE_URL must be HTTPS (HTTP only for localhost or a Docker service name)");
        }
    }
}
