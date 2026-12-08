package com.commerce.auth.notification;

import com.commerce.auth.utils.VerificationTokenUtils;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class HttpPasswordResetNotificationClientTest {

    private static final String API_KEY = "test-only-internal-api-key-32-character-minimum";
    private HttpServer server;
    private final AtomicReference<String> receivedBody = new AtomicReference<>();
    private final AtomicReference<String> receivedKey = new AtomicReference<>();
    private int responseStatus;

    @BeforeEach
    void setUp() throws Exception {
        responseStatus = 204;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/notifications/password-reset", exchange -> {
            receivedKey.set(exchange.getRequestHeaders().getFirst("X-Internal-Api-Key"));
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(responseStatus, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    private HttpPasswordResetNotificationClient client() {
        return new HttpPasswordResetNotificationClient(
                RestClient.builder(),
                "http://127.0.0.1:" + server.getAddress().getPort(),
                API_KEY,
                "http://localhost:3000/reset-password");
    }

    @Test
    void sendsAuthenticatedRequestWithTokenAfterHash() {
        String rawToken = VerificationTokenUtils.generateToken();
        client().send("user@example.test", "Career User", rawToken, 30);
        assertEquals(API_KEY, receivedKey.get());
        assertTrue(receivedBody.get().contains("user@example.test"));
        assertTrue(receivedBody.get().contains("\"resetUrl\":\"http://localhost:3000/reset-password#token=" + rawToken + "\""));
        assertTrue(receivedBody.get().contains("\"expiresInMinutes\":30"));
    }

    @Test
    void rejectsMalformedTokenWithoutCalling() {
        assertThrows(IllegalArgumentException.class,
                () -> client().send("user@example.test", "Career User", "not-a-token", 30));
        assertNull(receivedBody.get());
    }

    @Test
    void passesHttpErrorsToTheListener() {
        responseStatus = 503;
        assertThrows(RestClientResponseException.class,
                () -> client().send("user@example.test", "Career User", VerificationTokenUtils.generateToken(), 30));
    }

    @Test
    void refusesWeakKeyOrPublicHttpPageAtStartup() {
        assertThrows(IllegalStateException.class, () -> new HttpPasswordResetNotificationClient(
                RestClient.builder(), "http://localhost:8082", "short", "http://localhost:3000/reset-password"));
        assertThrows(IllegalStateException.class, () -> new HttpPasswordResetNotificationClient(
                RestClient.builder(), "http://localhost:8082", API_KEY, "http://example.com/reset-password"));
    }

    @Test
    void payloadAndEventNeverPrintTheToken() {
        assertFalse(new PasswordResetEmailPayload("a@b.c", "A", "https://x/#token=secret", 30)
                .toString().contains("secret"));
        assertFalse(new PasswordResetRequested(java.util.UUID.randomUUID(), "a@b.c", "A", "secret")
                .toString().contains("secret"));
    }
}
