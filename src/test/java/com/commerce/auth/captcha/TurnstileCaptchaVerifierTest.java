package com.commerce.auth.captcha;

import com.commerce.auth.exception.BadRequestException;
import com.commerce.auth.exception.ServiceUnavailableException;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class TurnstileCaptchaVerifierTest {

    private HttpServer server;
    private final AtomicReference<String> requestBody = new AtomicReference<>();
    private final AtomicInteger calls = new AtomicInteger();
    private int status;
    private String answer;

    @BeforeEach
    void setUp() throws IOException {
        status = 200;
        answer = "{\"success\":true,\"hostname\":\"careertrack.dev\",\"action\":\"register\"}";
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/siteverify", exchange -> {
            calls.incrementAndGet();
            requestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    private TurnstileCaptchaVerifier verifier(String secret, String hostname) {
        return new TurnstileCaptchaVerifier(RestClient.builder(), secret, hostname,
                "http://127.0.0.1:" + server.getAddress().getPort() + "/siteverify");
    }

    @Test
    void acceptsAValidTokenAndSendsTheSecret() {
        verifier("test-secret", "careertrack.dev").verify("good-token");
        assertTrue(requestBody.get().contains("secret=test-secret"));
        assertTrue(requestBody.get().contains("response=good-token"));
    }

    @Test
    void isOffWithoutASecret() {
        TurnstileCaptchaVerifier off = verifier("", "");
        assertFalse(off.enabled());
        off.verify(null);
        assertEquals(0, calls.get());
    }

    @Test
    void refusesAMissingTokenWithoutAskingCloudflare() {
        assertThrows(BadRequestException.class, () -> verifier("s", "").verify(" "));
        assertThrows(BadRequestException.class, () -> verifier("s", "").verify("x".repeat(2049)));
        assertEquals(0, calls.get());
    }

    @Test
    void refusesATokenCloudflareRejects() {
        answer = "{\"success\":false,\"error-codes\":[\"timeout-or-duplicate\"]}";
        BadRequestException ex = assertThrows(BadRequestException.class, () -> verifier("s", "").verify("used"));
        assertEquals(TurnstileCaptchaVerifier.MISSING_OR_REJECTED, ex.getMessage());
    }

    @Test
    void refusesATokenFromAnotherFormOrSite() {
        answer = "{\"success\":true,\"hostname\":\"careertrack.dev\",\"action\":\"login\"}";
        assertThrows(BadRequestException.class, () -> verifier("s", "").verify("t"));

        answer = "{\"success\":true,\"hostname\":\"evil.example\",\"action\":\"register\"}";
        assertThrows(BadRequestException.class, () -> verifier("s", "careertrack.dev").verify("t"));
    }

    @Test
    void failsClosedWhenCloudflareCannotAnswer() {
        status = 500;
        assertThrows(ServiceUnavailableException.class, () -> verifier("s", "").verify("t"));

        server.stop(0);
        assertThrows(ServiceUnavailableException.class, () -> verifier("s", "").verify("t"));
    }
}
