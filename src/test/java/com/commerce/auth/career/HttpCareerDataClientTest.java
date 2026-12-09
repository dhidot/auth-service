package com.commerce.auth.career;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class HttpCareerDataClientTest {

    private HttpServer server;
    private final AtomicReference<String> method = new AtomicReference<>();
    private final AtomicReference<String> authorization = new AtomicReference<>();
    private int responseStatus;

    @BeforeEach
    void setUp() throws Exception {
        responseStatus = 200;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/career/account", exchange -> {
            method.set(exchange.getRequestMethod());
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            exchange.sendResponseHeaders(responseStatus, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    private HttpCareerDataClient client() {
        return new HttpCareerDataClient(RestClient.builder(), "http://127.0.0.1:" + server.getAddress().getPort());
    }

    @Test
    void sendsDeleteWithTheUsersOwnToken() {
        client().deleteAllData("header.payload.signature");
        assertEquals("DELETE", method.get());
        assertEquals("Bearer header.payload.signature", authorization.get());
    }

    @Test
    void anErrorFromCareerIsPassedOn() {
        responseStatus = 503;
        assertThrows(RestClientResponseException.class, () -> client().deleteAllData("a.b.c"));
    }

    @Test
    void refusesPublicHttpUrls() {
        assertThrows(IllegalStateException.class,
                () -> new HttpCareerDataClient(RestClient.builder(), "http://career.example.com"));
        assertDoesNotThrow(() -> new HttpCareerDataClient(RestClient.builder(), "http://career:8083"));
    }
}
