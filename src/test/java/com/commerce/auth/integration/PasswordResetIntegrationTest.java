package com.commerce.auth.integration;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.User;
import com.commerce.auth.notification.PasswordResetRequested;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.service.PasswordResetService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
@RecordApplicationEvents
class PasswordResetIntegrationTest {

    private static final String OLD_PASSWORD = "Password123!";
    private static final String NEW_PASSWORD = "Brightmoon2026";
    private static final String SENT =
            "If an account exists for this email, we sent a link to reset the password.";

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("careertrack_test").withUsername("test").withPassword("test");

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired RoleRepository roleRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired PasswordResetService service;
    @Autowired JdbcTemplate jdbc;
    @Autowired ApplicationEvents events;

    @BeforeEach
    void setUp() {
        jdbc.execute("TRUNCATE users, password_reset_tokens, password_reset_requests, login_attempts, "
                + "refresh_tokens, token_revocations CASCADE");
        createUser("jane", AccountStatus.ACTIVE, true);
        createUser("pending", AccountStatus.PENDING_VERIFICATION, false);
    }

    @Test
    void fullFlowChangesPasswordAndLogsOutEverywhere() throws Exception {
        String refreshToken = loginTokens("jane@example.com", OLD_PASSWORD);

        forgot("Jane@Example.com").andExpect(status().isOk()).andExpect(jsonPath("$.message").value(SENT));
        String token = lastToken();

        reset(token, NEW_PASSWORD).andExpect(status().isOk());

        login("jane@example.com", OLD_PASSWORD).andExpect(status().isUnauthorized());
        login("jane@example.com", NEW_PASSWORD).andExpect(status().isOk());
        // The session that was open before the reset is gone.
        mockMvc.perform(post("/api/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
        assertEquals(0, count("password_reset_tokens"));
    }

    @Test
    void aLinkWorksOnlyOnce() throws Exception {
        forgot("jane@example.com");
        String token = lastToken();
        reset(token, NEW_PASSWORD).andExpect(status().isOk());
        reset(token, "Anotherpass2026").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(PasswordResetService.INVALID_LINK));
    }

    @Test
    void aNewerLinkReplacesTheOlderOne() throws Exception {
        forgot("jane@example.com");
        String first = lastToken();
        forgot("jane@example.com");
        String second = lastToken();
        reset(first, NEW_PASSWORD).andExpect(status().isBadRequest());
        reset(second, NEW_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void anExpiredLinkIsRefused() throws Exception {
        forgot("jane@example.com");
        jdbc.update("UPDATE password_reset_tokens SET expires_at = now() - interval '1 second'");
        reset(lastToken(), NEW_PASSWORD).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(PasswordResetService.INVALID_LINK));
    }

    @Test
    void unknownBadOrMalformedTokensAreRefused() throws Exception {
        reset("A".repeat(43), NEW_PASSWORD).andExpect(status().isBadRequest());
        reset("short", NEW_PASSWORD).andExpect(status().isBadRequest());
    }

    @Test
    void aRejectedPasswordKeepsTheLinkUsable() throws Exception {
        forgot("jane@example.com");
        String token = lastToken();
        reset(token, "Password1").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("This password is too common. Please choose a different one."));
        reset(token, "weak").andExpect(status().isBadRequest());
        reset(token, NEW_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void unknownAndUnverifiedEmailsGetTheSameAnswerButNoEmail() throws Exception {
        forgot("nobody@example.com").andExpect(status().isOk()).andExpect(jsonPath("$.message").value(SENT));
        forgot("pending@example.com").andExpect(status().isOk()).andExpect(jsonPath("$.message").value(SENT));
        assertEquals(0, events.stream(PasswordResetRequested.class).count());
        assertEquals(0, count("password_reset_tokens"));
    }

    @Test
    void afterThreeRequestsInAnHourMoreAreIgnoredQuietly() throws Exception {
        for (int i = 0; i < 5; i++) {
            forgot("jane@example.com").andExpect(status().isOk()).andExpect(jsonPath("$.message").value(SENT));
        }
        assertEquals(3, events.stream(PasswordResetRequested.class).count());

        jdbc.update("UPDATE password_reset_requests SET window_start = now() - interval '61 minutes'");
        forgot("jane@example.com");
        assertEquals(4, events.stream(PasswordResetRequested.class).count());
    }

    @Test
    void aSuspendedAccountCannotUseAnOldLink() throws Exception {
        forgot("jane@example.com");
        String token = lastToken();
        jdbc.update("UPDATE users SET account_status = 'SUSPENDED' WHERE username = 'jane'");
        reset(token, NEW_PASSWORD).andExpect(status().isBadRequest());
    }

    @Test
    void resetUnlocksALockedLogin() throws Exception {
        for (int i = 0; i < 11; i++) {
            login("jane@example.com", "wrong");
        }
        login("jane@example.com", OLD_PASSWORD).andExpect(status().isTooManyRequests());
        forgot("jane@example.com");
        reset(lastToken(), NEW_PASSWORD).andExpect(status().isOk());
        login("jane@example.com", NEW_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void theSameLinkSentTwiceAtOnceWorksOnlyOnce() throws Exception {
        forgot("jane@example.com");
        String token = lastToken();
        Callable<Boolean> attempt = () -> {
            try {
                service.resetPassword(token, NEW_PASSWORD);
                return true;
            } catch (RuntimeException e) {
                return false;
            }
        };
        int succeeded = 0;
        try (var pool = Executors.newFixedThreadPool(4)) {
            for (Future<Boolean> result : pool.invokeAll(List.of(attempt, attempt, attempt, attempt))) {
                succeeded += result.get() ? 1 : 0;
            }
        }
        assertEquals(1, succeeded);
    }

    @Test
    void onlyTheHashIsStoredAndOldEntriesArePurged() throws Exception {
        forgot("jane@example.com");
        String token = lastToken();
        assertEquals(0, jdbc.queryForObject(
                "SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash = ?", Integer.class, token));

        jdbc.update("UPDATE password_reset_tokens SET expires_at = now() - interval '1 second'");
        jdbc.update("UPDATE password_reset_requests SET window_start = now() - interval '61 minutes'");
        service.purgeExpired();
        assertEquals(0, count("password_reset_tokens"));
        assertEquals(0, count("password_reset_requests"));
    }

    private void createUser(String name, AccountStatus status, boolean verified) {
        User user = User.builder().username(name).email(name + "@example.com")
                .password(passwordEncoder.encode(OLD_PASSWORD)).tokenVersion(0)
                .enabled(verified).emailVerified(verified).accountStatus(status).build();
        user.getRoles().add(roleRepository.findByName(RoleName.USER).orElseThrow());
        userRepository.saveAndFlush(user);
    }

    private String lastToken() {
        List<PasswordResetRequested> sent = events.stream(PasswordResetRequested.class).toList();
        assertFalse(sent.isEmpty(), "no reset email was requested");
        return sent.getLast().rawToken();
    }

    private int count(String table) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + table, Integer.class);
    }

    private ResultActions forgot(String email) throws Exception {
        return mockMvc.perform(post("/api/auth/forgot-password").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\"}"));
    }

    private ResultActions reset(String token, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/reset-password").contentType(MediaType.APPLICATION_JSON)
                .content("{\"token\":\"" + token + "\",\"newPassword\":\"" + password + "\"}"));
    }

    private ResultActions login(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"));
    }

    private String loginTokens(String email, String password) throws Exception {
        String body = login(email, password).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return com.jayway.jsonpath.JsonPath.read(body, "$.data.refreshToken");
    }

}
