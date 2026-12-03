package com.commerce.auth.integration;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.User;
import com.commerce.auth.exception.TooManyRequestsException;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.service.LoginAttemptService;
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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class LoginAttemptIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("careertrack_test").withUsername("test").withPassword("test");

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired RoleRepository roleRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired LoginAttemptService service;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void setUp() {
        jdbc.execute("TRUNCATE users, login_attempts CASCADE");
        for (String name : List.of("jane", "rudi")) {
            User user = User.builder().username(name).email(name + "@example.com")
                    .password(passwordEncoder.encode("Password123!"))
                    .enabled(true).emailVerified(true).accountStatus(AccountStatus.ACTIVE).build();
            user.getRoles().add(roleRepository.findByName(RoleName.USER).orElseThrow());
            userRepository.saveAndFlush(user);
        }
    }

    @Test
    void tenWrongPasswordsBlockEvenTheRightOne() throws Exception {
        for (int i = 0; i < 10; i++) {
            login(i % 2 == 0 ? "jane@example.com" : "JANE@example.com", "wrong").andExpect(status().isUnauthorized());
        }
        login("jane@example.com", "Password123!").andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.code").value("429"));
        login("rudi@example.com", "Password123!").andExpect(status().isOk());
    }

    @Test
    void theBlockEndsAndIsNotExtendedByMoreGuesses() throws Exception {
        for (int i = 0; i < 12; i++) {
            login("jane@example.com", "wrong");
        }
        jdbc.update("UPDATE login_attempts SET window_start = now() - interval '14 minutes'");
        login("jane@example.com", "wrong").andExpect(status().isTooManyRequests());
        jdbc.update("UPDATE login_attempts SET window_start = window_start - interval '2 minutes'");
        login("jane@example.com", "Password123!").andExpect(status().isOk());
    }

    @Test
    void aSuccessfulLoginStartsOver() throws Exception {
        for (int round = 0; round < 2; round++) {
            for (int i = 0; i < 9; i++) {
                login("jane@example.com", "wrong").andExpect(status().isUnauthorized());
            }
            login("jane@example.com", "Password123!").andExpect(status().isOk());
        }
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM login_attempts", Integer.class));
    }

    @Test
    void unknownAccountsAnswerTheSame() throws Exception {
        for (int i = 0; i < 10; i++) {
            login("nobody@example.com", "wrong").andExpect(status().isUnauthorized());
        }
        login("nobody@example.com", "wrong").andExpect(status().isTooManyRequests());
    }

    @Test
    void parallelGuessesCannotPassTheLimit() throws Exception {
        List<Future<Boolean>> results = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(8)) {
            for (int i = 0; i < 40; i++) {
                results.add(pool.submit(() -> {
                    try {
                        service.register("jane@example.com");
                        return true;
                    } catch (TooManyRequestsException e) {
                        return false;
                    }
                }));
            }
        }
        int allowed = 0;
        for (Future<Boolean> result : results) {
            allowed += result.get() ? 1 : 0;
        }
        assertEquals(10, allowed);
    }

    @Test
    void purgeRemovesOnlyOldEntries() {
        service.register("old@example.com");
        jdbc.update("UPDATE login_attempts SET window_start = now() - interval '16 minutes'");
        service.register("new@example.com");
        service.purgeExpired();
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM login_attempts", Integer.class));
    }

    private ResultActions login(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"));
    }
}
