package com.commerce.auth.integration;

import com.commerce.auth.career.CareerDataClient;
import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.User;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.service.AccountService;
import com.commerce.auth.service.EmailVerificationService;
import com.jayway.jsonpath.JsonPath;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class AccountDeletionIntegrationTest {

    private static final String PASSWORD = "Password123!";

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("careertrack_test").withUsername("test").withPassword("test");

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired RoleRepository roleRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired EmailVerificationService emailVerificationService;
    @Autowired JdbcTemplate jdbc;

    @MockitoBean CareerDataClient careerDataClient;

    private UUID janeId;

    @BeforeEach
    void setUp() {
        jdbc.execute("TRUNCATE users, login_attempts, refresh_tokens, token_revocations, "
                + "admin_audit_events, email_verification_tokens CASCADE");
        janeId = createUser("jane", RoleName.USER);
        createUser("rudi", RoleName.USER);
    }

    @Test
    void exportShowsWhatAuthKeepsButNoSecrets() throws Exception {
        String access = accessToken("jane@example.com");

        String body = mockMvc.perform(get("/api/auth/account/export").header("Authorization", "Bearer " + access))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value("jane"))
                .andExpect(jsonPath("$.data.email").value("jane@example.com"))
                .andExpect(jsonPath("$.data.roles[0]").value("USER"))
                .andExpect(jsonPath("$.data.termsVersion").value("2026-12-05"))
                .andExpect(jsonPath("$.data.activeSessions.length()").value(1))
                .andReturn().getResponse().getContentAsString();

        assertFalse(body.contains("password"));
        assertFalse(body.toLowerCase().contains("token"));
        assertFalse(body.contains(access));
    }

    @Test
    void deletesTheAccountAndEverythingAuthKeepsAboutIt() throws Exception {
        String access = accessToken("jane@example.com");
        emailVerificationService.createVerificationToken(userRepository.findById(janeId).orElseThrow());
        jdbc.update("""
                INSERT INTO admin_audit_events (id, actor_user_id, actor_username, action, target_user_id,
                    target_username, reason, created_at)
                VALUES (gen_random_uuid(), gen_random_uuid(), 'admin', 'USER_SUSPENDED', ?, 'jane', null, now())""",
                janeId);

        delete(access, PASSWORD).andExpect(status().isOk()).andExpect(jsonPath("$.message").value("Account deleted"));

        verify(careerDataClient).deleteAllData(access);
        assertTrue(userRepository.findById(janeId).isEmpty());
        assertEquals(0, count("refresh_tokens WHERE user_id = '" + janeId + "'"));
        assertEquals(0, count("email_verification_tokens WHERE user_id = '" + janeId + "'"));
        assertEquals(0, count("user_roles WHERE user_id = '" + janeId + "'"));
        // The revocation stays, so the gateway refuses Jane's old tokens until they expire.
        assertEquals(1, count("token_revocations WHERE user_id = '" + janeId + "' AND revocation_type = 'USER'"));
        // Admin history keeps the event but not the name.
        assertEquals("[deleted user]", jdbc.queryForObject(
                "SELECT target_username FROM admin_audit_events WHERE target_user_id = ?", String.class, janeId));

        // The old token no longer works, and neither does signing in.
        mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + access))
                .andExpect(status().isUnauthorized());
        login("jane@example.com").andExpect(status().isUnauthorized());
        // Other users are untouched.
        login("rudi@example.com").andExpect(status().isOk());
    }

    @Test
    void aWrongPasswordDeletesNothing() throws Exception {
        String access = accessToken("jane@example.com");

        delete(access, "Wrong123!").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(AccountService.WRONG_PASSWORD));

        verifyNoInteractions(careerDataClient);
        assertTrue(userRepository.findById(janeId).isPresent());
    }

    @Test
    void tooManyWrongPasswordsAreBlocked() throws Exception {
        String access = accessToken("jane@example.com");
        for (int i = 0; i < 10; i++) {
            delete(access, "Wrong123!").andExpect(status().isBadRequest());
        }
        delete(access, PASSWORD).andExpect(status().isTooManyRequests());
        verifyNoInteractions(careerDataClient);
    }

    @Test
    void ifCareerFailsTheAccountIsKept() throws Exception {
        String access = accessToken("jane@example.com");
        doThrow(new IllegalStateException("http://career:8083 said no"))
                .when(careerDataClient).deleteAllData(anyString());

        delete(access, PASSWORD).andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(AccountService.CAREER_FAILED));

        assertTrue(userRepository.findById(janeId).isPresent());
        assertEquals(0, count("token_revocations"));
        login("jane@example.com").andExpect(status().isOk());
    }

    @Test
    void adminAccountsAreRefused() throws Exception {
        createUser("boss", RoleName.ADMIN);
        String access = accessToken("boss@example.com");

        delete(access, PASSWORD).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(AccountService.ADMIN_REFUSED));
        verifyNoInteractions(careerDataClient);
    }

    @Test
    void needsSignInAndAPassword() throws Exception {
        mockMvc.perform(post("/api/auth/account/delete").contentType(MediaType.APPLICATION_JSON)
                .content("{\"password\":\"" + PASSWORD + "\"}")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/account/export")).andExpect(status().isUnauthorized());

        String access = accessToken("jane@example.com");
        delete(access, "").andExpect(status().isBadRequest());
        verifyNoInteractions(careerDataClient);
    }

    private UUID createUser(String name, RoleName role) {
        User user = User.builder().username(name).email(name + "@example.com")
                .password(passwordEncoder.encode(PASSWORD)).tokenVersion(0)
                .enabled(true).emailVerified(true).accountStatus(AccountStatus.ACTIVE)
                .termsVersion("2026-12-05").termsAcceptedAt(java.time.LocalDateTime.now()).build();
        user.getRoles().add(roleRepository.findByName(role).orElseThrow());
        return userRepository.saveAndFlush(user).getId();
    }

    private int count(String fromWhere) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + fromWhere, Integer.class);
    }

    private ResultActions login(String email) throws Exception {
        return mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"" + PASSWORD + "\"}"));
    }

    private String accessToken(String email) throws Exception {
        String body = login(email).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.data.accessToken");
    }

    private ResultActions delete(String access, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/account/delete")
                .header("Authorization", "Bearer " + access)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"password\":\"" + password + "\"}"));
    }
}
