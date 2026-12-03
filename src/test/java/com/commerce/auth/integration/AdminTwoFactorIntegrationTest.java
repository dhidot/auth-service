package com.commerce.auth.integration;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.User;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.security.jwt.JwtService;
import com.commerce.auth.service.AdminTwoFactorService;
import com.commerce.auth.utils.Totp;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.io.ByteArrayOutputStream;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "app.admin.two-factor.required=true",
        "app.admin.two-factor.key=MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class AdminTwoFactorIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("careertrack_test").withUsername("test").withPassword("test");

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired RoleRepository roleRepository;
    @Autowired JwtService jwtService;
    @Autowired JdbcTemplate jdbc;
    @Autowired JdbcClient jdbcClient;

    private User admin;
    private UUID session;

    @BeforeEach
    void setUp() {
        jdbc.execute("TRUNCATE users CASCADE");
        admin = create("boss", RoleName.ADMIN);
        session = UUID.randomUUID();
    }

    @Test
    void passwordAloneDoesNotOpenTheAdminApi() throws Exception {
        for (String path : List.of("/api/admin/users", "/api/admin/audit")) {
            call(get(path), admin, session).andExpect(status().isForbidden());
        }
        call(post("/api/admin/users/" + UUID.randomUUID() + "/suspend").contentType(MediaType.APPLICATION_JSON)
                .content("{\"reason\":\"x\"}"), admin, session).andExpect(status().isForbidden());
        call(get("/api/admin/2fa"), admin, session).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.required").value(true))
                .andExpect(jsonPath("$.data.enrolled").value(false))
                .andExpect(jsonPath("$.data.verified").value(false));
    }

    @Test
    void onlyAdministratorsReachTheSecondStep() throws Exception {
        mockMvc.perform(get("/api/admin/2fa")).andExpect(status().isUnauthorized());
        User user = create("jane", RoleName.USER);
        call(get("/api/admin/2fa"), user, session).andExpect(status().isForbidden());
        call(post("/api/admin/2fa/setup"), user, session).andExpect(status().isForbidden());
    }

    @Test
    void enrollingOpensThisSessionOnly() throws Exception {
        byte[] secret = startSetup();
        assertEquals(8, enroll(secret).size());
        call(get("/api/admin/users"), admin, session).andExpect(status().isOk());
        UUID other = UUID.randomUUID();
        call(get("/api/admin/users"), admin, other).andExpect(status().isForbidden());

        // The code used to enroll cannot be used again, the next one can.
        send("verify", code(secret, 0), other).andExpect(status().isBadRequest());
        send("verify", code(secret, 1), other).andExpect(status().isOk());
        call(get("/api/admin/users"), admin, other).andExpect(status().isOk());
    }

    @Test
    void aConfirmedDeviceCannotBeReplaced() throws Exception {
        byte[] secret = startSetup();
        enroll(secret);
        UUID attacker = UUID.randomUUID();
        call(post("/api/admin/2fa/setup"), admin, attacker).andExpect(status().isConflict());
        send("confirm", code(secret, 1), attacker).andExpect(status().isConflict());
    }

    @Test
    void verifyNeedsAnEnrolledDevice() throws Exception {
        send("verify", "123456", session).andExpect(status().isConflict());
        send("confirm", "123456", session).andExpect(status().isConflict());
        byte[] secret = startSetup();
        send("verify", code(secret, 0), session).andExpect(status().isConflict());
        call(get("/api/admin/users"), admin, session).andExpect(status().isForbidden());
    }

    @Test
    void recoveryCodesWorkOnce() throws Exception {
        String recovery = enroll(startSetup()).getFirst();
        UUID other = UUID.randomUUID();
        send("verify", recovery.toLowerCase(), other).andExpect(status().isOk());
        send("verify", recovery, UUID.randomUUID()).andExpect(status().isBadRequest());
        assertEquals(0, jdbc.queryForObject(
                "SELECT COUNT(*) FROM admin_recovery_codes WHERE code_hash = ?", Integer.class, recovery));
    }

    @Test
    void fiveWrongCodesLockEvenTheRightCode() throws Exception {
        byte[] secret = startSetup();
        enroll(secret);
        UUID other = UUID.randomUUID();
        for (int i = 0; i < 4; i++) {
            send("verify", "nope", other).andExpect(status().isBadRequest());
        }
        send("verify", "nope", other).andExpect(status().isTooManyRequests());
        send("verify", code(secret, 1), other).andExpect(status().isTooManyRequests());

        jdbc.update("UPDATE admin_two_factor SET locked_until = now() - interval '1 second'");
        send("verify", code(secret, 1), other).andExpect(status().isOk());
    }

    @Test
    void theSecondStepExpiresAfterTwelveHours() throws Exception {
        enroll(startSetup());
        jdbc.update("UPDATE admin_verified_sessions SET verified_at = now() - interval '13 hours'");
        call(get("/api/admin/users"), admin, session).andExpect(status().isForbidden());
    }

    @Test
    void aSessionOfAnotherAdminDoesNotCount() throws Exception {
        enroll(startSetup());
        User second = create("boss2", RoleName.ADMIN);
        call(get("/api/admin/users"), second, session).andExpect(status().isForbidden());
    }

    @Test
    void secretIsStoredEncrypted() throws Exception {
        byte[] secret = startSetup();
        String stored = jdbc.queryForObject("SELECT secret_encrypted FROM admin_two_factor", String.class);
        assertFalse(stored.contains(Totp.base32(secret)));
    }

    @Test
    void rejectsBadConfiguration() {
        assertThrows(IllegalStateException.class, () -> service(true, ""));
        assertThrows(IllegalStateException.class, () -> service(false, "c2hvcnQ="));
        assertTrue(service(false, "").isAllowed(admin.getId(), null));
    }

    @Test
    void emptyCodeIsRejected() throws Exception {
        send("verify", "", session).andExpect(status().isBadRequest());
        send("verify", "1".repeat(41), session).andExpect(status().isBadRequest());
    }

    private AdminTwoFactorService service(boolean required, String key) {
        return new AdminTwoFactorService(jdbcClient, Clock.systemUTC(), required, key);
    }

    private byte[] startSetup() throws Exception {
        String body = call(post("/api/admin/2fa/setup"), admin, session).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse().getContentAsString();
        String uri = JsonPath.read(body, "$.data.uri");
        assertTrue(uri.startsWith("otpauth://totp/CareerTrack%20Admin%3Aboss%40example.com?secret="), uri);
        return decode(JsonPath.read(body, "$.data.secret"));
    }

    private List<String> enroll(byte[] secret) throws Exception {
        return JsonPath.read(send("confirm", code(secret, 0), session).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.data");
    }

    private static String code(byte[] secret, int offset) {
        return Totp.code(secret, Totp.step(Instant.now()) + offset);
    }

    private static byte[] decode(String base32) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : base32.toCharArray()) {
            buffer = ((buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c)) & 0xfff;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.write(buffer >> bits);
            }
        }
        return out.toByteArray();
    }

    private User create(String username, RoleName role) {
        User user = User.builder().username(username).email(username + "@example.com").password("x")
                .enabled(true).emailVerified(true).accountStatus(AccountStatus.ACTIVE).build();
        user.getRoles().add(roleRepository.findByName(role).orElseThrow());
        return userRepository.saveAndFlush(user);
    }

    private ResultActions send(String path, String code, UUID sid) throws Exception {
        return call(post("/api/admin/2fa/" + path).contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"" + code + "\"}"), admin, sid);
    }

    private ResultActions call(
            org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder request, User user, UUID sid
    ) throws Exception {
        return mockMvc.perform(request.header("Authorization",
                "Bearer " + jwtService.generateAccessToken(user, sid)));
    }
}
