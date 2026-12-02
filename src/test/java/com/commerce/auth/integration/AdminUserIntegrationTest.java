package com.commerce.auth.integration;

import com.commerce.auth.config.AdminBootstrap;
import com.commerce.auth.config.AdminProperties;
import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.User;
import com.commerce.auth.repository.RefreshTokenRepository;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.security.jwt.JwtService;
import com.commerce.auth.service.RefreshTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class AdminUserIntegrationTest {

    private static final String PASSWORD = "SecurePassword123!";
    private static final String REASON = "{\"reason\":\"  spam  \"}";

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres =
            new PostgreSQLContainer("postgres:16-alpine")
                    .withDatabaseName("careertrack_test")
                    .withUsername("test")
                    .withPassword("test");

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired RoleRepository roleRepository;
    @Autowired RefreshTokenRepository refreshTokenRepository;
    @Autowired RefreshTokenService refreshTokenService;
    @Autowired JwtService jwtService;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired JdbcTemplate jdbc;
    @Autowired ApplicationContext context;

    private User admin;
    private User user;

    @BeforeEach
    void setUp() {
        jdbc.update("DELETE FROM admin_audit_events");
        jdbc.execute("TRUNCATE users CASCADE");
        admin = create("boss", RoleName.ADMIN, AccountStatus.ACTIVE);
        user = create("jane_doe", RoleName.USER, AccountStatus.ACTIVE);
    }

    @Test
    void requiresAnAdministrator() throws Exception {
        mockMvc.perform(get("/api/admin/users")).andExpect(status().isUnauthorized());
        getAs(user, "/api/admin/users").andExpect(status().isForbidden());
        getAs(user, "/api/admin/audit").andExpect(status().isForbidden());
        postAs(user, "/api/admin/users/" + admin.getId() + "/suspend", REASON)
                .andExpect(status().isForbidden());
    }

    @Test
    void eachActionNeedsItsOwnPermission() throws Exception {
        for (String permission : new String[]{
                "ADMIN_USER_READ", "ADMIN_USER_UPDATE_STATUS", "ADMIN_SESSION_REVOKE", "ADMIN_AUDIT_READ"}) {
            jdbc.update("""
                    DELETE FROM role_permissions WHERE permission_id =
                        (SELECT id FROM permissions WHERE name = ?)""", permission);
            try {
                String path = "/api/admin/users/" + user.getId();
                ResultActions result = switch (permission) {
                    case "ADMIN_USER_READ" -> getAs(admin, path);
                    case "ADMIN_USER_UPDATE_STATUS" -> postAs(admin, path + "/suspend", REASON);
                    case "ADMIN_SESSION_REVOKE" -> postAs(admin, path + "/revoke-sessions", REASON);
                    default -> getAs(admin, "/api/admin/audit");
                };
                result.andExpect(status().isForbidden());
            } finally {
                jdbc.update("""
                        INSERT INTO role_permissions (role_id, permission_id)
                        SELECT r.id, p.id FROM roles r, permissions p
                        WHERE r.name = 'ADMIN' AND p.name = ?""", permission);
            }
        }
    }

    @Test
    void listsSearchesAndFiltersWithoutLeakingSecrets() throws Exception {
        create("janexdoe", RoleName.USER, AccountStatus.PENDING_VERIFICATION);

        getAs(admin, "/api/admin/users")
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.data.totalItems").value(3))
                .andExpect(content().string(not(containsString("password"))))
                .andExpect(content().string(not(containsString("tokenVersion"))));
        // "_" is a literal here, not a wildcard that would also match janexdoe.
        getAs(admin, "/api/admin/users?query=JANE_")
                .andExpect(jsonPath("$.data.totalItems").value(1))
                .andExpect(jsonPath("$.data.items[0].username").value("jane_doe"))
                .andExpect(jsonPath("$.data.items[0].role").value("USER"));
        getAs(admin, "/api/admin/users?status=PENDING_VERIFICATION")
                .andExpect(jsonPath("$.data.totalItems").value(1))
                .andExpect(jsonPath("$.data.items[0].emailVerified").value(false));
        getAs(admin, "/api/admin/users?size=2&page=1")
                .andExpect(jsonPath("$.data.items.length()").value(1))
                .andExpect(jsonPath("$.data.totalPages").value(2));
    }

    @Test
    void rejectsBadInput() throws Exception {
        getAs(admin, "/api/admin/users?size=101").andExpect(status().isBadRequest());
        getAs(admin, "/api/admin/users?page=-1").andExpect(status().isBadRequest());
        getAs(admin, "/api/admin/users?status=NOPE").andExpect(status().isBadRequest());
        getAs(admin, "/api/admin/users/not-a-uuid").andExpect(status().isBadRequest());
        getAs(admin, "/api/admin/users/" + UUID.randomUUID()).andExpect(status().isNotFound());
        String path = "/api/admin/users/" + user.getId() + "/suspend";
        postAs(admin, path, "{\"reason\":\"  \"}").andExpect(status().isBadRequest());
        postAs(admin, path, "{\"reason\":\"" + "x".repeat(501) + "\"}").andExpect(status().isBadRequest());
        assertEquals(AccountStatus.ACTIVE, reload(user).getAccountStatus());
    }

    @Test
    void suspendEndsEverySessionBlocksLoginAndIsRecorded() throws Exception {
        String oldToken = token(user);
        UUID session = UUID.randomUUID();
        String refresh = jwtService.generateRefreshToken(user, session);
        refreshTokenService.create(user, refresh, session, "test", "127.0.0.1");

        postAs(admin, "/api/admin/users/" + user.getId() + "/suspend", REASON)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("SUSPENDED"));

        assertFalse(reload(user).isAccountActive());
        assertTrue(refreshTokenRepository.findAllByUserAndRevokedFalse(user).isEmpty());
        assertEquals(1, jdbc.queryForObject(
                "SELECT COUNT(*) FROM token_revocations WHERE revocation_type = 'USER' AND user_id = ?",
                Integer.class, user.getId()));
        login(user).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + oldToken))
                .andExpect(status().isUnauthorized());

        getAs(admin, "/api/admin/audit?targetUserId=" + user.getId())
                .andExpect(jsonPath("$.data.totalItems").value(1))
                .andExpect(jsonPath("$.data.items[0].action").value("USER_SUSPENDED"))
                .andExpect(jsonPath("$.data.items[0].actorUsername").value("boss"))
                .andExpect(jsonPath("$.data.items[0].targetUsername").value("jane_doe"))
                .andExpect(jsonPath("$.data.items[0].reason").value("spam"));
    }

    @Test
    void reactivateRestoresLoginButNotOldTokens() throws Exception {
        String oldToken = token(user);
        String path = "/api/admin/users/" + user.getId();
        postAs(admin, path + "/suspend", REASON).andExpect(status().isOk());
        postAs(admin, path + "/suspend", REASON).andExpect(status().isConflict());

        postAs(admin, path + "/reactivate", REASON)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("ACTIVE"));

        login(user).andExpect(status().isOk());
        mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + oldToken))
                .andExpect(status().isUnauthorized());
        assertEquals(2, auditCount());
    }

    @Test
    void cannotSkipEmailVerification() throws Exception {
        User pending = create("pending", RoleName.USER, AccountStatus.PENDING_VERIFICATION);
        String path = "/api/admin/users/" + pending.getId();
        postAs(admin, path + "/reactivate", REASON).andExpect(status().isConflict());
        postAs(admin, path + "/suspend", REASON).andExpect(status().isConflict());

        jdbc.update("UPDATE users SET account_status = 'SUSPENDED' WHERE id = ?", pending.getId());
        postAs(admin, path + "/reactivate", REASON).andExpect(status().isConflict());
        assertEquals(0, auditCount());
    }

    @Test
    void cannotChangeSelfOrAnotherAdministrator() throws Exception {
        User other = create("boss2", RoleName.ADMIN, AccountStatus.ACTIVE);
        for (User target : new User[]{admin, other}) {
            String path = "/api/admin/users/" + target.getId();
            postAs(admin, path + "/suspend", REASON).andExpect(status().isConflict());
            postAs(admin, path + "/revoke-sessions", REASON).andExpect(status().isConflict());
            assertTrue(reload(target).isAccountActive());
        }
        assertEquals(0, auditCount());
    }

    @Test
    void revokeSessionsKeepsAccountActiveAndReasonIsOptional() throws Exception {
        String oldToken = token(user);
        mockMvc.perform(post("/api/admin/users/" + user.getId() + "/revoke-sessions")
                        .header("Authorization", "Bearer " + token(admin)))
                .andExpect(status().isOk());

        assertTrue(reload(user).isAccountActive());
        mockMvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + oldToken))
                .andExpect(status().isUnauthorized());
        login(user).andExpect(status().isOk());
        assertEquals(1, auditCount());
    }

    @Test
    void nothingChangesWhenTheAuditEventCannotBeSaved() {
        jdbc.execute("ALTER TABLE admin_audit_events ADD CONSTRAINT test_block CHECK (reason <> 'spam')");
        try {
            assertThrows(Exception.class, () ->
                    postAs(admin, "/api/admin/users/" + user.getId() + "/suspend", REASON));
            assertTrue(reload(user).isAccountActive());
            assertEquals(0, reload(user).getTokenVersion());
        } finally {
            jdbc.execute("ALTER TABLE admin_audit_events DROP CONSTRAINT test_block");
        }
    }

    @Test
    void bootstrapIsOffByDefault() {
        assertTrue(context.getBeansOfType(AdminBootstrap.class).isEmpty());
    }

    @Test
    void bootstrapCreatesOneAdministratorOnly() throws Exception {
        jdbc.execute("TRUNCATE users CASCADE");
        bootstrap("root", "Root@Example.com", "a-long-admin-password");
        User created = userRepository.findByEmail("root@example.com").orElseThrow();
        assertTrue(created.isAccountActive());
        assertTrue(passwordEncoder.matches("a-long-admin-password", created.getPassword()));

        bootstrap("root2", "root2@example.com", "a-long-admin-password");
        assertEquals(1, userRepository.count());
    }

    @Test
    void bootstrapNeverPromotesOrAcceptsWeakInput() {
        jdbc.execute("TRUNCATE users CASCADE");
        User existing = create("jane", RoleName.USER, AccountStatus.ACTIVE);
        bootstrap("root", existing.getEmail(), "a-long-admin-password");
        bootstrap("jane", "root@example.com", "a-long-admin-password");
        bootstrap("root", "root@example.com", "too-short");
        bootstrap("root", "root@example.com", "x".repeat(73));
        bootstrap("", "root@example.com", "a-long-admin-password");
        assertEquals(1, userRepository.count());
        assertFalse(userRepository.existsByRoles_Name(RoleName.ADMIN));
    }

    private void bootstrap(String username, String email, String password) {
        AdminProperties properties = new AdminProperties();
        properties.setUsername(username);
        properties.setEmail(email);
        properties.setPassword(password);
        new AdminBootstrap(properties, userRepository, roleRepository, passwordEncoder).run(null);
    }

    private User create(String username, RoleName role, AccountStatus status) {
        boolean verified = status != AccountStatus.PENDING_VERIFICATION;
        User created = User.builder()
                .username(username)
                .email(username + "@example.com")
                .password(passwordEncoder.encode(PASSWORD))
                .enabled(status == AccountStatus.ACTIVE)
                .emailVerified(verified)
                .accountStatus(status)
                .build();
        created.getRoles().add(roleRepository.findByName(role).orElseThrow());
        return userRepository.saveAndFlush(created);
    }

    private User reload(User target) {
        return userRepository.findById(target.getId()).orElseThrow();
    }

    private int auditCount() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM admin_audit_events", Integer.class);
    }

    private String token(User owner) {
        return jwtService.generateAccessToken(owner, UUID.randomUUID());
    }

    private ResultActions getAs(User actor, String path) throws Exception {
        return mockMvc.perform(get(path).header("Authorization", "Bearer " + token(actor)));
    }

    private ResultActions postAs(User actor, String path, String body) throws Exception {
        return mockMvc.perform(post(path).header("Authorization", "Bearer " + token(actor))
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private ResultActions login(User target) throws Exception {
        return mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + target.getEmail() + "\",\"password\":\"" + PASSWORD + "\"}"));
    }
}
