package com.commerce.auth.config;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.entity.Role;
import com.commerce.auth.entity.User;
import com.commerce.auth.repository.RoleRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.utils.EmailNormalizer;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;

/**
 * Creates the first administrator, once. Off unless
 * ADMIN_BOOTSTRAP_ENABLED=true, so a deploy never creates one by accident.
 *
 * <p>Bad input is logged and skipped instead of stopping the service:
 * users must still be able to sign in. An existing account is never
 * promoted or changed.
 */
@Component
@ConditionalOnProperty(name = "app.admin.bootstrap-enabled", havingValue = "true")
@RequiredArgsConstructor
public class AdminBootstrap implements ApplicationRunner {

    static final int MIN_PASSWORD_LENGTH = 16;
    /** BCrypt only uses the first 72 bytes. */
    static final int MAX_PASSWORD_LENGTH = 72;

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrap.class);

    private final AdminProperties properties;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (userRepository.existsByRoles_Name(RoleName.ADMIN)) {
            log.info("Admin bootstrap skipped: an administrator already exists");
            return;
        }
        if (isBlank(properties.getUsername()) || isBlank(properties.getEmail())) {
            log.error("Admin bootstrap skipped: ADMIN_USERNAME and ADMIN_EMAIL are required");
            return;
        }
        String password = properties.getPassword();
        if (password == null || password.length() < MIN_PASSWORD_LENGTH
                || password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_LENGTH) {
            log.error("Admin bootstrap skipped: ADMIN_PASSWORD must be {} to {} characters",
                    MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH);
            return;
        }
        String email = EmailNormalizer.normalize(properties.getEmail());
        String username = properties.getUsername().trim();
        if (userRepository.existsByEmail(email) || userRepository.existsByUsername(username)) {
            log.error("Admin bootstrap skipped: the username or email is already used by another account");
            return;
        }

        Role role = roleRepository.findByName(RoleName.ADMIN)
                .orElseThrow(() -> new IllegalStateException("ADMIN role is not configured"));
        User admin = User.builder()
                .username(username)
                .email(email)
                .password(passwordEncoder.encode(password))
                .tokenVersion(0)
                .enabled(true)
                .emailVerified(true)
                .accountStatus(AccountStatus.ACTIVE)
                .build();
        admin.getRoles().add(role);
        userRepository.save(admin);
        log.warn("First administrator created. Set ADMIN_BOOTSTRAP_ENABLED=false and clear ADMIN_PASSWORD now");
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
