package com.commerce.auth.service;

import com.commerce.auth.career.CareerDataClient;
import com.commerce.auth.config.enums.RoleName;
import com.commerce.auth.dto.response.AccountExportResponse;
import com.commerce.auth.entity.User;
import com.commerce.auth.exception.BadRequestException;
import com.commerce.auth.exception.ServiceUnavailableException;
import com.commerce.auth.exception.UnauthorizedException;
import com.commerce.auth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;

/** The user's own account: a copy of what Auth keeps, and deleting it. */
@Service
@RequiredArgsConstructor
public class AccountService {

    public static final String WRONG_PASSWORD = "Incorrect password.";
    public static final String ADMIN_REFUSED = "Admin accounts cannot be deleted here.";
    public static final String CAREER_FAILED =
            "We could not delete your career data, so your account was not deleted. Please try again.";

    private static final Logger LOG = LoggerFactory.getLogger(AccountService.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final LoginAttemptService loginAttemptService;
    private final TokenRevocationService tokenRevocationService;
    private final CareerDataClient careerDataClient;
    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;

    public AccountExportResponse export(UUID userId) {
        User user = userRepository.findWithAuthoritiesById(userId)
                .orElseThrow(() -> new UnauthorizedException("User not found"));

        List<AccountExportResponse.Session> sessions = jdbc.sql("""
                        SELECT device_info, ip_address, created_at, last_used_at, expired_at
                        FROM refresh_tokens
                        WHERE user_id = :userId AND revoked = false AND expired_at > now()
                        ORDER BY created_at DESC""")
                .param("userId", userId)
                .query((rs, n) -> new AccountExportResponse.Session(
                        rs.getString("device_info"),
                        rs.getString("ip_address"),
                        toLocal(rs.getTimestamp("created_at")),
                        toLocal(rs.getTimestamp("last_used_at")),
                        toLocal(rs.getTimestamp("expired_at"))))
                .list();

        return new AccountExportResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                Boolean.TRUE.equals(user.getEmailVerified()),
                user.getAccountStatus().name(),
                user.getRoles().stream().map(role -> role.getName().name()).sorted().toList(),
                user.getCreatedAt(),
                user.getTermsVersion(),
                user.getTermsAcceptedAt(),
                sessions);
    }

    /**
     * Deletes the account for good, after checking the password.
     *
     * <ol>
     *   <li>Check the password. Wrong guesses count like failed logins.</li>
     *   <li>Ask Career to delete the user's data. If it fails, stop: the account stays,
     *       so the user can try again.</li>
     *   <li>Revoke every access token, then delete the user. The user's sessions and
     *       tokens go with it (ON DELETE CASCADE).</li>
     * </ol>
     */
    public void delete(UUID userId, String password, String accessToken) {
        User user = userRepository.findWithAuthoritiesById(userId)
                .orElseThrow(() -> new UnauthorizedException("User not found"));

        loginAttemptService.register(user.getEmail());
        if (password == null || !passwordEncoder.matches(password, user.getPassword())) {
            throw new BadRequestException(WRONG_PASSWORD);
        }
        loginAttemptService.clear(user.getEmail());

        // The CMS needs its admins; removing one is a decision for the operator.
        boolean admin = user.getRoles().stream().anyMatch(role -> role.getName() == RoleName.ADMIN);
        if (admin) {
            throw new BadRequestException(ADMIN_REFUSED);
        }

        try {
            careerDataClient.deleteAllData(accessToken);
        } catch (RuntimeException ex) {
            // No exception text: it can hold URLs or headers.
            LOG.warn("Career data deletion failed for userId={}; account kept", userId);
            throw new ServiceUnavailableException(CAREER_FAILED);
        }

        transactions.executeWithoutResult(tx -> {
            // Kept after the user is gone, so the gateway refuses old access tokens.
            tokenRevocationService.revokeAllForUser(userId);
            // Admin history keeps the event but no longer names the person.
            jdbc.sql("UPDATE admin_audit_events SET target_username = '[deleted user]' WHERE target_user_id = :id")
                    .param("id", userId).update();
            jdbc.sql("DELETE FROM users WHERE id = :id").param("id", userId).update();
        });
        LOG.info("Account deleted: userId={}", userId);
    }

    private static java.time.LocalDateTime toLocal(java.sql.Timestamp value) {
        return value == null ? null : value.toLocalDateTime();
    }
}
