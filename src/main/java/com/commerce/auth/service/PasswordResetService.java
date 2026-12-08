package com.commerce.auth.service;

import com.commerce.auth.entity.User;
import com.commerce.auth.exception.BadRequestException;
import com.commerce.auth.notification.PasswordResetRequested;
import com.commerce.auth.repository.RefreshTokenRepository;
import com.commerce.auth.repository.UserRepository;
import com.commerce.auth.security.PasswordPolicy;
import com.commerce.auth.utils.EmailNormalizer;
import com.commerce.auth.utils.TokenHasher;
import com.commerce.auth.utils.VerificationTokenUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

/**
 * "Forgot password": emails a one-time link, then sets a new password from it.
 *
 * The answer to a request never says whether the email has an account.
 */
@Service
@RequiredArgsConstructor
public class PasswordResetService {

    public static final Duration TOKEN_LIFETIME = Duration.ofMinutes(30);
    /** Reset emails per address per window. More requests are ignored quietly. */
    public static final int MAX_REQUESTS = 3;
    public static final Duration REQUEST_WINDOW = Duration.ofHours(1);

    public static final String INVALID_LINK = "This reset link is invalid or has expired.";

    private final JdbcClient jdbc;
    private final Clock clock;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenRevocationService tokenRevocationService;
    private final LoginAttemptService loginAttemptService;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicy passwordPolicy;
    private final ApplicationEventPublisher eventPublisher;

    /** Sends a reset link if the email belongs to an active account. Always returns quietly. */
    @Transactional
    public void requestReset(String email) {
        String normalizedEmail = EmailNormalizer.normalize(email);
        if (!countRequest(normalizedEmail)) {
            return;
        }

        Optional<User> found = userRepository.findByEmail(normalizedEmail);
        // Accounts that are not verified, suspended, or disabled cannot log in,
        // so a new password would not help them.
        if (found.isEmpty() || !found.get().isAccountActive()) {
            return;
        }
        User user = found.get();

        // Only the newest link works.
        jdbc.sql("DELETE FROM password_reset_tokens WHERE user_id = :userId")
                .param("userId", user.getId()).update();

        String rawToken = VerificationTokenUtils.generateToken();
        Instant now = clock.instant();
        jdbc.sql("""
                        INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
                        VALUES (:id, :userId, :hash, :expiresAt, :now)""")
                .param("id", UUID.randomUUID())
                .param("userId", user.getId())
                .param("hash", VerificationTokenUtils.hashToken(rawToken))
                .param("expiresAt", now.plus(TOKEN_LIFETIME).atOffset(ZoneOffset.UTC))
                .param("now", now.atOffset(ZoneOffset.UTC))
                .update();

        // The email is sent after commit (PasswordResetEmailDispatchListener).
        eventPublisher.publishEvent(new PasswordResetRequested(
                user.getId(), user.getEmail(), user.getUsername(), rawToken));
    }

    /** Sets the new password, uses up the link, and logs the account out everywhere. */
    @Transactional
    public void resetPassword(String rawToken, String newPassword) {
        if (rawToken == null || !rawToken.matches("^[A-Za-z0-9_-]{43}$")) {
            throw new BadRequestException(INVALID_LINK);
        }

        // FOR UPDATE: if the same link is sent twice at once, the second waits,
        // then finds the token gone.
        UUID userId = jdbc.sql("""
                        SELECT user_id FROM password_reset_tokens
                        WHERE token_hash = :hash AND expires_at > :now
                        FOR UPDATE""")
                .param("hash", VerificationTokenUtils.hashToken(rawToken))
                .param("now", clock.instant().atOffset(ZoneOffset.UTC))
                .query(UUID.class)
                .optional()
                .orElseThrow(() -> new BadRequestException(INVALID_LINK));

        User user = userRepository.findByIdForUpdate(userId)
                .filter(User::isAccountActive)
                .orElseThrow(() -> new BadRequestException(INVALID_LINK));

        // Checked before anything changes: a rejected password keeps the link usable.
        passwordPolicy.check(newPassword, user.getUsername(), user.getEmail());

        user.setPassword(passwordEncoder.encode(newPassword));

        // One use only. Deleting every token of the user also kills older links.
        jdbc.sql("DELETE FROM password_reset_tokens WHERE user_id = :userId")
                .param("userId", userId).update();

        // Same as "log out of all devices": whoever knew the old password is out.
        if (userRepository.incrementTokenVersion(userId) != 1) {
            throw new IllegalStateException("Failed to invalidate user sessions");
        }
        refreshTokenRepository.revokeAllActiveByUserId(userId);
        tokenRevocationService.revokeAllForUser(userId);

        // A locked login (too many wrong passwords) opens again with the new password.
        loginAttemptService.clear(user.getEmail());
    }

    /** Counts one request for this address. False once it is over the limit. */
    private boolean countRequest(String normalizedEmail) {
        Instant now = clock.instant();
        int requests = jdbc.sql("""
                        INSERT INTO password_reset_requests (email_hash, requests, window_start)
                        VALUES (:hash, 1, :now)
                        ON CONFLICT (email_hash) DO UPDATE SET
                            requests = CASE WHEN password_reset_requests.window_start <= :expired THEN 1
                                ELSE LEAST(password_reset_requests.requests + 1, :max + 1) END,
                            window_start = CASE WHEN password_reset_requests.window_start <= :expired THEN :now
                                ELSE password_reset_requests.window_start END
                        RETURNING requests""")
                .param("hash", TokenHasher.sha256(normalizedEmail))
                .param("now", now.atOffset(ZoneOffset.UTC))
                .param("expired", now.minus(REQUEST_WINDOW).atOffset(ZoneOffset.UTC))
                .param("max", MAX_REQUESTS)
                .query(Integer.class)
                .single();
        return requests <= MAX_REQUESTS;
    }

    @Scheduled(fixedDelayString = "PT10M", initialDelayString = "PT1M")
    public void purgeExpired() {
        Instant now = clock.instant();
        jdbc.sql("DELETE FROM password_reset_tokens WHERE expires_at <= :now")
                .param("now", now.atOffset(ZoneOffset.UTC)).update();
        jdbc.sql("DELETE FROM password_reset_requests WHERE window_start <= :expired")
                .param("expired", now.minus(REQUEST_WINDOW).atOffset(ZoneOffset.UTC)).update();
    }
}
