package com.commerce.auth.service;

import com.commerce.auth.exception.ConflictException;
import com.commerce.auth.utils.TokenHasher;
import com.commerce.auth.utils.Totp;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;

/** Second login step for administrators. The result is kept per session. */
@Service
public class AdminTwoFactorService {

    public enum Result { OK, WRONG_CODE, LOCKED }

    public record Status(boolean required, boolean enrolled, boolean verified) {
    }

    public record Setup(String secret, String uri) {
    }

    public record Confirmation(Result result, List<String> recoveryCodes) {
    }

    static final int MAX_FAILURES = 5;
    static final Duration LOCK = Duration.ofMinutes(15);
    static final Duration VERIFIED_FOR = Duration.ofHours(12);
    private static final int RECOVERY_CODES = 8;
    private static final int IV_BYTES = 12;

    private static final Logger log = LoggerFactory.getLogger(AdminTwoFactorService.class);

    private record Row(String secret, boolean confirmed, long lastUsedStep, int failures, Instant lockedUntil) {
    }

    private final JdbcClient jdbc;
    private final Clock clock;
    private final boolean required;
    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public AdminTwoFactorService(
            JdbcClient jdbc,
            Clock clock,
            @Value("${app.admin.two-factor.required:false}") boolean required,
            @Value("${app.admin.two-factor.key:}") String key
    ) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.required = required;
        byte[] bytes = key.isBlank() ? new byte[0] : Base64.getDecoder().decode(key.trim());
        if (bytes.length != 0 && bytes.length != 32) {
            throw new IllegalStateException("ADMIN_2FA_KEY must be 32 bytes in base64");
        }
        if (required && bytes.length == 0) {
            throw new IllegalStateException("ADMIN_2FA_REQUIRED needs ADMIN_2FA_KEY");
        }
        this.key = bytes.length == 0 ? null : new SecretKeySpec(bytes, "AES");
    }

    /** May this session use the admin API? */
    @Transactional(readOnly = true)
    public boolean isAllowed(UUID userId, UUID sessionId) {
        return !required || isVerified(userId, sessionId);
    }

    @Transactional(readOnly = true)
    public Status status(UUID userId, UUID sessionId) {
        boolean enrolled = find(userId, false).map(Row::confirmed).orElse(false);
        return new Status(required, enrolled, isVerified(userId, sessionId));
    }

    /** Starts over while unconfirmed; a confirmed device cannot be replaced here. */
    @Transactional
    public Setup setup(UUID userId, String email) {
        requireKey();
        byte[] secret = new byte[20];
        random.nextBytes(secret);
        int rows = jdbc.sql("""
                        INSERT INTO admin_two_factor (user_id, secret_encrypted) VALUES (:user, :secret)
                        ON CONFLICT (user_id) DO UPDATE SET secret_encrypted = :secret
                        WHERE admin_two_factor.confirmed_at IS NULL""")
                .param("user", userId).param("secret", encrypt(secret, userId)).update();
        if (rows != 1) {
            throw new ConflictException("Two-factor login is already set up");
        }
        String base32 = Totp.base32(secret);
        String label = URLEncoder.encode("CareerTrack Admin:" + email, StandardCharsets.UTF_8).replace("+", "%20");
        return new Setup(base32, "otpauth://totp/" + label + "?secret=" + base32
                + "&issuer=CareerTrack%20Admin&algorithm=SHA1&digits=6&period=30");
    }

    @Transactional
    public Confirmation confirm(UUID userId, UUID sessionId, String code) {
        Row row = find(userId, true).filter(found -> !found.confirmed())
                .orElseThrow(() -> new ConflictException("Two-factor setup has not been started"));
        Result result = check(userId, row, code, false);
        if (result != Result.OK) {
            return new Confirmation(result, List.of());
        }
        jdbc.sql("UPDATE admin_two_factor SET confirmed_at = :now WHERE user_id = :user")
                .param("now", at(clock.instant())).param("user", userId).update();
        List<String> codes = new ArrayList<>();
        for (int i = 0; i < RECOVERY_CODES; i++) {
            byte[] bytes = new byte[10];
            random.nextBytes(bytes);
            String recovery = Totp.base32(bytes);
            jdbc.sql("INSERT INTO admin_recovery_codes (code_hash, user_id) VALUES (:hash, :user)")
                    .param("hash", TokenHasher.sha256(recovery)).param("user", userId).update();
            codes.add(recovery);
        }
        markVerified(userId, sessionId);
        log.info("two-factor login enabled for admin {}", userId);
        return new Confirmation(Result.OK, codes);
    }

    @Transactional
    public Result verify(UUID userId, UUID sessionId, String code) {
        Row row = find(userId, true).filter(Row::confirmed)
                .orElseThrow(() -> new ConflictException("Two-factor login is not set up"));
        Result result = check(userId, row, code, true);
        if (result == Result.OK) {
            markVerified(userId, sessionId);
        }
        return result;
    }

    /** The row is locked, so parallel guesses are counted one by one. */
    private Result check(UUID userId, Row row, String rawCode, boolean allowRecovery) {
        requireKey();
        Instant now = clock.instant();
        if (row.lockedUntil() != null && row.lockedUntil().isAfter(now)) {
            return Result.LOCKED;
        }
        String code = rawCode.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        OptionalLong step = Totp.match(decrypt(row.secret(), userId), code, now, row.lastUsedStep());
        boolean recovery = step.isEmpty() && allowRecovery && jdbc.sql(
                        "DELETE FROM admin_recovery_codes WHERE code_hash = :hash AND user_id = :user")
                .param("hash", TokenHasher.sha256(code)).param("user", userId).update() == 1;
        if (step.isPresent() || recovery) {
            jdbc.sql("""
                            UPDATE admin_two_factor
                            SET last_used_step = :step, failed_attempts = 0, locked_until = NULL
                            WHERE user_id = :user""")
                    .param("step", step.orElse(row.lastUsedStep())).param("user", userId).update();
            if (recovery) {
                log.warn("admin {} signed in with a recovery code", userId);
            }
            return Result.OK;
        }
        boolean lock = row.failures() + 1 >= MAX_FAILURES;
        jdbc.sql("""
                        UPDATE admin_two_factor SET failed_attempts = :failures,
                            locked_until = CAST(:until AS TIMESTAMPTZ) WHERE user_id = :user""")
                .param("failures", lock ? 0 : row.failures() + 1)
                .param("until", lock ? at(now.plus(LOCK)) : null)
                .param("user", userId).update();
        if (lock) {
            log.warn("two-factor login locked for admin {}", userId);
        }
        return lock ? Result.LOCKED : Result.WRONG_CODE;
    }

    private boolean isVerified(UUID userId, UUID sessionId) {
        return sessionId != null && jdbc.sql("""
                        SELECT COUNT(*) FROM admin_verified_sessions
                        WHERE session_id = :session AND user_id = :user AND verified_at > :since""")
                .param("session", sessionId).param("user", userId)
                .param("since", at(clock.instant().minus(VERIFIED_FOR)))
                .query(Long.class).single() == 1;
    }

    private void markVerified(UUID userId, UUID sessionId) {
        if (sessionId == null) {
            throw new ConflictException("Please sign in again");
        }
        jdbc.sql("DELETE FROM admin_verified_sessions WHERE verified_at <= :since")
                .param("since", at(clock.instant().minus(VERIFIED_FOR))).update();
        jdbc.sql("""
                        INSERT INTO admin_verified_sessions (session_id, user_id, verified_at)
                        VALUES (:session, :user, :now)
                        ON CONFLICT (session_id) DO UPDATE SET verified_at = :now
                        WHERE admin_verified_sessions.user_id = :user""")
                .param("session", sessionId).param("user", userId).param("now", at(clock.instant())).update();
    }

    private Optional<Row> find(UUID userId, boolean lock) {
        return jdbc.sql("SELECT * FROM admin_two_factor WHERE user_id = :user" + (lock ? " FOR UPDATE" : ""))
                .param("user", userId)
                .query((rs, n) -> new Row(
                        rs.getString("secret_encrypted"), rs.getTimestamp("confirmed_at") != null,
                        rs.getLong("last_used_step"), rs.getInt("failed_attempts"),
                        rs.getTimestamp("locked_until") == null ? null : rs.getTimestamp("locked_until").toInstant()))
                .optional();
    }

    private void requireKey() {
        if (key == null) {
            throw new ConflictException("Two-factor login is not configured");
        }
    }

    /** AES-GCM bound to the user, so a stored secret cannot be moved to another account. */
    private String encrypt(byte[] secret, UUID userId) {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        byte[] sealed = crypt(Cipher.ENCRYPT_MODE, iv, secret, userId);
        return Base64.getEncoder().encodeToString(
                ByteBuffer.allocate(IV_BYTES + sealed.length).put(iv).put(sealed).array());
    }

    private byte[] decrypt(String stored, UUID userId) {
        ByteBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(stored));
        byte[] iv = new byte[IV_BYTES];
        buffer.get(iv);
        byte[] sealed = new byte[buffer.remaining()];
        buffer.get(sealed);
        return crypt(Cipher.DECRYPT_MODE, iv, sealed, userId);
    }

    private byte[] crypt(int mode, byte[] iv, byte[] data, UUID userId) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, key, new GCMParameterSpec(128, iv));
            cipher.updateAAD(userId.toString().getBytes(StandardCharsets.US_ASCII));
            return cipher.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Two-factor secret cannot be processed; check ADMIN_2FA_KEY", e);
        }
    }

    private static OffsetDateTime at(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}
