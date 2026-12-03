package com.commerce.auth.service;

import com.commerce.auth.exception.TooManyRequestsException;
import com.commerce.auth.utils.EmailNormalizer;
import com.commerce.auth.utils.TokenHasher;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

/**
 * Limits password guesses against one account from many IP addresses; the
 * gateway limits each address. Unknown emails count the same way, so the
 * answer does not reveal which accounts exist.
 */
@Service
@RequiredArgsConstructor
public class LoginAttemptService {

    public static final int MAX_ATTEMPTS = 10;
    public static final Duration WINDOW = Duration.ofMinutes(15);

    private record Attempts(int count, Instant windowStart) {
    }

    private final JdbcClient jdbc;
    private final Clock clock;

    /** Counted before the password check, so parallel guesses cannot slip past. */
    public void register(String email) {
        Instant now = clock.instant();
        Attempts attempts = jdbc.sql("""
                        INSERT INTO login_attempts (email_hash, attempts, window_start)
                        VALUES (:hash, 1, :now)
                        ON CONFLICT (email_hash) DO UPDATE SET
                            attempts = CASE WHEN login_attempts.window_start <= :expired THEN 1
                                ELSE LEAST(login_attempts.attempts + 1, :max + 1) END,
                            window_start = CASE WHEN login_attempts.window_start <= :expired THEN :now
                                ELSE login_attempts.window_start END
                        RETURNING attempts, window_start""")
                .param("hash", hash(email))
                .param("now", now.atOffset(ZoneOffset.UTC))
                .param("expired", now.minus(WINDOW).atOffset(ZoneOffset.UTC))
                .param("max", MAX_ATTEMPTS)
                .query((rs, n) -> new Attempts(rs.getInt(1), rs.getTimestamp(2).toInstant()))
                .single();
        if (attempts.count() > MAX_ATTEMPTS) {
            long wait = Duration.between(now, attempts.windowStart().plus(WINDOW)).toSeconds();
            throw new TooManyRequestsException("Too many login attempts", Math.max(1, wait + 1));
        }
    }

    public void clear(String email) {
        jdbc.sql("DELETE FROM login_attempts WHERE email_hash = :hash").param("hash", hash(email)).update();
    }

    @Scheduled(fixedDelayString = "PT10M", initialDelayString = "PT1M")
    public void purgeExpired() {
        jdbc.sql("DELETE FROM login_attempts WHERE window_start <= :expired")
                .param("expired", clock.instant().minus(WINDOW).atOffset(ZoneOffset.UTC)).update();
    }

    private static String hash(String email) {
        return TokenHasher.sha256(EmailNormalizer.normalize(email));
    }
}
