package com.commerce.auth.utils;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class TotpTest {

    private static final byte[] SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void matchesTheRfc6238Examples() {
        assertEquals("287082", Totp.code(SECRET, Totp.step(Instant.ofEpochSecond(59))));
        assertEquals("081804", Totp.code(SECRET, Totp.step(Instant.ofEpochSecond(1111111109))));
        assertEquals("005924", Totp.code(SECRET, Totp.step(Instant.ofEpochSecond(1234567890))));
        assertEquals("353130", Totp.code(SECRET, Totp.step(Instant.ofEpochSecond(20000000000L))));
    }

    @Test
    void encodesBase32() {
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.base32(SECRET));
        assertEquals("MZXW6YTB", Totp.base32("fooba".getBytes(StandardCharsets.US_ASCII)));
        assertEquals("MZXW6", Totp.base32("foo".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void acceptsOneStepEitherSideAndNeverReuse() {
        Instant now = Instant.ofEpochSecond(1234567890);
        long step = Totp.step(now);
        for (long s = step - 1; s <= step + 1; s++) {
            assertEquals(s, Totp.match(SECRET, Totp.code(SECRET, s), now, 0).orElseThrow());
        }
        assertTrue(Totp.match(SECRET, Totp.code(SECRET, step - 2), now, 0).isEmpty());
        assertTrue(Totp.match(SECRET, Totp.code(SECRET, step + 2), now, 0).isEmpty());
        assertTrue(Totp.match(SECRET, Totp.code(SECRET, step), now, step).isEmpty());
        assertTrue(Totp.match(SECRET, "", now, 0).isEmpty());
    }
}
