package com.commerce.auth.notification;

import java.util.UUID;

/** In-process event only: the raw token must never be written to logs or the database. */
public record PasswordResetRequested(
        UUID userId,
        String email,
        String username,
        String rawToken
) {
    @Override
    public String toString() {
        return "PasswordResetRequested[userId=" + userId + "]";
    }
}
