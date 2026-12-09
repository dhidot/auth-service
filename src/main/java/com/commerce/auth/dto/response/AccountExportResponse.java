package com.commerce.auth.dto.response;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/** What Auth Service keeps about the user. Never the password hash or tokens. */
public record AccountExportResponse(
        UUID id,
        String username,
        String email,
        boolean emailVerified,
        String accountStatus,
        List<String> roles,
        LocalDateTime createdAt,
        String termsVersion,
        LocalDateTime termsAcceptedAt,
        List<Session> activeSessions
) {
    public record Session(
            String device,
            String ipAddress,
            LocalDateTime signedInAt,
            LocalDateTime lastUsedAt,
            LocalDateTime expiresAt
    ) {
    }
}
