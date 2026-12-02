package com.commerce.auth.dto.response;

import com.commerce.auth.config.enums.AccountStatus;
import com.commerce.auth.config.enums.RoleName;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.UUID;

/** What the CMS may see about an account. Never add credentials or tokens. */
public record AdminUserResponse(
        UUID id,
        String username,
        String email,
        RoleName role,
        AccountStatus status,
        boolean emailVerified,
        Instant createdAt
) {

    /** Used by the JPQL projection; createdAt is stored in the JVM's zone. */
    public AdminUserResponse(
            UUID id, String username, String email, RoleName role,
            AccountStatus status, Boolean emailVerified, LocalDateTime createdAt
    ) {
        this(id, username, email, role, status, Boolean.TRUE.equals(emailVerified),
                createdAt == null ? null : createdAt.atZone(ZoneId.systemDefault()).toInstant());
    }
}
