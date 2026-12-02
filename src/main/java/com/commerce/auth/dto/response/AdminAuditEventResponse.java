package com.commerce.auth.dto.response;

import com.commerce.auth.config.enums.AuditAction;
import com.commerce.auth.entity.AdminAuditEvent;

import java.time.Instant;
import java.util.UUID;

public record AdminAuditEventResponse(
        UUID id,
        UUID actorUserId,
        String actorUsername,
        AuditAction action,
        UUID targetUserId,
        String targetUsername,
        String reason,
        Instant createdAt
) {

    public static AdminAuditEventResponse from(AdminAuditEvent event) {
        return new AdminAuditEventResponse(
                event.getId(), event.getActorUserId(), event.getActorUsername(), event.getAction(),
                event.getTargetUserId(), event.getTargetUsername(), event.getReason(), event.getCreatedAt());
    }
}
