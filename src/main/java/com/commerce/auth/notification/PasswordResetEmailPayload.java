package com.commerce.auth.notification;

/** DTO matching Notification Service's internal HTTP contract. */
public record PasswordResetEmailPayload(
        String recipientEmail,
        String recipientName,
        String resetUrl,
        long expiresInMinutes
) {
    @Override
    public String toString() {
        return "PasswordResetEmailPayload[redacted]";
    }
}
