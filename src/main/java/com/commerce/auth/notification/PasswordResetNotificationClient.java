package com.commerce.auth.notification;

public interface PasswordResetNotificationClient {
    void send(String email, String username, String rawToken, long expiresInMinutes);
}
