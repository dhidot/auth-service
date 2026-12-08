package com.commerce.auth.notification;

import com.commerce.auth.service.PasswordResetService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

@Component
@ConditionalOnProperty(prefix = "careertrack.notification", name = "enabled", havingValue = "true", matchIfMissing = false)
public final class PasswordResetEmailDispatchListener {

    private static final Logger LOG = LoggerFactory.getLogger(PasswordResetEmailDispatchListener.class);
    private final PasswordResetNotificationClient notificationClient;

    public PasswordResetEmailDispatchListener(PasswordResetNotificationClient notificationClient) {
        this.notificationClient = notificationClient;
    }

    /** Runs only once the token is saved, so the link in the email always works. */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onPasswordResetRequested(PasswordResetRequested event) {
        try {
            notificationClient.send(event.email(), event.username(), event.rawToken(),
                    PasswordResetService.TOKEN_LIFETIME.toMinutes());
        } catch (RuntimeException ex) {
            // The answer to the user is the same either way. Do NOT log the
            // exception, URLs, headers, email address, or raw token.
            LOG.warn("Password reset email delivery failed for userId={}", event.userId());
        }
    }
}
