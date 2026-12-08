package com.commerce.auth.notification;

import org.junit.jupiter.api.Test;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

class PasswordResetEmailDispatchListenerTest {

    private final PasswordResetNotificationClient client = mock(PasswordResetNotificationClient.class);
    private final PasswordResetEmailDispatchListener listener = new PasswordResetEmailDispatchListener(client);
    private final PasswordResetRequested event = new PasswordResetRequested(
            UUID.randomUUID(), "user@example.test", "Career User", "dummy-token-for-unit-test");

    @Test
    void sendsEmailWithThirtyMinuteLink() {
        listener.onPasswordResetRequested(event);
        verify(client).send("user@example.test", "Career User", "dummy-token-for-unit-test", 30);
    }

    @Test
    void deliveryFailureDoesNotEscape() {
        doThrow(new IllegalStateException("Sensitive error details"))
                .when(client).send(anyString(), anyString(), anyString(), anyLong());
        assertDoesNotThrow(() -> listener.onPasswordResetRequested(event));
    }

    @Test
    void runsOnlyAfterCommit() throws Exception {
        TransactionalEventListener annotation = PasswordResetEmailDispatchListener.class
                .getMethod("onPasswordResetRequested", PasswordResetRequested.class)
                .getAnnotation(TransactionalEventListener.class);
        assertEquals(TransactionPhase.AFTER_COMMIT, annotation.phase());
    }
}
