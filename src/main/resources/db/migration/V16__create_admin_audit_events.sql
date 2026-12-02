-- History of administrator actions on user accounts.
-- No foreign keys: the history must outlive the accounts it mentions.
CREATE TABLE admin_audit_events
(
    id              UUID PRIMARY KEY,
    actor_user_id   UUID         NOT NULL,
    actor_username  VARCHAR(100) NOT NULL,
    action          VARCHAR(32)  NOT NULL,
    target_user_id  UUID         NOT NULL,
    target_username VARCHAR(100) NOT NULL,
    reason          VARCHAR(500),
    created_at      TIMESTAMPTZ  NOT NULL,

    CONSTRAINT chk_admin_audit_events_action
        CHECK (action IN ('USER_SUSPENDED', 'USER_REACTIVATED', 'ALL_SESSIONS_REVOKED'))
);

CREATE INDEX idx_admin_audit_events_created
    ON admin_audit_events (created_at DESC);

CREATE INDEX idx_admin_audit_events_target_created
    ON admin_audit_events (target_user_id, created_at DESC);
