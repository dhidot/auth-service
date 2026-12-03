-- Two-factor login for administrators (TOTP, RFC 6238).
CREATE TABLE admin_two_factor
(
    user_id          UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_encrypted VARCHAR(255) NOT NULL,
    confirmed_at     TIMESTAMPTZ,
    last_used_step   BIGINT       NOT NULL DEFAULT 0,
    failed_attempts  INTEGER      NOT NULL DEFAULT 0,
    locked_until     TIMESTAMPTZ
);

CREATE TABLE admin_recovery_codes
(
    code_hash VARCHAR(64) PRIMARY KEY,
    user_id   UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_admin_recovery_codes_user ON admin_recovery_codes (user_id);

-- Login sessions (JWT sid) that passed the second step.
CREATE TABLE admin_verified_sessions
(
    session_id  UUID PRIMARY KEY,
    user_id     UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    verified_at TIMESTAMPTZ NOT NULL
);
