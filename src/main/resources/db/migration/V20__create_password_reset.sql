-- Links sent by "Forgot password". Only the SHA-256 hash of each token is stored.
CREATE TABLE password_reset_tokens
(
    id         UUID PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_password_reset_tokens_user ON password_reset_tokens (user_id);
CREATE INDEX idx_password_reset_tokens_expiry ON password_reset_tokens (expires_at);

-- Reset requests per email address, whether or not the account exists,
-- so nobody can flood one inbox with reset emails.
CREATE TABLE password_reset_requests
(
    email_hash   VARCHAR(64) PRIMARY KEY,
    requests     INTEGER     NOT NULL,
    window_start TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_password_reset_requests_window ON password_reset_requests (window_start);
