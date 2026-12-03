-- Failed logins per email address, whether or not the account exists.
CREATE TABLE login_attempts
(
    email_hash   VARCHAR(64) PRIMARY KEY,
    attempts     INTEGER     NOT NULL,
    window_start TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_login_attempts_window ON login_attempts (window_start);
