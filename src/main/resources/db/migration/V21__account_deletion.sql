-- Account deletion (DELETE FROM users) must take the user's own rows with it.
ALTER TABLE refresh_tokens DROP CONSTRAINT fk_refresh_user;
ALTER TABLE refresh_tokens
    ADD CONSTRAINT fk_refresh_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;

ALTER TABLE email_verification_tokens DROP CONSTRAINT fk_email_verification_user;
ALTER TABLE email_verification_tokens
    ADD CONSTRAINT fk_email_verification_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;

-- Revocations must outlive the account: the gateway keeps refusing the
-- deleted user's access tokens until they expire (at most 15 minutes).
-- Rows are purged by expiry as before.
ALTER TABLE token_revocations DROP CONSTRAINT fk_token_revocations_user;
