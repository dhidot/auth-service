-- Proof of consent (UU PDP): which version of the Terms and Privacy Policy
-- the user agreed to at sign-up, and when. Empty for accounts created
-- before 2026-12-05.
ALTER TABLE users ADD COLUMN terms_version VARCHAR(20);
ALTER TABLE users ADD COLUMN terms_accepted_at TIMESTAMP;
