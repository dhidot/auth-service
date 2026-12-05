# 2026-12-05 — Store consent to the Terms and Privacy Policy

## What changed
- Sign-up now needs a new field `termsVersion`: the date of the Terms and Privacy Policy the user agreed to (now `2026-12-05`).
- New class `TermsConsent` checks it. Only the **current** version is accepted. Missing or old version → `400` "Please accept the latest Terms and Privacy Policy." No user is created.
- The `users` table has two new columns (migration `V19`):
  - `terms_version`: which version the user agreed to.
  - `terms_accepted_at`: when.
- The current version is set with `TERMS_VERSION` (default `2026-12-05`). It must match `TERMS_VERSION` in the frontend.

## Why
The privacy law (UU 27/2022) asks us to be able to **prove** that a user agreed. A ticked box in the browser is not proof by itself. Now the database records which text each user agreed to, and when.

## Existing users
Accounts created before today have empty columns. They signed up before the pages existed. When we email users about the new policy, that notice covers them.

## Order inside `register()`
1. Normalise email
2. **Check terms version**
3. Password policy
4. Duplicate email / username check
5. Save, with `terms_version` and `terms_accepted_at`

## Deploy order (important)
This service rejects JSON fields it does not know. So:
1. **Merge this PR first.** For a few minutes, the old sign-up form (without `termsVersion`) gets `400`.
2. **Then merge the frontend PR** (`feat/legal-pages`). It sends `termsVersion`, and sign-up works again.

Public sign-up is not announced yet (email is still in SES sandbox), so the short gap affects no one.

## When the policy changes
Change the pages, then change `TERMS_VERSION` in both the frontend and here (env or default) at the same time.

## Tests
- `TermsConsentTest`: current version accepted; missing, empty, old, or slightly different values rejected.
- `RegistrationIntegrationTest`: version and time are stored; missing or old version → `400`, no user.
- All 232 tests pass.
