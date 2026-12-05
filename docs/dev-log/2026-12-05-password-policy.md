# 2026-12-05 — Reject common passwords at registration

## What changed
Registration now has two extra password checks (new class `PasswordPolicy`):

| Check | Example rejected | Message |
|---|---|---|
| On a list of ~25,000 leaked passwords (compared in lowercase) | `Password1`, `Qwerty123`, `Welcome1` | "This password is too common. Please choose a different one." |
| Contains the username, or the part of the email before `@` (4+ characters) | user `jane_doe` with `Jane_Doe2026x` | "Password must not contain your username or email." |

Both answer `400`. No user is created. The register form already shows the backend's message, so the frontend needed no change.

## Why
The old rule (8+ characters, upper, lower, digit) still lets `Password1` through. Attackers try lists of leaked passwords first, so those are the passwords most worth blocking.

## The list
- File: `src/main/resources/security/common-passwords.txt` (about 244 KB).
- Source: SecLists `100k-most-used-passwords-NCSC.txt` (MIT License).
- Kept only entries with 8+ characters, at least one letter and one digit. Shorter or letter-only entries can never pass the format rule, so they are not needed.
- Lowercased: `password1` on the list also blocks `Password1` and `PASSWORD1`.
- Loaded once at startup into a set. If the file is missing or has fewer than 10,000 entries, the service refuses to start, so the check cannot be lost by accident.

## Order inside `register()`
1. Normalise email
2. **Password policy** (no database call)
3. Duplicate email / username check
4. Hash and save

## Scope
Only registration sets passwords today. Existing users are not affected. When "change password" or "reset password" is built, it must call `PasswordPolicy.check` too.

## Tests
- `PasswordPolicyTest` (11): common passwords in any letter case, username/email inside the password, short names ignored, strong password accepted.
- `RegistrationIntegrationTest`: `Password123` gets `400` with the message, and no user is stored.
- Full suite: 223 tests, all pass.
