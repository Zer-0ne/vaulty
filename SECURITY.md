# Vaulty security notes

Vaulty is an unofficial, source-available local-first password vault with
Bitwarden/Vaultwarden sync. This document records the threat model, the
cryptography used, and the limits of the current implementation. It is not a
third-party audit.

## Dependency audit

- `cargo audit` is run in CI (`.github/workflows/audit.yml`). The dependency
  set was updated to clear all known advisories reported by RustSec
  (`ureq` 3.x with rustls 0.23 / rustls-webpki 0.103, `tungstenite` 0.30,
  `rsa` 0.10). Run locally with `cargo audit`.
- This is a dependency advisory scan, not a third-party audit of Vaulty's own
  code. Treat it as one input alongside code review and testing.

## Release signing

- Windows Authenticode signing is optional in CI and requires repository
  secrets `WINDOWS_CERT_PFX_BASE64` and `WINDOWS_CERT_PASSWORD` (base64 PFX +
  password). The workflow signs the CLI, GUI and installer with SHA-256 and a
  timestamp; without the secrets the artifacts are unsigned.
- Release checksums (`SHA256SUMS.txt`) are GPG-signed when `GPG_PRIVATE_KEY`
  (and optional `GPG_PASSPHRASE`) is configured; otherwise they are unsigned.
- No signing key or certificate is stored in this repository. Verify
  `SHA256SUMS.txt` and the `.asc` signature before running downloaded binaries.

## Reporting a vulnerability

Please open a private security advisory on the repository (or contact the
maintainer directly if the repository is not yet public). Do not include real
vault contents, master passwords, server passwords, or tokens in a report.
Include the version, platform, reproduction steps, and the smallest possible
synthetic test data.

## Local vault format

- One encrypted file per vault (`vaulty-v1` JSON envelope).
- Key derivation: Argon2id (random 16-byte salt per save/rekey; parameters are
  stored in the envelope so they can be raised later).
- Payload encryption: AES-256-GCM with a fresh 96-bit nonce for every save.
  The envelope stores the nonce and ciphertext; the key never touches disk.
- Master password and derived key are never persisted. The unlocked vault key
  and decrypted data are zeroized on drop / lock; CLI master password and
  server password buffers are zeroized after use where ownership is local.
- Vault files are written atomically through a temporary file in the same
  directory and chmod `0600` on Unix. Opening a vault with looser permissions
  tightens it back to `0600` on a best-effort basis.
- On Windows, file access relies on the ACL of the user's profile directory;
  the installer places vaults under the user profile and does not grant other
  users access.

## Sync protocol (Bitwarden/Vaultwarden)

- Server auth uses the Bitwarden login flow: master key derived from the
  master password + email (PBKDF2-SHA256 or Argon2id as advertised by the
  server), then a server-side authentication hash. The access token lives only
  in memory for the duration of a command/sync; it is never written to disk.
- Only the server URL and account email are stored in the encrypted vault.
- Cipher/field encryption uses the Bitwarden EncString format
  (`2.iv|ciphertext|mac`): AES-256-CBC with PKCS#7 and encrypt-then-MAC
  HMAC-SHA256.
- Organization ciphers are decrypted with the organization key obtained by
  RSA-OAEP decrypting the organization key with the account RSA private key
  (the private key itself is stored as an EncString).
- Attachments and Send files use the Bitwarden file blob layout
  `0x02 | iv(16) | mac(32) | ciphertext` (AES-256-CBC/PKCS7 + HMAC-SHA256) with
  a per-attachment/per-send 64-byte key wrapped as an EncString.
- HTTPS is required for non-localhost servers. Plain `http://` is accepted only
  for `localhost`/`127.0.0.1` (or when `VAULTY_ALLOW_INSECURE_HTTP=1` is set
  for a trusted test endpoint). Do not use plain HTTP over a network.
- HTTP requests use rustls with the webpki root store; certificate validation
  is not disabled. Requests have a 30-second timeout.

## GUI and OS integration

- Optional "Remember master password in system keychain" stores the master
  password in the OS keychain under service `vaulty` and the vault path. This
  is opt-in and can be removed with "Forget keychain password".
- The clipboard is cleared 30 seconds after copying a secret if it still
  contains the copied value.
- Auto-lock locks the GUI after 5 minutes without input; manual Lock is also
  available. Locking stops the websocket auto-sync watcher and zeroizes
  in-memory sync/send/master password fields on drop.
- Auto-sync keeps the server master password in memory while enabled (the
  websocket watcher needs it to re-authenticate on reconnect). It is not
  written to disk. Disable auto-sync or lock the vault to drop it.

## Known limits (current release)

- No third-party security audit and no reproducible-build verification.
  Code signing is optional in CI (see "Release signing"); artifacts are
  unsigned unless the signing secrets are configured.
- WebAuthn security-key 2FA (CTAP2 HID) and Duo OIDC 2FA are implemented in
  the CLI; they were not exercised against real hardware/Duo tenant in this
  environment (only unit-tested JSON/redirect parsing). Legacy Duo Web is not
  supported. Browser passkey assertion is not implemented; stored passkey
  credentials can be viewed/exported but cannot be used to sign in to websites.
  The GUI sync section supports provider selection, code entry, WebAuthn
  security-key verification and Duo AuthUrl/redirect entry.
- Bitwarden cloud (`vault.bitwarden.com`) has not been tested end-to-end;
  live tests use Vaultwarden 1.37.x.
- Argon2id KDF accounts are covered by unit tests but live server sync tests
  used PBKDF2 accounts.
- Windows binaries are built in CI on `windows-latest`; runtime behaviour on
  Windows has not been exercised on this development host (no MSVC toolchain
  here).
- Biometric unlock is implemented as a user-presence gate in front of the
  OS-keychain-stored master password: Linux uses `fprintd-verify` (fprintd
  enrollment) and Windows uses Windows Hello (`UserConsentVerifier` via
  PowerShell). `VAULTY_BIOMETRIC_COMMAND` can override the check for testing or
  a custom helper. macOS uses `LocalAuthentication` via an `osascript` JXA
  bridge (implemented, not exercised on real Mac hardware here). Vaulty stores
  no biometric template; the master password remains protected by the OS
  keychain. These paths were not exercised with real fingerprint hardware /
  Windows Hello / Touch ID in this Linux environment.
- Unencrypted JSON export is intentionally plaintext for Bitwarden
  compatibility. Delete exports after use; files are written with `0600` on
  Unix.
- No protection against a compromised local account, malware with the same
  privileges, keyloggers, screen capture, or a malicious server that returns
  crafted ciphertexts (crypto operations still authenticate, but metadata is
  server-controlled).

## Hardening checklist for users

- Use a long, unique master password and enable 2FA on the server account.
- Prefer self-hosted HTTPS Vaultwarden or Bitwarden cloud over plain HTTP.
- Keep the vault file on an encrypted disk; back it up encrypted.
- Leave "Remember master password in system keychain" off on shared machines.
- Lock the GUI when stepping away; rely on auto-lock as a fallback.
- Verify release artifacts (checksums/signatures when published) before use.
