# Vaulty architecture

This document describes the repository layout, data model, cryptographic
formats, sync pipeline, and platform integrations. For user-facing usage see
[README.md](../README.md) and [CLI.md](CLI.md); for security limits see
[SECURITY.md](../SECURITY.md).

## Repository layout

```
src/
  lib.rs            vault format, crypto, item model, import/export, TOTP,
                    password history, attachments, get/set field helpers, tests
  sync.rs           Bitwarden/Vaultwarden login (PBKDF2/Argon2id), 2FA plumbing,
                    pull/push three-way merge, folders, collections, org RSA
                    keys, attachment transfer, Send create/access/delete,
                    notifications websocket watcher, tests
  main.rs           clap CLI (all subcommands), env/prompt handling, 2FA
                    provider flows, Send/attachment/update/biometric commands
  two_factor.rs     WebAuthn CTAP2 assertion + Duo OIDC redirect parsing,
                    clientDataJSON/assertion JSON helpers
  biometric.rs      Linux fprintd / Windows Hello UserConsentVerifier wrapper,
                    custom command override, timeouts
  update.rs         GitHub Releases check + version comparison
  bin/vaulty-gui.rs eframe/egui desktop GUI, keychain/biometric unlock,
                    editors, sync/2FA/Send panels, auto-sync watcher, tests
vendor/
  ctap-hid-fido2/   vendored CTAP2 HID crate (MIT), hidapi feature switched to
                    linux-native-basic-udev; see THIRD_PARTY.md
packaging/          Linux install/uninstall/desktop/icon; Windows Inno Setup
                    script + README
docs/               screenshots, CLI reference, architecture, release guide
.github/workflows/  audit.yml (fmt/clippy/tests/cargo audit), release.yml
```

## Vault format (`vaulty-v1`)

One JSON envelope on disk:

- `format`: `"vaulty-v1"`
- `kdf`: Argon2id parameters (`m_cost` KiB, `t_cost`, `p_cost`) + random
  16-byte salt (base64)
- `cipher`: AES-256-GCM nonce (12 bytes) + ciphertext (base64) containing
  `VaultData` JSON

`VaultData` holds version, `server` config (URL + email only), items, folders,
collections, sends, sync baseline (`SyncState` with per-item/folder fingerprints),
deleted tombstone queues, and deleted attachment tombstones. Unlocking derives
the 32-byte key with Argon2id and decrypts the payload; dropping/locking
zeroizes the key and data. Saves encrypt with a fresh nonce, write to a
temporary file in the same directory, `sync_all`, rename, and enforce `0600`
on Unix. Opening a vault with loose Unix permissions tightens them to `0600`.

Master passwords are never persisted. The optional GUI keychain entry stores
the master password under service `vaulty` keyed by the vault path; the
biometric prompt only gates access to that keychain entry.

## Item model

`Item` has an id, kind (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`),
name, folder id, favourite flag, timestamps, typed payloads (login, card,
identity, SSH key), notes, custom fields (`name`, `value`, `hidden`), password
history, attachments, passkey credentials (FIDO2 fields), and organization /
collection ids. `get_field` / `set_item_field` expose typed paths for CLI and
GUI editing. Password changes call `record_password_change` to keep the newest
100 history entries.

TOTP supports `otpauth://` URIs and raw base32 secrets (RFC 6238; SHA1 default,
6 digits, 30 s step; configurable digits/period/algorithm in URI).

## Bitwarden compatibility

### Crypto primitives

- EncString: `2.<iv_b64>|<ct_b64>|<mac_b64>` — AES-256-CBC/PKCS#7 with a
  random 16-byte IV; HMAC-SHA256 over `iv || ciphertext` using the 32-byte MAC
  half of the 64-byte symmetric key. Encrypt-then-MAC; constant-time compare.
- User key: 32-byte encryption key + 32-byte MAC key, wrapped with the
  stretched master key as an EncString.
- Master key: PBKDF2-HMAC-SHA256(password, email, iterations) or Argon2id as
  advertised by `/identity/accounts/prelogin`; server auth hash is
  PBKDF2-SHA256(master_key, password, 1).
- File blobs (attachments and Send files): `0x02 | iv(16) | mac(32) |
  ciphertext` with AES-256-CBC/PKCS#7 + HMAC-SHA256 using a 64-byte per-file
  key, wrapped as an EncString with the item/user/organization key.
- Organization keys: RSA-OAEP decrypt of `profile.organizations[].key`
  (type 4 = SHA-1, type 3 = SHA-256) with the account private key decrypted
  from the profile EncString. `rsa` 0.10 with `SysRng`; test key generation is
  2048-bit to match Bitwarden.

### Sync flow (`sync.rs`)

1. Validate server URL (HTTPS unless localhost/override).
2. Prelogin → KDF settings; derive master key and auth hash.
3. Login (`/identity/connect/token`) with optional 2FA provider/token; retries
   reuse the initial device identifier.
4. Decrypt user key; `GET /api/sync`; parse profile, ciphers (all types),
   folders, collections, password history, sends, org keys.
5. Merge with local data using `SyncState` fingerprints:
   - local creates/edits/deletes push (`POST`/`PUT` ciphers, folders, attachment
     upload v2, delete tombstones)
   - remote-only changes pull
   - conflicts keep local and increment `conflicts`
   - attachments are hydrated on pull and uploaded when pending
6. Save vault; print report (`added/updated/unchanged/skipped/pushed/deleted/
   conflicts`).

HTTP uses `ureq` 3 with rustls; `http_status_as_error(false)` is set so error
bodies can be inspected for Bitwarden 2FA challenges and Send password errors.
The agent has a 30-second global timeout.

### 2FA providers

`TwoFactorRequired { providers, data, device_identifier }` carries the
server's `TwoFactorProviders2` object (WebAuthn challenge options, Duo
`AuthUrl`) and the device identifier for retries.

- WebAuthn (7): `two_factor.rs` builds `clientDataJSON` (`webauthn.get`,
  base64url challenge, server origin, `crossOrigin: false`), asks
  `ctap-hid-fido2` for an assertion over allowCredentials (optional
  `VAULTY_FIDO_PIN`, otherwise no UV), and serializes the assertion expected
  by Vaultwarden (`id`, `rawId`, `type`, `response.authenticatorData`,
  `clientDataJSON`, `signature`, `userHandle`).
- Duo OIDC (2/6): open/print `AuthUrl`; parse the final redirect URL (or
  `code|state`) into `code|state`, which Vaultwarden validates against the
  device-bound nonce.
- Code providers (0/1/3/8): prompt/env code. Unsupported providers return a
  clear error listing what is supported.

### Bitwarden Send

- Create: per-send 64-byte key, wrap with user key, encrypt name/notes/text/
  file name; password proof = PBKDF2-HMAC-SHA256(password, raw send key,
  100,000) base64; POST `/api/sends` or `/api/sends/file/v2`; file upload uses
  multipart field `data` with the encrypted filename (server requirement).
- Access: `grant_type=send_access` at `/identity/connect/token` (password hash
  optional), then `POST /api/sends/access` and, for files,
  `POST /api/sends/access/file/<fileId>` + download/decrypt.
- Share link: `server/send/<accessId>#<base64url key>`.

### Real-time notifications

`watch_sync` connects to `ws(s)://host/notifications/hub?access_token=...`,
sends the SignalR MessagePack handshake, ignores pings/handshake frames, and
push-syncs on change notifications. `spawn_notifications` exposes the same
connection to the GUI auto-sync toggle; it reconnects on failure and stops via
an `AtomicBool`.

## GUI (`vaulty-gui`)

`eframe`/egui 0.38 with glow/X11. Screens: `Locked` (create/unlock, keychain,
biometric) and `Unlocked` (sidebar + editor + panels). The unlocked state owns
the `UnlockedVault`, current draft item, filters, sync/send fields, clipboard
auto-clear timer, auto-lock timer (5 minutes), and optional websocket watcher.
`Drop` stops the watcher and zeroizes password fields. Clipboard copies clear
after 30 seconds if unchanged. Errors are shown inline; secrets are never
printed in status messages.

## Mobile (`mobile/`)

`mobile/` is a separate Cargo package depending on the root `vaulty` crate
with `default-features = false`. `MobileApp` implements `eframe::App` and runs
as a desktop preview (`src/main.rs`) or Android NativeActivity
(`android_main` in `src/lib.rs`, `android-native-activity` feature). It
provides create/unlock, search/list, item detail, add login, and sync with
code-based 2FA. Android builds require the Android SDK/NDK and `cargo-apk`;
iOS is pending because eframe has no official iOS backend. See
`mobile/README.md`.

## Platform integration

- Keychain: `keyring` 3, service `vaulty`, account = vault path string.
- Biometric: `biometric.rs` runs `fprintd-verify` (Linux), a PowerShell WinRT
  `UserConsentVerifier` call (Windows), or an `osascript` JXA
  `LocalAuthentication` call (macOS) with a 60-second timeout; custom
  `VAULTY_BIOMETRIC_COMMAND` overrides for tests/other platforms. macOS
  biometric is implemented but not exercised on real Mac hardware here.
- Update check: `update.rs` calls the GitHub Releases API with a 20-second
  timeout and compares numeric version components; it never downloads or
  replaces binaries.

## Testing

- Unit/integration tests live in `src/lib.rs` (`mod tests`), `src/sync.rs`,
  `src/two_factor.rs`, `src/update.rs`, `src/biometric.rs` — vault roundtrip,
  wrong password/tamper, KDF/EncString vectors, merge behavior, attachment blob
  roundtrip/tamper, org RSA decrypt, Send password hash, WebAuthn/Duo parsing,
  version ordering, permission tightening.
- CLI/crypto/sync tests run without GUI: `cargo test --no-default-features`.
- Live sync checks were run against Vaultwarden 1.37.x containers (PBKDF2
  accounts; throwaway data), including attachments, org/collection ciphers,
  TOTP 2FA, Send text/file/access, and websocket notifications.
- Not live-tested: Bitwarden cloud, Argon2id server accounts, real security
  keys, Duo tenant, Windows runtime, real fingerprint/Windows Hello hardware.

## Known gaps

See "What is not included yet" in [README.md](../README.md) and "Known limits"
in [SECURITY.md](../SECURITY.md). Major gaps: browser extension/passkey
assertions, production mobile apps beyond the Android/desktop-preview MVP
(iOS pending), legacy Duo Web, live end-to-end update from a published release,
external security audit, code-signing certificate, real macOS hardware/
biometric verification.
