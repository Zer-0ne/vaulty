# Roadmap

Vaulty is a local-first Bitwarden-compatible desktop vault. The 0.2 line
finishes the core desktop, mobile preview, and browser autofill features. The
items below are the remaining gaps tracked honestly.

## Shipped in 0.2.0

- Local encrypted vault, CLI, native GUI, Bitwarden/Vaultwarden sync.
- Collections, folders, password history, attachments, custom fields, Send.
- Code-based 2FA, WebAuthn security-key 2FA, Duo OIDC, biometric/keychain
  unlock on desktop.
- In-app update check and installer.
- Linux, Windows, and macOS CI builds and release artifacts.
- Mobile editor with folders, collections, attachments, Send, custom fields,
  password history, and passkey view.
- Chrome/Chromium login autofill extension with native messaging host.
- Android debug APK build path.

## Next: browser and mobile completion

- Browser passkey assertions: let the extension sign WebAuthn challenges with
  stored passkeys.
- iOS mobile app. `eframe` has no official iOS backend, so this needs a
  separate UI shell over the shared core.
- Mobile OS keychain/biometric unlock.
- Mobile WebAuthn/Duo 2FA and QR import/scanning.
- Real-device Android testing and release APK/AAB signing with a user-provided
  keystore.

## Compatibility and protocol coverage

- Legacy Duo Web (pre-OIDC) 2FA.
- Live-tested Bitwarden cloud accounts and Argon2id server accounts. Current
  live tests use Vaultwarden 1.37.x with PBKDF2 accounts.
- Broader Bitwarden Desktop parity where gaps are reported.

## Release hardening

- Windows Authenticode signing and macOS Developer ID signing/notarization.
- GPG-signed checksum files.
- Third-party security audit.
- Reproducible-build verification.
- Live end-to-end in-app update test from an older release to a newer one.
- Hardware verification for FIDO2 keys, Duo tenants, fingerprint readers,
  Windows Hello, and Touch ID.

## How to help

Pick an item above, open an issue to discuss the approach, and read
[CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and
[SECURITY.md](SECURITY.md) before sending a change.
