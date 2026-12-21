# Changelog

All notable changes to Vaulty are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versions.

## [Unreleased]

### Changed

- Relicensed from the Vaulty Source-Available License 1.0 to AGPL-3.0-only
  (OSI-approved).

## [0.2.1] - 2026-12-21

### Fixed

- In-app update download failed on archives larger than ureq's 10 MB default
  body limit. Downloads now allow up to 256 MB.
- Update download user agent now reports the actual package version.
- Release binaries are stripped, reducing Linux/Windows/macOS archive sizes.
- Verified live in-app update from 0.1.0 to 0.2.1: downloaded, checksum
  verified, replaced binaries, and restarted.

## [0.2.0] - 2026-12-21

### Added

- Browser extension for Chrome and Chromium (`browser-extension/`) with login
  autofill and a native messaging host (`vaulty-native`).
- Mobile item editor for all item kinds: save, delete, folders, collections,
  password history restore, custom fields, attachments, passkey view, and
  text Send create/delete.
- Android debug APK build path verified locally with `cargo-apk`, Android SDK
  platform 30, and NDK 27.2.
- `fido2` Cargo feature for the desktop WebAuthn security-key path. Mobile
  builds omit CTAP HID and show a clear error instead.
- Linux release tarball includes `install.sh`, desktop entry, icons, and docs.
- `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and `ROADMAP.md`.

### Changed

- UI copy and layout unslop pass: clearer empty states, primary Add item
  actions, sentence-case tool labels, item-name avatars, dark solid
  scrollbars, and plain update wording.
- In-app update check now uses the default repository `Zer-0ne/vaulty`
  without asking the user for an owner/repo.
- Release workflow checks out the repository in the publish job and sets
  executable bits on Linux binaries.

### Fixed

- White overlay scrollbar covering compact layouts.
- Collection and password-history editor state handling in the desktop GUI.
- Release workflow failure when packaging Linux assets outside the checkout.
- Linux tarball binaries losing executable permission after artifact upload.

### Security

- Custom vault `Drop` zeroization and `0600` vault/export permissions remain
  in place.
- RustSec audit clean across 442 crate dependencies at release time.

### Known limits

- Windows Authenticode and macOS notarization are not applied. Release
  artifacts are unsigned unless signing secrets are configured.
- Browser passkey assertions, iOS app, mobile keychain/biometric unlock,
  mobile WebAuthn/Duo, QR import, legacy Duo Web, third-party security audit,
  and reproducible-build verification are still pending.
- Live in-app update install from an older release to a newer one has not
  been exercised end-to-end.

## [0.1.0] - 2026-12-21

### Added

- Initial desktop release: encrypted local vault (`vaulty-v1`, Argon2id +
  AES-256-GCM), Bitwarden/Vaultwarden sync, CLI, native Rust GUI, Send,
  attachments, passkeys storage, password history, collections, 2FA providers,
  biometric/keychain unlock, import/export, in-app update checker, brand
  assets, Linux/Windows/macOS packaging, and mobile preview crate.
- GitHub release assets: Linux tar.gz, Windows zip and Inno Setup installer,
  macOS arm64 bundle, and `SHA256SUMS.txt`.
