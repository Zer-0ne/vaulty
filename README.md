# Vaulty

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Latest release](https://img.shields.io/github/v/release/Zer-0ne/vaulty?sort=semver)](https://github.com/Zer-0ne/vaulty/releases/latest)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Vaulty is an unofficial, AGPL-3.0-only, local-first **Bitwarden-compatible password
manager** written in Rust. It ships a CLI (`vaulty`) and a native desktop GUI (`vaulty-gui`) that
share one encrypted vault file, import/export Bitwarden's unencrypted JSON
format, and sync (pull + push) with Bitwarden/Vaultwarden servers.

Vaulty is **not affiliated with or endorsed by Bitwarden, Inc.** It implements
a compatible subset of the Bitwarden protocol so existing accounts can be used
from a lightweight native app.

## Download

Prebuilt builds are attached to every [release](https://github.com/Zer-0ne/vaulty/releases/latest):
`Vaulty-<version>-setup.exe` (Windows installer), `vaulty-windows-x86_64.zip`,
`vaulty-linux-x86_64.tar.gz`, `vaulty-macos-arm64.tar.gz` and `SHA256SUMS.txt`.

From source: `cargo build --release`, or `cargo build --release --no-default-features --bin vaulty`
for the CLI without GUI dependencies — details in [Quick start](#quick-start-linux).

New here? [`good first issue`](https://github.com/Zer-0ne/vaulty/labels/good%20first%20issue) tasks,
[ROADMAP.md](ROADMAP.md) and [CONTRIBUTING.md](CONTRIBUTING.md) are the fastest way in.

![Vaulty GUI](docs/screenshot.png)

> Status: early release (`0.2.1`). Keep an independent backup of critical
> credentials. See [SECURITY.md](SECURITY.md) for the threat model and known
> limits.

## Why

- **Local-first:** one encrypted file you own; works offline.
- **Small and fast:** Rust binaries (`vaulty` CLI, `vaulty-gui` egui desktop
  app) with no Electron/runtime stack.
- **Cross-platform:** Linux, Windows and macOS desktop builds (CI builds all
  three); Rust mobile crate with Android entry point + desktop preview.
- **Compatible:** Bitwarden JSON import/export, Bitwarden/Vaultwarden login,
  sync, attachments, organizations/collections, Send, passkeys, and real-time
  websocket notifications.
- **Open source:** licensed under AGPL-3.0-only; you can inspect, fork,
  modify, and redistribute under the license terms (see [LICENSE](LICENSE)).

## Brand assets

App icons (16–1024 px, `.ico`, `.icns`, Android mipmaps), logo/wordmark SVGs,
the 1280×630 Open Graph image, brand sheet, editable VectorCraft/FigCraft
masters and a reproduction script live in [assets/](assets/README.md). The
palette matches the dark GUI: charcoal canvas, neutral panels, thin gray
dividers and off-white marks (no blue gradients).

## Features

### Vault and items

- Single encrypted file (`vaulty-v1` JSON envelope): Argon2id key derivation +
  AES-256-GCM with a fresh nonce on every save. Atomic writes and `0600`
  permissions on Unix.
- Item kinds: login, secure note, card, identity, SSH key.
- Folders, favourites, custom fields (text/hidden), password history (newest
  100 entries, recorded on password changes), TOTP (`otpauth://` or base32).
- Local attachments stored encrypted inside the vault; remote attachments use
  the Bitwarden v2 attachment API.
- FIDO2 passkey credential storage, sync and Bitwarden JSON import/export
  (view/export only; no browser assertion yet).
- Organizations/collections: pulls org ciphers and collections, decrypts org
  keys with the account RSA key (RSA-OAEP), and pushes local org ciphers with
  `organizationId` + `collectionIds`. Local collections can be managed in the
  GUI; collections returned by the server refresh on sync.

### CLI (`vaulty`)

Full command set: `init`, `import`, `list`, `search`, `get`, `add`, `edit`,
`delete`, `folders`, `collections`, `passkeys`, `history`, `attach`,
`attachments`, `download`, `detach`, `generate`, `register`, `login`, `sync`,
`watch`, `send`, `passwd`, `export`, `update`, `biometric`. See
[docs/CLI.md](docs/CLI.md) for the reference and examples.

### GUI (`vaulty-gui`)

- Create/unlock vault; optional "remember master password in system keychain"
  and "Unlock with biometrics" (Linux `fprintd`, Windows Hello).
- Sidebar search, folder filter, collection filter, favourites, new folder,
  "Manage collections" (create, rename, update org id, delete with
  confirmation), item list.
- Editor for every item kind; collection assignment checkboxes; custom fields;
  attachments (attach, save to path, detach); passkey list.
- Password-history editor: add, edit date/password, restore an old password,
  remove one entry, or clear history (saved with the item).
- Copy username/password/URL/TOTP with 30-second clipboard auto-clear.
- Push+pull sync section with 2FA provider selector:
  - code providers (TOTP, email, YubiKey OTP, recovery code)
  - WebAuthn security key ("Verify with security key & Sync")
  - Duo OIDC (open AuthUrl, paste redirect URL / `code|state`)
- WebSocket auto-sync toggle (non-2FA accounts).
- Updates: automatic GitHub Releases check on unlock; "Updates" panel shows
  the new version and a "Download & install update" button (downloads, verifies
  `SHA256SUMS.txt`, replaces binaries and restarts; Windows launches the
  installer). No CLI command needed.
- Bitwarden Send panel (list, delete, create text, create file).
- Import/export, change master password, manual lock, 5-minute inactivity
  auto-lock, zeroize on lock/drop.

### Bitwarden / Vaultwarden sync

- Fresh login per sync; PBKDF2-SHA256 and Argon2id account KDFs.
- Pull all item types, folders, collections, password history, attachments and
  Send metadata; push local creates/edits/deletes with a three-way merge
  against the last sync fingerprint. Conflicts keep local and are counted.
- Deletions push as tombstones (`deletedDate`).
- Two-factor login: authenticator app (TOTP), email code, recovery code,
  YubiKey OTP, WebAuthn security key (CTAP2 over HID), Duo OIDC. Legacy Duo
  Web (pre-OIDC) is not supported.
- Real-time sync: `vaulty watch` connects to the notifications websocket
  (SignalR MessagePack handshake) and push-syncs on change notifications.
- No access token or master password is persisted; only server URL and email
  are stored in the encrypted vault.

### Bitwarden Send

- Text and file sends: `vaulty send list/create/create-file/delete`.
- Created sends print the full share link (`server/send/<accessId>#<key>`).
- Password protection uses Bitwarden's PBKDF2-HMAC-SHA256 proof (100,000
  rounds, salted with the raw send key).
- `vaulty send access <link>` opens a received text/file Send; file sends
  decrypt to `--output`.

### Mobile (Rust + egui)

- `mobile/` crate: Android NativeActivity + desktop preview using the shared
  `vaulty` core. Edit/delete all item kinds, folders/collections, password
  history restore, custom fields, attachments, passkey view, text Send,
  search, and sync with code-based 2FA.
- Android debug APK builds with `cargo-apk` (SDK platform 30, NDK 27.2);
  release APK/AAB needs a signing keystore. iOS is pending because `eframe`
  has no official iOS backend. See [mobile/README.md](mobile/README.md).

### Browser extension

- `browser-extension/` is a Manifest V3 Chrome/Chromium extension for login
  autofill. It talks to the `vaulty-native` native messaging host over stdin
  and stdout. The host keeps the unlocked vault in process memory and never
  writes the master password to disk.
- Install with `browser-extension/install-native-host.sh <extension-id>`
  after loading the unpacked extension. Autofill only; browser passkey
  assertions are not implemented yet.

### Platform integration

- OS keychain unlock (service `vaulty`, keyed by vault path).
- Biometric gate: Linux `fprintd-verify`; Windows Hello via
  `UserConsentVerifier`; macOS via `LocalAuthentication` (JXA `osascript`
  bridge, not exercised on real Mac hardware here). `VAULTY_BIOMETRIC_COMMAND`
  is a test/custom override.
- Linux desktop entry/icon and per-user `install.sh`/`uninstall.sh`.
- macOS `.app` bundle script (`packaging/macos/build-app.sh`) and CI build on
  `macos-latest`.
- Windows Inno Setup installer script; optional Authenticode signing in CI.
- Update check: `vaulty update --repo owner/name` queries GitHub Releases and
  prints the latest version/assets (no self-replace).

## Requirements

- Rust stable 1.85+ (edition 2024; `rust-version = "1.85"` in `Cargo.toml`).
- Linux GUI build needs X11/OpenGL headers:
  `libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgl1-mesa-dev`.
- Windows GUI build needs the MSVC Rust toolchain and Visual Studio Build Tools
  ("Desktop development with C++").
- CLI-only build (`--no-default-features`) skips GUI dependencies.

## Quick start (Linux)

```sh
cargo build --release
./target/release/vaulty --help
./target/release/vaulty-gui
```

CLI only (no GUI dependencies):

```sh
cargo build --release --no-default-features
```

Install for the current user (binaries + desktop entry + icon, no sudo):

```sh
./packaging/install.sh        # default PREFIX=~/.local
./packaging/uninstall.sh      # removes binaries/desktop entry, keeps vaults
```

## Quick start (Windows)

```powershell
cargo build --release
.\target\release\vaulty.exe --help
.\target\release\vaulty-gui.exe
```

Build the installer with Inno Setup 6:

```powershell
iscc packaging\windows\vaulty.iss
# output: target\release\installer\Vaulty-0.2.1-setup.exe
```

See [packaging/windows/README.md](packaging/windows/README.md) for signing
details. Windows runtime behaviour is built in CI but has not been exercised
on the Linux development host.

## Vault location

Precedence: `--vault <path>` → `VAULTY_VAULT` → platform config directory
(`directories` crate `ProjectDirs` for `io.vaulty.Vaulty`, e.g.
`~/.config/vaulty/vault.vaulty` on Linux). The GUI also accepts a vault path
as its first argument and uses `VAULTY_VAULT` when set.

Master passwords are read from a hidden prompt, or from
`VAULTY_MASTER_PASSWORD` for scripts/tests. They are never accepted as
positional CLI arguments.

## CLI tour

```sh
export VAULTY_VAULT=~/vault.vaulty
vaulty init
vaulty add --name "GitHub" --username alice --url https://github.com --generate
vaulty list
vaulty get GitHub --field password
vaulty get GitHub --field totp
vaulty add --kind note --name "Recovery codes" --notes "...."
vaulty folders
vaulty export --output backup.json     # unencrypted; delete after use
vaulty passwd                          # rekey local vault
```

Server sync (self-hosted Vaultwarden or Bitwarden cloud):

```sh
vaulty register --server https://vault.example.com --email you@example.com --name "You"
vaulty login --server https://vault.example.com --email you@example.com
vaulty sync                            # push local changes + pull remote changes
vaulty sync --pull                     # pull only
vaulty watch --events 3                # realtime websocket watcher
```

For 2FA, Vaulty prompts for a code or uses the provider-specific flow (see
below). Use `--vault` or `VAULTY_VAULT` for a non-default vault.

Full command/flag reference: [docs/CLI.md](docs/CLI.md).

## Two-factor authentication

Supported providers:

| ID | Provider | CLI | GUI |
|----|----------|-----|-----|
| 0 | Authenticator app (TOTP) | code prompt / `VAULTY_TWO_FACTOR_CODE` | code field |
| 1 | Email code | request sent on first attempt; code prompt | code field |
| 2 | Duo (OIDC) | open `AuthUrl`, paste redirect URL / `code\|state` | AuthUrl button + redirect field |
| 3 | YubiKey OTP | code prompt | code field |
| 6 | Organization Duo (OIDC) | same as Duo | same as Duo |
| 7 | WebAuthn security key | CTAP2 HID assertion via `ctap-hid-fido2` | "Verify with security key & Sync" |
| 8 | Recovery code | code prompt | code field |

Environment variables: `VAULTY_TWO_FACTOR_CODE`, `VAULTY_TWO_FACTOR_PROVIDER`,
`VAULTY_FIDO_PIN` (security-key PIN if required), `VAULTY_DUO_REDIRECT`
(final redirect URL or `code|state`).

Legacy Duo Web (pre-OIDC) servers are not supported. WebAuthn/Duo flows are
implemented and unit-tested, but were not exercised against real security-key
hardware or a Duo tenant in the development environment.

## Security summary

- Cryptography uses established crates only: `argon2`, `aes-gcm`, `aes`, `cbc`,
  `hkdf`, `pbkdf2`, `hmac`, `sha1`, `sha2`, `rsa`, `zeroize`.
- Vault file: `vaulty-v1` envelope with Argon2id parameters/salt and
  AES-256-GCM nonce/ciphertext. Atomic write, `0600` on Unix; opening a vault
  with looser Unix permissions tightens it to `0600`.
- Bitwarden EncString `2.iv|ciphertext|mac`: AES-256-CBC/PKCS#7 +
  encrypt-then-MAC HMAC-SHA256. Attachments/Send files use
  `0x02 | iv(16) | mac(32) | ciphertext` with a 64-byte per-file key.
- Organization keys: RSA-OAEP (type 4 = SHA-1, type 3 = SHA-256) with the
  account private key stored as an EncString.
- HTTPS required for non-localhost servers; `http://` only for localhost (or
  `VAULTY_ALLOW_INSECURE_HTTP=1` for a trusted test endpoint).
- Secrets are zeroized on lock/drop and after use where ownership is local.
- `cargo audit` runs in CI (0 known advisories at time of writing).

Read [SECURITY.md](SECURITY.md) for the full threat model, reporting process,
hardening checklist, and known limits. This project has **not** had a
third-party security audit.

## Development

```sh
cargo fmt --all -- --check
cargo test --no-default-features      # CLI + crypto + sync tests
cargo test                            # includes GUI target
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --bin vaulty-gui -- -D warnings
cargo audit
cargo build --release
```

CI runs `audit.yml` on pushes/PRs and `release.yml` on `v*` tags.

## Contributing

Contributions are welcome. Good starting points:

- [Good first issues](https://github.com/Zer-0ne/vaulty/labels/good%20first%20issue)
- [Help wanted](https://github.com/Zer-0ne/vaulty/labels/help%20wanted)
- [Open issues](https://github.com/Zer-0ne/vaulty/issues)
- [Discussions](https://github.com/Zer-0ne/vaulty/discussions)
- [ROADMAP.md](ROADMAP.md) for planned work and known gaps

Quick workflow:

1. Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
   and [AGENTS.md](AGENTS.md).
2. Fork the repository and create a focused branch.
3. Make the change, add or update tests, and run the checks above.
4. Open a pull request using the repository PR template. Describe what
   changed, how you tested it, and any limits that remain.
5. For security issues, use the private reporting path in
   [SECURITY.md](SECURITY.md). For setup help, see [SUPPORT.md](SUPPORT.md).

Vaulty is licensed under AGPL-3.0-only. You may use, study, fork, modify, and
redistribute it under the terms of that license. By contributing, you agree
your contribution is licensed under AGPL-3.0-only; no CLA is required.

## Release and signing

Tags `v*` build Linux/Windows binaries and the Windows installer, then publish
a GitHub Release with:

- `vaulty-linux-x86_64.tar.gz`
- `vaulty-windows-x86_64.zip`
- `Vaulty-0.2.1-setup.exe` (from Inno Setup)
- `vaulty-macos-<arch>.tar.gz` (`Vaulty.app` bundle)
- `SHA256SUMS.txt` (and `SHA256SUMS.txt.asc` when GPG signing is configured)

Optional repository secrets (never commit certificates/keys):

- `WINDOWS_CERT_PFX_BASE64` + `WINDOWS_CERT_PASSWORD` — Authenticode signing
  of `vaulty.exe`, `vaulty-gui.exe` and the installer.
- `GPG_PRIVATE_KEY` (+ optional `GPG_PASSPHRASE`) — detached-armor signature
  for `SHA256SUMS.txt`.

Without these secrets, artifacts are unsigned. Verify downloads with
`sha256sum -c SHA256SUMS.txt` (or `shasum -a 256 -c`) and
`gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt` when a `.asc` exists. Full
process: [docs/RELEASE.md](docs/RELEASE.md).

## What is not included yet

- Browser passkey assertions (WebAuthn sign-in on websites). The extension
  implements login autofill only; stored passkeys are viewable in desktop/CLI.
- iOS mobile app (Android debug APK and desktop-preview mobile crate exist;
  iOS needs a separate UI shell).
- Mobile OS keychain/biometric unlock, WebAuthn/Duo 2FA, QR import, and real
  device testing. Android debug APK is built locally; release APK needs a
  keystore.
- Legacy Duo Web (pre-OIDC) 2FA.
- Third-party security audit and reproducible-build verification.
- Live-tested Bitwarden cloud/Argon2id accounts (live tests used Vaultwarden
  1.37.x with PBKDF2 accounts); Windows runtime verification.

## License and third-party code

Vaulty is licensed under AGPL-3.0-only; see [LICENSE](LICENSE). You may use,
study, fork, modify, and redistribute it under the license terms, including
network use under AGPL Section 13. Closed-source reuse and proprietary
redistribution are not allowed. Vendored `vendor/ctap-hid-fido2` remains
MIT-licensed (see [THIRD_PARTY.md](THIRD_PARTY.md)); other dependencies retain
their own licenses.
