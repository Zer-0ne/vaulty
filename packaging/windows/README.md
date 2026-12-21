# Windows build and installer

Vaulty's Rust code is cross-platform; the Windows binaries are built in CI on
`windows-latest` (see `.github/workflows/release.yml`) or locally with the
Microsoft C++ Build Tools (MSVC) + Rust stable.

## Local build

1. Install Rust from <https://rustup.rs> (MSVC toolchain) and the Visual
   Studio Build Tools with "Desktop development with C++".
2. From the repository root:

   ```powershell
   cargo test --no-default-features
   cargo build --release
   ```

   Binaries: `target\release\vaulty.exe` (CLI) and
   `target\release\vaulty-gui.exe` (GUI).

## Build the installer

1. Install [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`iscc.exe`).
2. After `cargo build --release`:

   ```powershell
   iscc packaging\windows\vaulty.iss
   ```

   Output: `target\release\installer\Vaulty-0.1.0-setup.exe`.

The installer is per-user by default (`PrivilegesRequired=lowest`), installs
both binaries, Start Menu shortcuts, and an optional desktop shortcut. It does
not modify the registry beyond the uninstall entry and does not install a
service.

## Signing

The release workflow signs `vaulty.exe`, `vaulty-gui.exe` and the Inno Setup
installer when the repository secrets `WINDOWS_CERT_PFX_BASE64` (base64 PFX)
and `WINDOWS_CERT_PASSWORD` are configured. It uses `signtool sign /fd SHA256
/tr http://timestamp.digicert.com /td SHA256 ...` and skips signing when the
secrets are absent (unsigned artifacts). No certificate is stored in the
repository; keep the PFX in your secret store and rotate it if leaked.

## Vault location

`vaulty-gui` defaults to the platform data directory under the user profile
(`%APPDATA%\vaulty\vault.vaulty` via the `directories` crate). Vault files are
created with the user's profile ACL; other local users do not get access by
default. Use `--vault` (CLI) or the path prompt (GUI) to choose another
location on an encrypted disk.
