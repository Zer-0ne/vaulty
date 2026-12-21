# macOS build and app bundle

Vaulty's Rust GUI uses `eframe`/`egui` and builds natively on macOS (Apple
Silicon and Intel). CI builds on `macos-latest`.

## Local build

Requirements: macOS 11+, Rust stable 1.85+ (via rustup), Xcode Command Line
Tools (`xcode-select --install`).

```sh
cargo test --no-default-features
cargo build --release
./target/release/vaulty --help
./target/release/vaulty-gui
```

## Build `Vaulty.app`

```sh
chmod +x packaging/macos/build-app.sh
./packaging/macos/build-app.sh            # builds release binaries + app bundle
# or, after a previous build:
./packaging/macos/build-app.sh --skip-build
open target/release/Vaulty.app
```

The bundle contains `vaulty-gui` (CFBundleExecutable), the `vaulty` CLI,
`Info.plist`, and README/SECURITY/THIRD_PARTY/LICENSE resources. The script
applies an ad-hoc `codesign --force --deep --sign -` when `codesign` is
available; this is not a Developer ID signature and does not notarize.

## Distribution / signing

For public distribution, sign with a Developer ID Application certificate and
notarize with `notarytool` (not configured in CI by default; it needs Apple
credentials and a certificate). The release workflow currently publishes the
macOS app bundle as an unsigned/ad-hoc-signed tarball.

Biometric unlock on macOS uses `LocalAuthentication` via an `osascript` JXA
bridge (`LAPolicyDeviceOwnerAuthenticationWithBiometrics`). This path is
implemented but has not been exercised on real Mac hardware in the Linux
development environment; `VAULTY_BIOMETRIC_COMMAND` can override the check.

Vaults default to the platform config directory (`ProjectDirs` for
`io.vaulty.Vaulty`, typically `~/Library/Application Support/io.vaulty.Vaulty/`
or the crate's config directory). Use `VAULTY_VAULT` or the GUI path argument
to choose another location.
