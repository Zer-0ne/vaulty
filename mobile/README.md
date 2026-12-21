# Vaulty Mobile (Rust + egui)

A touch-friendly mobile client that shares the `vaulty` core crate (same
`vaulty-v1` encrypted vault, Bitwarden/Vaultwarden sync, TOTP, item model).

Current scope:

- create/unlock a vault (Argon2id + AES-256-GCM)
- search and browse items; edit, save, and delete every item kind
- folders and collections: assign, create, and filter
- password history: view and restore old passwords
- custom fields, attachments (attach, save, detach), passkeys (view)
- Bitwarden Send: list, delete, and create text sends
- push+pull sync with server URL/email/master password and code-based 2FA
  (TOTP/email/YubiKey/recovery; WebAuthn/Duo use the desktop GUI/CLI)

Not yet in mobile: OS keychain/biometric unlock, WebAuthn/Duo 2FA, QR import,
and full camera/QR scanning. Browser passkey assertions are also not part of
the mobile client.

## Desktop preview (Linux/macOS/Windows)

```sh
cargo run --manifest-path mobile/Cargo.toml
# or build release:
cargo build --manifest-path mobile/Cargo.toml --release
```

The preview is a portrait 420x820 window using the same UI code as the Android
entry point. Set `VAULTY_VAULT` to choose a vault file; otherwise the platform
config directory is used.

## Android

Android builds need the Android SDK + NDK and a Rust Android target. The
`android_main` entry point lives in `mobile/src/lib.rs` and uses
`eframe`/`winit`'s NativeActivity support (`android-native-activity` feature).

```sh
rustup target add aarch64-linux-android
cargo install cargo-apk
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/<version>"
cd mobile
cargo apk build --release
```

`[package.metadata.android]` in `mobile/Cargo.toml` sets package
`io.vaulty.mobile`, label `Vaulty`, portrait orientation, min SDK 24, target
SDK 34.

Local verification on this Linux host (2026-12-21): `cargo apk build` produced
and signed a debug APK with NDK 27.2 and Android platform 30 installed. The
debug APK is at `mobile/target/debug/apk/vaulty_mobile.apk`. A release APK/AAB
still needs your own signing keystore in `[package.metadata.android.signing.release]`;
never commit a keystore. Verify the APK on a device/emulator before shipping.

## iOS

`eframe` does not currently provide an official iOS backend, so iOS is **not**
supported by this crate yet. The `vaulty` core is platform-independent; an iOS
shell (for example a Swift/ObjC WebView or a future Dioxus/Slint UI) can reuse
it through a Rust static library/C FFI layer. This is tracked as pending work.

## Security notes

- Same `vaulty` core crypto and zeroization; mobile `Drop` zeroizes password
  fields.
- On Android, the vault path is user-selectable; store it in app-private
  storage (or an encrypted container) and do not enable cloud backup of the
  vault file unless you understand the risk.
- Screenshots/recents preview may capture the unlocked UI on mobile; Android
  `FLAG_SECURE` is not configured in this MVP. Add it before handling real
  secrets on shared devices.
- No biometric/OS keychain unlock in mobile yet; use the master password.
