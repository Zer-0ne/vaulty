# Vaulty browser extension (autofill)

A Manifest V3 extension for Chrome/Chromium that fills login fields from a local Vaulty vault through a native messaging host.

## Files

- `manifest.json`, `background.js`, `content.js`, `popup.html`, `popup.css`, `popup.js` are the extension.
- `install-native-host.sh` installs the `vaulty-native` binary and the Chrome native messaging manifest.
- `../src/bin/vaulty-native.rs` is the host. It keeps the unlocked vault in process memory only and never writes the master password to disk.

## Install

1. Build the host and install it with the extension ID:

   ```sh
   cargo build --release --bin vaulty-native
   ./browser-extension/install-native-host.sh <chrome-extension-id>
   ```

2. Open `chrome://extensions`, enable Developer mode, choose "Load unpacked", and select `browser-extension/`.
3. Copy the extension ID shown on the card and run `install-native-host.sh` with that ID if you did not already.
4. Reload the extension.

The host manifest is written to the Chrome, Chromium, and Brave native messaging directories under `~/.config`. Firefox is not covered by this install script.

## Use

1. Open a login page and click the Vaulty toolbar button.
2. Enter the vault path and master password, then choose Unlock.
3. Pick a matching login and click Fill login.

The popup matches items by URL host. If an item has no URL, it is not offered for a specific page. The content script fills the first visible password field and the nearest username/email field.

## Limits

- This extension implements password autofill only.
- WebAuthn/passkey assertions in the browser are not implemented. Stored passkeys can still be viewed in the desktop app and CLI.
- Native messaging works with the desktop `vaulty-native` binary. It does not talk to a remote server.
- The extension keeps the native host process alive while Chrome keeps the messaging port open. Lock the vault from the desktop app or close the extension/browser to drop the in-memory key.
