//! WebAuthn security-key 2FA and Duo OIDC helper flows.
//!
//! WebAuthn 2FA uses a CTAP2 security key over HID (the same key registered
//! with the Bitwarden/Vaultwarden account). Duo uses the OIDC authorization
//! URL returned by the server; the user completes the prompt in a browser and
//! pastes the final redirect URL (or `code|state`) back to Vaulty.

use crate::VaultError;
#[cfg(any(feature = "fido2", test))]
use base64::Engine as _;
#[cfg(feature = "fido2")]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(any(feature = "fido2", test))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[cfg(feature = "fido2")]
fn decode_b64url(input: &str) -> Result<Vec<u8>, VaultError> {
    B64URL
        .decode(input.trim().as_bytes())
        .or_else(|_| B64.decode(input.trim().as_bytes()))
        .map_err(|_| VaultError::InvalidInput("invalid base64url value".to_string()))
}

/// Compute the WebAuthn origin (`scheme://host[:port]`) for a server URL.
pub fn origin_from_server(server_url: &str) -> String {
    let trimmed = server_url.trim().trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        format!("{scheme}://{authority}")
    } else {
        trimmed.to_string()
    }
}

/// Build the WebAuthn clientDataJSON for a `webauthn.get` assertion.
pub fn client_data_json(challenge_b64url: &str, origin: &str) -> String {
    json!({
        "type": "webauthn.get",
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false
    })
    .to_string()
}

#[cfg(any(feature = "fido2", test))]
fn assertion_response_json(
    credential_id: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    client_data: &str,
) -> String {
    json!({
        "id": B64URL.encode(credential_id),
        "rawId": B64URL.encode(credential_id),
        "type": "public-key",
        "response": {
            "authenticatorData": B64URL.encode(auth_data),
            "clientDataJSON": B64URL.encode(client_data.as_bytes()),
            "signature": B64URL.encode(signature),
            "userHandle": Value::Null
        }
    })
    .to_string()
}

#[cfg(feature = "fido2")]
/// Perform a WebAuthn 2FA assertion with a CTAP2 security key using the
/// `PublicKeyCredentialRequestOptions` returned by the server, and return the
/// assertion JSON expected as `twoFactorToken`.
///
/// Set `VAULTY_FIDO_PIN` if the security key requires a PIN; otherwise user
/// verification is not requested (matching Bitwarden's default 2FA policy).
pub fn webauthn_2fa_assertion(options: &Value, server_url: &str) -> Result<String, VaultError> {
    let challenge_str = options
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Format("WebAuthn challenge missing from server".to_string()))?;
    let challenge = decode_b64url(challenge_str)?;
    let rpid = options
        .get("rpId")
        .or_else(|| options.get("rp_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VaultError::Format("WebAuthn rpId missing from server".to_string()))?;
    let origin = origin_from_server(server_url);
    let client_data = client_data_json(&B64URL.encode(&challenge), &origin);
    let credentials: Vec<Vec<u8>> = options
        .get("allowCredentials")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|c| {
                    let id = c.get("id").and_then(Value::as_str)?;
                    decode_b64url(id).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    if credentials.is_empty() {
        return Err(VaultError::InvalidInput(
            "WebAuthn 2FA options contain no allowCredentials; cannot select a security key credential"
                .to_string(),
        ));
    }
    let pin = std::env::var("VAULTY_FIDO_PIN")
        .ok()
        .filter(|p| !p.is_empty());
    let mut builder =
        ctap_hid_fido2::fidokey::GetAssertionArgsBuilder::new(rpid, client_data.as_bytes());
    for cred in &credentials {
        builder = builder.add_credential_id(cred);
    }
    builder = match &pin {
        Some(p) => builder.pin(p),
        None => builder.without_pin_and_uv(),
    };
    let args = builder.build();
    let cfg = ctap_hid_fido2::Cfg::init()
        .with_enable_log(false)
        .with_keep_alive_msg_to_stderr(true);
    let device = ctap_hid_fido2::FidoKeyHidFactory::create(&cfg)
        .map_err(|e| VaultError::Network(format!("security key not found: {e}")))?;
    let assertions = device
        .get_assertion_with_args(&args)
        .map_err(|e| VaultError::Network(format!("security key assertion failed: {e}")))?;
    let assertion = assertions
        .first()
        .ok_or_else(|| VaultError::Network("security key returned no assertion".to_string()))?;
    let credential_id = if assertion.credential_id.is_empty() {
        credentials[0].clone()
    } else {
        assertion.credential_id.clone()
    };
    let response = assertion_response_json(
        &credential_id,
        &assertion.auth_data,
        &assertion.signature,
        &client_data,
    );
    Ok(response)
}

#[cfg(not(feature = "fido2"))]
/// Fallback when Vaulty is built without the desktop `fido2` feature
/// (for example the Android/mobile core).
pub fn webauthn_2fa_assertion(_options: &Value, _server_url: &str) -> Result<String, VaultError> {
    Err(VaultError::InvalidInput(
        "WebAuthn security-key support is not built into this binary".to_string(),
    ))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Extract the `code|state` Duo token from a redirect URL or from a token
/// already in `code|state` form.
pub fn duo_token_from_input(input: &str) -> Result<String, VaultError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput(
            "Duo redirect URL or code|state is required".to_string(),
        ));
    }
    if let Some((code, state)) = trimmed.split_once('|')
        && !code.trim().is_empty()
        && !state.trim().is_empty()
        && !state.contains('|')
    {
        return Ok(format!("{}|{}", code.trim(), state.trim()));
    }
    let query = trimmed.split_once('?').map(|(_, q)| q).unwrap_or(trimmed);
    let query = query.split('#').next().unwrap_or(query);
    let mut code = String::new();
    let mut state = String::new();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k.trim() {
            "code" => code = percent_decode(v.trim()),
            "state" => state = percent_decode(v.trim()),
            _ => {}
        }
    }
    if code.is_empty() || state.is_empty() {
        return Err(VaultError::InvalidInput(
            "could not find code and state in the Duo redirect URL; paste the full URL from the browser address bar"
                .to_string(),
        ));
    }
    Ok(format!("{code}|{state}"))
}

/// Deterministic WebAuthn clientDataJSON hash helper (for tests/diagnostics).
pub fn client_data_hash(client_data: &str) -> Vec<u8> {
    Sha256::digest(client_data.as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_extraction_keeps_port_and_drops_path() {
        assert_eq!(
            origin_from_server("https://vault.example.com/"),
            "https://vault.example.com"
        );
        assert_eq!(
            origin_from_server("http://127.0.0.1:8222/sub/"),
            "http://127.0.0.1:8222"
        );
    }

    #[test]
    fn client_data_json_contains_expected_fields() {
        let json = client_data_json("abc", "https://vault.example.com");
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        assert_eq!(v["challenge"], "abc");
        assert_eq!(v["origin"], "https://vault.example.com");
        assert_eq!(v["crossOrigin"], false);
        assert_eq!(client_data_hash(&json).len(), 32);
    }

    #[test]
    fn assertion_json_has_vaultwarden_shape() {
        let json = assertion_response_json(
            b"cred-id",
            b"auth-data",
            b"sig",
            "{\"type\":\"webauthn.get\"}",
        );
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "public-key");
        assert_eq!(v["id"], v["rawId"]);
        assert_eq!(
            v["response"]["authenticatorData"],
            B64URL.encode(b"auth-data")
        );
        assert_eq!(
            v["response"]["clientDataJSON"],
            B64URL.encode(b"{\"type\":\"webauthn.get\"}")
        );
        assert_eq!(v["response"]["signature"], B64URL.encode(b"sig"));
        assert!(v["response"]["userHandle"].is_null());
    }

    #[test]
    fn duo_redirect_parsing() {
        assert_eq!(
            duo_token_from_input(
                "https://vault.example.com/duo-redirect-connector.html?client=web&code=abc123&state=xyz789"
            )
            .unwrap(),
            "abc123|xyz789"
        );
        assert_eq!(duo_token_from_input("abc|xyz").unwrap(), "abc|xyz");
        assert!(
            duo_token_from_input("https://vault.example.com/duo-redirect-connector.html").is_err()
        );
        assert!(duo_token_from_input("").is_err());
    }
}
