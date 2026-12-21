//! Platform biometric / user-presence verification for unlock.
//!
//! - Linux: `fprintd-verify` (Fingerprint reader via fprintd/PAM enrollment).
//! - Windows: Windows Hello via `UserConsentVerifier` (PowerShell WinRT call).
//! - `VAULTY_BIOMETRIC_COMMAND`: optional override command (exit 0 = verified),
//!   useful for testing or a custom platform helper.
//!
//! The biometric check only gates access to the OS-keychain-stored master
//! password; Vaulty never stores the password or a biometric template itself.

use crate::VaultError;
#[cfg(target_os = "macos")]
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(60);

fn find_in_path(program: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Name of the available biometric backend, if any.
pub fn biometric_backend() -> Option<&'static str> {
    if std::env::var_os("VAULTY_BIOMETRIC_COMMAND").is_some() {
        return Some("custom command");
    }
    #[cfg(target_os = "linux")]
    {
        if find_in_path("fprintd-verify").is_some() {
            return Some("fprintd fingerprint");
        }
    }
    #[cfg(target_os = "windows")]
    {
        return Some("Windows Hello");
    }
    #[cfg(target_os = "macos")]
    {
        if find_in_path("osascript").is_some() {
            return Some("macOS LocalAuthentication");
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        None
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        None
    }
}

fn run_with_timeout(mut child: std::process::Child) -> Result<bool, VaultError> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.success()),
            Ok(None) => {
                if start.elapsed() >= TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(VaultError::BiometricFailed(
                        "biometric verification timed out".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                return Err(VaultError::BiometricFailed(format!(
                    "could not wait for biometric prompt: {e}"
                )));
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_with_output_timeout(mut child: std::process::Child) -> Result<(bool, String), VaultError> {
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(VaultError::BiometricFailed(
                        "biometric verification timed out".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                return Err(VaultError::BiometricFailed(format!(
                    "could not wait for biometric prompt: {e}"
                )));
            }
        }
    };
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut out);
    }
    Ok((status.success(), out))
}

fn run_custom_command(cmd: &str) -> Result<bool, VaultError> {
    #[cfg(unix)]
    let child = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(windows)]
    let child = Command::new("cmd")
        .args(["/C", cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let child = child.map_err(|e| {
        VaultError::BiometricFailed(format!("could not run biometric command: {e}"))
    })?;
    run_with_timeout(child)
}

#[cfg(target_os = "linux")]
fn run_fprintd() -> Result<bool, VaultError> {
    let path = find_in_path("fprintd-verify").ok_or_else(|| {
        VaultError::BiometricUnavailable(
            "fprintd-verify not found; install fprintd and enroll a fingerprint".to_string(),
        )
    })?;
    let child = Command::new(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| VaultError::BiometricFailed(format!("could not start fprintd-verify: {e}")))?;
    run_with_timeout(child)
}

#[cfg(target_os = "windows")]
fn run_windows_hello(reason: &str) -> Result<bool, VaultError> {
    // Windows.Security.Credentials.UI.UserConsentVerifier via PowerShell's
    // WinRT projection. VAULTY_BIOMETRIC_REASON carries the prompt text so the
    // reason never needs shell quoting.
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]
$null = [Windows.Security.Credentials.UI.UserConsentVerifierAvailability, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]
$null = [Windows.Security.Credentials.UI.UserConsentVerificationResult, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await($op, $type) {
    $task = $asTaskGeneric.MakeGenericMethod($type).Invoke($null, @($op))
    $task.Wait(-1) | Out-Null
    $task.Result
}
$avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
if ($avail -ne [Windows.Security.Credentials.UI.UserConsentVerifierAvailability]::Available) { exit 2 }
$result = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($env:VAULTY_BIOMETRIC_REASON)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
if ($result -eq [Windows.Security.Credentials.UI.UserConsentVerificationResult]::Verified) { exit 0 } else { exit 1 }
"#;
    let child = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            SCRIPT,
        ])
        .env("VAULTY_BIOMETRIC_REASON", reason)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            VaultError::BiometricUnavailable(format!("could not start Windows Hello prompt: {e}"))
        })?;
    let ok = run_with_timeout(child)?;
    if ok {
        Ok(true)
    } else {
        Err(VaultError::BiometricFailed(
            "Windows Hello verification was cancelled or failed".to_string(),
        ))
    }
}

#[cfg(target_os = "macos")]
fn run_macos_local_auth(reason: &str) -> Result<(), VaultError> {
    // JXA bridge to LocalAuthentication (Touch ID / biometrics). Returns a
    // single status word so Rust can distinguish unavailable vs failed.
    const SCRIPT: &str = r#"
ObjC.import('LocalAuthentication');
ObjC.import('Foundation');
(function() {
  var env = $.NSProcessInfo.processInfo.environment;
  var reason = 'Unlock Vaulty';
  var r = env.objectForKey('VAULTY_BIOMETRIC_REASON');
  if (r) { reason = ObjC.unwrap(r); }
  var ctx = $.LAContext.alloc.init;
  var policy = 1; // LAPolicyDeviceOwnerAuthenticationWithBiometrics
  var err = Ref();
  if (!ctx.canEvaluatePolicyError(policy, err)) { return 'unavailable'; }
  var done = false;
  var ok = false;
  ctx.evaluatePolicyLocalizedReasonReply(policy, $(reason), function(success, error) {
    ok = success ? true : false;
    done = true;
  });
  var deadline = Date.now() + 60000;
  while (!done && Date.now() < deadline) {
    $.NSRunLoop.currentRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(0.1));
  }
  return ok ? 'ok' : 'fail';
})()
"#;
    let child = Command::new("osascript")
        .args(["-l", "JavaScript", "-e", SCRIPT])
        .env("VAULTY_BIOMETRIC_REASON", reason)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            VaultError::BiometricUnavailable(format!(
                "could not start macOS LocalAuthentication prompt: {e}"
            ))
        })?;
    let (success, out) = run_with_output_timeout(child)?;
    match out.trim() {
        "ok" if success => Ok(()),
        "unavailable" => Err(VaultError::BiometricUnavailable(
            "Touch ID / biometric authentication is not available on this Mac".to_string(),
        )),
        _ => Err(VaultError::BiometricFailed(
            "macOS biometric verification was cancelled or failed".to_string(),
        )),
    }
}

/// Ask the platform to verify the user biometrically (fingerprint / Windows
/// Hello). Returns `Ok(())` only when the platform reports success.
pub fn verify_biometric(reason: &str) -> Result<(), VaultError> {
    if let Ok(cmd) = std::env::var("VAULTY_BIOMETRIC_COMMAND") {
        if cmd.trim().is_empty() {
            return Err(VaultError::BiometricUnavailable(
                "VAULTY_BIOMETRIC_COMMAND is empty".to_string(),
            ));
        }
        return if run_custom_command(&cmd)? {
            Ok(())
        } else {
            Err(VaultError::BiometricFailed(
                "biometric command reported failure".to_string(),
            ))
        };
    }
    #[cfg(target_os = "linux")]
    {
        let _ = reason;
        if run_fprintd()? {
            Ok(())
        } else {
            Err(VaultError::BiometricFailed(
                "fingerprint verification failed or was cancelled".to_string(),
            ))
        }
    }
    #[cfg(target_os = "windows")]
    {
        run_windows_hello(reason).and_then(|ok| {
            if ok {
                Ok(())
            } else {
                Err(VaultError::BiometricFailed(
                    "Windows Hello verification failed".to_string(),
                ))
            }
        })
    }
    #[cfg(target_os = "macos")]
    {
        run_macos_local_auth(reason)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = reason;
        Err(VaultError::BiometricUnavailable(
            "no biometric backend is implemented for this platform".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_program_is_not_found() {
        assert!(find_in_path("vaulty-definitely-not-a-real-program-xyz").is_none());
    }
}
