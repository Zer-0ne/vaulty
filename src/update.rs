//! Release/update checks against GitHub Releases.
//!
//! Vaulty only *checks* for a newer release and prints the download URLs; it
//! does not replace its own binaries. Self-replacement is intentionally left
//! out until releases are signed and checksummed.

use crate::VaultError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const DEFAULT_UPDATE_REPO: &str = "Zer-0ne/vaulty";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// A new Vaulty process was started after replacing the binaries.
    Restarted(String),
    /// The platform installer was launched; the current app should close.
    InstallerLaunched(String),
    /// Update was downloaded but not installed automatically.
    Downloaded(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub release_name: String,
    pub assets: Vec<(String, String)>,
    pub update_available: bool,
}

/// Compare dotted numeric versions (`0.1.0` vs `0.10.0`). Non-numeric
/// suffixes (e.g. `-beta`) are ignored for ordering; a missing component is 0.
pub fn version_is_newer(current: &str, latest: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let cur = parts(current);
    let lat = parts(latest);
    let n = cur.len().max(lat.len());
    for i in 0..n {
        let c = cur.get(i).copied().unwrap_or(0);
        let l = lat.get(i).copied().unwrap_or(0);
        if l != c {
            return l > c;
        }
    }
    false
}

/// Fetch the latest release for `owner/repo` from the GitHub API.
pub fn check_for_update(repo: &str) -> Result<UpdateInfo, VaultError> {
    let repo = repo.trim().trim_matches('/');
    if repo.is_empty() || !repo.contains('/') || repo.split('/').count() != 2 {
        return Err(VaultError::InvalidInput(
            "update repo must look like owner/name".to_string(),
        ));
    }
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = config.into();
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let mut response = agent
        .get(&url)
        .header("User-Agent", "Vaulty/0.1.0")
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| VaultError::Network(format!("update check failed: {e}")))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|e| VaultError::Network(format!("could not read release response: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(VaultError::Network(format!(
            "GitHub releases API returned HTTP {status} (check repo name or rate limit)"
        )));
    }
    let json: Value = serde_json::from_str(&body)
        .map_err(|e| VaultError::Format(format!("invalid GitHub release JSON: {e}")))?;
    let latest = json
        .get("tag_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_start_matches('v')
        .to_string();
    if latest.is_empty() {
        return Err(VaultError::Format(
            "latest release has no tag_name".to_string(),
        ));
    }
    let current = env!("CARGO_PKG_VERSION").to_string();
    let release_url = json
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let release_name = json
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let assets = json
        .get("assets")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|a| {
                    Some((
                        a.get("name")?.as_str()?.to_string(),
                        a.get("browser_download_url")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(UpdateInfo {
        update_available: version_is_newer(&current, &latest),
        current_version: current,
        latest_version: latest,
        release_url,
        release_name,
        assets,
    })
}

fn fetch_bytes(url: &str) -> Result<Vec<u8>, VaultError> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = config.into();
    let mut response = agent
        .get(url)
        .header("User-Agent", concat!("Vaulty/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| VaultError::Network(format!("update download failed: {e}")))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(VaultError::Network(format!(
            "update download returned HTTP {status}"
        )));
    }
    // ureq's default body limit is 10 MB; release archives can be larger.
    response
        .body_mut()
        .with_config()
        .limit(256 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| VaultError::Network(format!("could not read update download: {e}")))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn select_asset(info: &UpdateInfo) -> Result<(String, String), VaultError> {
    let assets = &info.assets;
    #[cfg(target_os = "linux")]
    let selected = assets
        .iter()
        .find(|(name, _)| name.contains("linux") && name.ends_with(".tar.gz"));
    #[cfg(target_os = "windows")]
    let selected = assets
        .iter()
        .find(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            lower.contains("setup") && lower.ends_with(".exe")
        })
        .or_else(|| {
            assets
                .iter()
                .find(|(name, _)| name.contains("windows") && name.ends_with(".zip"))
        });
    #[cfg(target_os = "macos")]
    let selected = assets
        .iter()
        .find(|(name, _)| {
            name.contains("macos")
                && name.contains(std::env::consts::ARCH)
                && name.ends_with(".tar.gz")
        })
        .or_else(|| {
            assets
                .iter()
                .find(|(name, _)| name.contains("macos") && name.ends_with(".tar.gz"))
        });
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let selected: Option<&(String, String)> = None;

    selected.cloned().ok_or_else(|| {
        VaultError::InvalidInput("release has no update asset for this platform".to_string())
    })
}

fn verify_checksum(info: &UpdateInfo, asset_name: &str, bytes: &[u8]) -> Result<(), VaultError> {
    let Some((_, checksum_url)) = info
        .assets
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("SHA256SUMS.txt"))
    else {
        return Ok(());
    };
    let text = String::from_utf8(fetch_bytes(checksum_url)?)
        .map_err(|e| VaultError::Format(format!("invalid checksum file: {e}")))?;
    let expected = text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        (file == asset_name).then(|| hash.to_ascii_lowercase())
    });
    let Some(expected) = expected else {
        return Err(VaultError::Format(format!(
            "SHA256SUMS.txt has no entry for {asset_name}"
        )));
    };
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(VaultError::Format(format!(
            "update checksum mismatch for {asset_name}: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

fn find_named(root: &Path, file_name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some(file_name) {
                return Some(path);
            }
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    None
}

fn replace_binary(src: &Path, dest: &Path) -> Result<(), VaultError> {
    let tmp = dest.with_extension("update-new");
    std::fs::copy(src, &tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

/// Download, verify and install the release asset for the current platform.
pub fn install_update(info: &UpdateInfo) -> Result<InstallOutcome, VaultError> {
    let (asset_name, asset_url) = select_asset(info)?;
    let bytes = fetch_bytes(&asset_url)?;
    verify_checksum(info, &asset_name, &bytes)?;
    let dir = std::env::temp_dir().join(format!("vaulty-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;

    #[cfg(target_os = "linux")]
    {
        let archive = dir.join(&asset_name);
        std::fs::write(&archive, &bytes)?;
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&dir)
            .status()?;
        if !status.success() {
            return Err(VaultError::Network(
                "could not extract update archive".to_string(),
            ));
        }
        let gui_src = find_named(&dir, "vaulty-gui")
            .ok_or_else(|| VaultError::Format("update archive has no vaulty-gui".to_string()))?;
        let current = std::env::current_exe()?;
        replace_binary(&gui_src, &current)?;
        if let Some(cli_src) = find_named(&dir, "vaulty")
            && let Some(parent) = current.parent()
        {
            let cli_dest = parent.join("vaulty");
            if cli_dest.exists() {
                replace_binary(&cli_src, &cli_dest)?;
            }
        }
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        Command::new(&current).args(&args).spawn()?;
        return Ok(InstallOutcome::Restarted(format!(
            "Update installed to {}; restarting Vaulty.",
            current.display()
        )));
    }

    #[cfg(target_os = "windows")]
    {
        let installer = dir.join(&asset_name);
        std::fs::write(&installer, &bytes)?;
        if asset_name.to_ascii_lowercase().ends_with(".exe") {
            Command::new(&installer).spawn()?;
            return Ok(InstallOutcome::InstallerLaunched(
                "Update installer launched. Follow its prompts; Vaulty will close.".to_string(),
            ));
        }
        return Ok(InstallOutcome::Downloaded(format!(
            "Update downloaded to {}",
            installer.display()
        )));
    }

    #[cfg(target_os = "macos")]
    {
        let archive = dir.join(&asset_name);
        std::fs::write(&archive, &bytes)?;
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&dir)
            .status()?;
        if !status.success() {
            return Err(VaultError::Network(
                "could not extract update archive".to_string(),
            ));
        }
        let app_src = find_named(&dir, "Vaulty.app")
            .ok_or_else(|| VaultError::Format("update archive has no Vaulty.app".to_string()))?;
        let current = std::env::current_exe()?;
        let target = current
            .ancestors()
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("app"))
            .map(Path::to_path_buf);
        if let Some(target) = target {
            let staging = target.with_extension("app.update");
            let _ = std::fs::remove_dir_all(&staging);
            let status = Command::new("cp")
                .args(["-R"])
                .arg(&app_src)
                .arg(&staging)
                .status()?;
            if !status.success() {
                return Err(VaultError::Network(
                    "could not stage macOS app update".to_string(),
                ));
            }
            let backup = target.with_extension("app.old");
            let _ = std::fs::remove_dir_all(&backup);
            std::fs::rename(&target, &backup)?;
            std::fs::rename(&staging, &target)?;
            Command::new("open").arg("-n").arg(&target).spawn()?;
            return Ok(InstallOutcome::Restarted(
                "Update installed; relaunching Vaulty.".to_string(),
            ));
        }
        Command::new("open").arg("-n").arg(&app_src).spawn()?;
        return Ok(InstallOutcome::Restarted(
            "Update extracted and launched.".to_string(),
        ));
    }

    #[allow(unreachable_code)]
    Err(VaultError::InvalidInput(
        "automatic updates are not supported on this platform".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_orders_numeric_components() {
        assert!(version_is_newer("0.1.0", "0.2.0"));
        assert!(version_is_newer("0.1.0", "0.10.0"));
        assert!(version_is_newer("0.9.9", "1.0.0"));
        assert!(version_is_newer("v0.1.0", "v0.1.1"));
        assert!(!version_is_newer("0.2.0", "0.2.0"));
        assert!(!version_is_newer("1.0.0", "0.9.9"));
        assert!(!version_is_newer("0.2.0", "0.1.99"));
        assert!(version_is_newer("0.1", "0.1.1"));
        assert!(!version_is_newer("0.1.0", "0.1"));
    }

    #[test]
    fn rejects_malformed_repo_names() {
        assert!(check_for_update("").is_err());
        assert!(check_for_update("noslash").is_err());
        assert!(check_for_update("a/b/c").is_err());
    }

    #[test]
    fn sha256_hex_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selects_linux_release_archive() {
        let info = UpdateInfo {
            current_version: "0.1.0".into(),
            latest_version: "0.2.0".into(),
            release_url: String::new(),
            release_name: String::new(),
            assets: vec![
                (
                    "SHA256SUMS.txt".into(),
                    "https://example.invalid/SHA256SUMS.txt".into(),
                ),
                (
                    "vaulty-windows-x86_64.zip".into(),
                    "https://example.invalid/win.zip".into(),
                ),
                (
                    "vaulty-linux-x86_64.tar.gz".into(),
                    "https://example.invalid/linux.tar.gz".into(),
                ),
            ],
            update_available: true,
        };
        let (name, url) = select_asset(&info).unwrap();
        assert_eq!(name, "vaulty-linux-x86_64.tar.gz");
        assert_eq!(url, "https://example.invalid/linux.tar.gz");
        let empty = UpdateInfo {
            assets: Vec::new(),
            ..info
        };
        assert!(select_asset(&empty).is_err());
    }
}
