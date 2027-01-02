//! Platform-independent Windows path parsing, DrvFS translation, and denylist checks.
//!
//! Avoids `std::path::Path` for Windows inputs so `\` separators and drive
//! letters behave identically on both Linux and Windows hosts.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Parsed absolute Windows drive path (`C:\dir\file`).
///
/// Rejects UNC paths (`\\server\share`), drive-relative paths, NUL bytes,
/// colon characters in segments, and `..` traversal above the drive root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WinPath {
    drive: char,
    segments: Vec<String>,
}

impl WinPath {
    /// Parses a Windows absolute path (`C:\...`, `C:/...`, or `\\?\C:\...`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Windows path is empty".to_string());
        }
        if trimmed.contains('\0') {
            return Err("Windows path contains NUL byte".to_string());
        }
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return Err("Windows path contains newline character".to_string());
        }

        let without_prefix = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
            rest
        } else if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
            return Err(format!("UNC paths are not allowed: {trimmed}"));
        } else {
            trimmed
        };

        let mut chars = without_prefix.chars();
        let drive_raw = chars
            .next()
            .ok_or_else(|| format!("missing drive letter in Windows path: {trimmed}"))?;
        if !drive_raw.is_ascii_alphabetic() {
            return Err(format!("invalid drive letter in Windows path: {trimmed}"));
        }
        if chars.next() != Some(':') {
            return Err(format!(
                "Windows path must be absolute with drive letter: {trimmed}"
            ));
        }
        match chars.next() {
            Some('\\') | Some('/') => {}
            None => {
                return Ok(Self {
                    drive: drive_raw.to_ascii_lowercase(),
                    segments: Vec::new(),
                });
            }
            Some(_) => {
                return Err(format!(
                    "drive-relative Windows paths are not allowed: {trimmed}"
                ));
            }
        }

        let tail: String = chars.collect();
        let mut segments: Vec<String> = Vec::new();
        for part in tail.split(['\\', '/']) {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if segments.pop().is_none() {
                    return Err(format!(
                        "Windows path escapes drive root via '..': {trimmed}"
                    ));
                }
                continue;
            }
            if part.contains(':') {
                return Err(format!(
                    "Windows path segment contains forbidden ':': {trimmed}"
                ));
            }
            segments.push(part.to_string());
        }

        Ok(Self {
            drive: drive_raw.to_ascii_lowercase(),
            segments,
        })
    }

    /// Returns the lowercase ASCII drive letter (`'c'`, `'d'`, ...).
    pub fn drive(&self) -> char {
        self.drive
    }

    /// Returns the normalized path segments beneath the drive root.
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Returns `true` if this path is a bare drive root (for example `C:\`).
    pub fn is_drive_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Returns the parent directory path, or `None` at the drive root.
    pub fn parent(&self) -> Option<Self> {
        if self.segments.is_empty() {
            return None;
        }
        let mut next = self.segments.clone();
        next.pop();
        Some(Self {
            drive: self.drive,
            segments: next,
        })
    }

    /// Returns the final filename segment, if any.
    pub fn file_name(&self) -> Option<&str> {
        self.segments.last().map(String::as_str)
    }

    /// Returns the lowercase file extension without leading `.`, if present.
    pub fn extension_lower(&self) -> Option<String> {
        let name = self.file_name()?;
        let (_, ext) = name.rsplit_once('.')?;
        if ext.is_empty() {
            return None;
        }
        Some(ext.to_ascii_lowercase())
    }

    /// Joins a relative Windows path fragment onto `self`.
    pub fn join_rel(&self, rel: &str) -> Result<Self, String> {
        let cleaned = rel.trim().trim_start_matches(['\\', '/']);
        if cleaned.contains('\0') {
            return Err("relative Windows path contains NUL byte".to_string());
        }
        let mut next = self.segments.clone();
        for part in cleaned.split(['\\', '/']) {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if next.pop().is_none() {
                    return Err(format!("relative path escapes drive root: {rel}"));
                }
                continue;
            }
            if part.contains(':') {
                return Err(format!("relative path contains forbidden ':': {rel}"));
            }
            next.push(part.to_string());
        }
        Ok(Self {
            drive: self.drive,
            segments: next,
        })
    }

    /// Returns `true` if `self` equals `ancestor` or lies strictly beneath it
    /// (ASCII case-insensitive comparison matching NTFS semantics).
    pub fn starts_with_ci(&self, ancestor: &WinPath) -> bool {
        if self.drive != ancestor.drive || self.segments.len() < ancestor.segments.len() {
            return false;
        }
        ancestor
            .segments
            .iter()
            .zip(self.segments.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Translates this Windows path to its WSL DrvFS mount path (`/mnt/<drive>/...`).
    pub fn to_wsl_drvfs(&self, mount_root: &str) -> Result<String, String> {
        let root = mount_root.trim_end_matches('/');
        if root.is_empty() || !root.starts_with('/') {
            return Err(format!("invalid WSL mount root: {mount_root}"));
        }
        if self.segments.is_empty() {
            return Ok(format!("{root}/{}", self.drive));
        }
        Ok(format!("{root}/{}/{}", self.drive, self.segments.join("/")))
    }

    /// Formats the path using canonical Windows backslash separators.
    pub fn to_windows_string(&self) -> String {
        let upper = self.drive.to_ascii_uppercase();
        if self.segments.is_empty() {
            return format!("{upper}:\\");
        }
        format!("{upper}:\\{}", self.segments.join("\\"))
    }
}

impl fmt::Display for WinPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_windows_string())
    }
}

/// Checks whether `candidate` references a sensitive Windows directory, hive,
/// or any ancestor directory containing a protected path.
///
/// Returns a static violation reason when blocked, or `None` if allowed.
pub fn is_sensitive_windows_path(
    candidate: &WinPath,
    user_profile: Option<&WinPath>,
    appdata: Option<&WinPath>,
    local_appdata: Option<&WinPath>,
) -> Option<&'static str> {
    if candidate.is_drive_root() {
        return Some("bare_drive_root_denied");
    }

    let lower: Vec<String> = candidate
        .segments()
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if lower.len() == 1
        && matches!(
            lower[0].as_str(),
            "windows" | "users" | "program files" | "program files (x86)" | "programdata"
        )
    {
        return Some("broad_os_root_denied");
    }
    if lower.len() == 2 && lower[0] == "users" {
        return Some("bare_user_profile_denied");
    }
    if lower.len() == 3 && lower[0] == "users" && lower[2] == "appdata" {
        return Some("bare_appdata_parent_denied");
    }
    if lower.len() == 4
        && lower[0] == "users"
        && lower[2] == "appdata"
        && matches!(lower[3].as_str(), "roaming" | "local" | "locallow")
    {
        return Some("bare_appdata_root_denied");
    }

    let mut protected: Vec<(WinPath, &'static str)> = Vec::new();
    let drive_root = WinPath {
        drive: candidate.drive(),
        segments: Vec::new(),
    };
    if let Ok(sys_cfg) = drive_root.join_rel(r"Windows\System32\config") {
        protected.push((sys_cfg, "windows_system32_config_denied"));
    }

    let mut profiles: Vec<WinPath> = Vec::new();
    if let Some(p) = user_profile {
        profiles.push(p.clone());
    }
    if lower.len() >= 2 && lower[0] == "users" {
        let inferred = WinPath {
            drive: candidate.drive(),
            segments: candidate.segments()[..2].to_vec(),
        };
        if !profiles
            .iter()
            .any(|p| p.starts_with_ci(&inferred) && inferred.starts_with_ci(p))
        {
            profiles.push(inferred);
        }
    }

    const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".azure", ".kube", ".gpg"];
    for prof in &profiles {
        for sdir in SECRET_DIRS {
            if let Ok(p) = prof.join_rel(sdir) {
                protected.push((p, "user_secret_directory_denied"));
            }
        }
        for app_root in [r"AppData\Roaming", r"AppData\Local"] {
            if let Ok(p) = prof.join_rel(&format!(r"{app_root}\Microsoft\Protect")) {
                protected.push((p, "windows_dpapi_protect_denied"));
            }
            if let Ok(p) = prof.join_rel(&format!(r"{app_root}\Microsoft\Credentials")) {
                protected.push((p, "windows_credentials_vault_denied"));
            }
            if let Ok(p) = prof.join_rel(&format!(r"{app_root}\Microsoft\Crypto")) {
                protected.push((p, "windows_crypto_keys_denied"));
            }
        }
    }

    for ad in [appdata, local_appdata].into_iter().flatten() {
        if let Ok(p) = ad.join_rel(r"Microsoft\Protect") {
            protected.push((p, "windows_dpapi_protect_denied"));
        }
        if let Ok(p) = ad.join_rel(r"Microsoft\Credentials") {
            protected.push((p, "windows_credentials_vault_denied"));
        }
        if let Ok(p) = ad.join_rel(r"Microsoft\Crypto") {
            protected.push((p, "windows_crypto_keys_denied"));
        }
    }

    // Block both descendants AND ancestors of every protected directory.
    for (prot, reason) in &protected {
        if candidate.starts_with_ci(prot) || prot.starts_with_ci(candidate) {
            return Some(reason);
        }
    }

    // Block DPAPI master keys and Credential Manager vaults anywhere under Microsoft/.
    for pair in lower.windows(2) {
        if pair[0] == "microsoft" && pair[1] == "protect" {
            return Some("windows_dpapi_protect_denied");
        }
        if pair[0] == "microsoft" && pair[1] == "credentials" {
            return Some("windows_credentials_vault_denied");
        }
        if pair[0] == "microsoft" && pair[1] == "crypto" {
            return Some("windows_crypto_keys_denied");
        }
    }

    None
}

/// Returns `true` when `candidate` is a bare Orca root or top-level container
/// (`Orca`, `Orca\chat-scratch`, `Orca\chat-visuals`, or `Orca\plugins`).
pub fn is_bare_orca_guarded_win_path(candidate: &WinPath, appdata: Option<&WinPath>) -> bool {
    let mut orca_roots: Vec<WinPath> = Vec::new();
    if let Some(ad) = appdata
        && let Ok(p) = ad.join_rel("Orca")
    {
        orca_roots.push(p);
    }
    let lower: Vec<String> = candidate
        .segments()
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if lower.len() >= 4 && lower[0] == "users" && lower[2] == "appdata" && lower[3] == "roaming" {
        let inferred = WinPath {
            drive: candidate.drive(),
            segments: candidate.segments()[..4].to_vec(),
        };
        if let Ok(p) = inferred.join_rel("Orca") {
            orca_roots.push(p);
        }
    }
    for orca_dir in &orca_roots {
        if !candidate.starts_with_ci(orca_dir) {
            continue;
        }
        let rel: Vec<String> = candidate.segments()[orca_dir.segments().len()..]
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        if rel.is_empty() {
            return true;
        }
        if rel.len() == 1 && matches!(rel[0].as_str(), "chat-scratch" | "chat-visuals" | "plugins")
        {
            return true;
        }
    }
    false
}

/// Parsed WSL UNC path (`\\wsl.localhost\<Distro>\...` or `\\wsl$\<Distro>\...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslUncPath {
    /// WSL distribution name referenced by the UNC path.
    pub distro: String,
    /// Normalized absolute POSIX path inside that distribution.
    pub posix_path: String,
}

/// Parses `\\wsl.localhost\<Distro>\...` and `\\wsl$\<Distro>\...` paths.
///
/// Returns `Ok(None)` for non-WSL paths so callers can continue with drive-path
/// or POSIX parsing, while failing loudly on malformed WSL UNC paths.
pub fn parse_wsl_unc_path(raw: &str) -> Result<Option<WslUncPath>, String> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("path contains forbidden control character".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with(r"\\wsl.localhost\") || lower.starts_with("//wsl.localhost/") {
        &trimmed[r"\\wsl.localhost\".len()..]
    } else if lower.starts_with(r"\\wsl$\") || lower.starts_with("//wsl$/") {
        &trimmed[r"\\wsl$\".len()..]
    } else {
        return Ok(None);
    };

    let mut parts = rest.split(['\\', '/']);
    let distro = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("WSL UNC path missing distro name: {trimmed}"))?;
    if distro == "." || distro == ".." || distro.contains(':') {
        return Err(format!("invalid distro name in WSL UNC path: {trimmed}"));
    }

    let mut segs = Vec::new();
    for part in parts {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if segs.pop().is_none() {
                return Err(format!("WSL UNC path escapes root via '..': {trimmed}"));
            }
            continue;
        }
        if part.contains(':') {
            return Err(format!(
                "WSL UNC path segment contains forbidden ':': {trimmed}"
            ));
        }
        segs.push(part);
    }
    let posix_path = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    };
    Ok(Some(WslUncPath {
        distro: distro.to_string(),
        posix_path,
    }))
}

/// Normalizes an absolute POSIX path (`/...`), rejecting NULs, newlines, colons,
/// and `..` traversal above `/`.
pub fn normalize_posix_guest_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return Err(format!("expected absolute POSIX path: {trimmed}"));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("POSIX path contains forbidden control character".to_string());
    }
    let mut segs = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if segs.pop().is_none() {
                return Err(format!("POSIX path escapes root via '..': {trimmed}"));
            }
            continue;
        }
        if part.contains(':') {
            return Err(format!(
                "POSIX path segment contains forbidden ':': {trimmed}"
            ));
        }
        segs.push(part);
    }
    if segs.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

/// Converts a WSL DrvFS path (`/mnt/<drive>/...`) back into a [`WinPath`], if matched.
pub fn drvfs_to_win_path(posix_path: &str, mount_root: &str) -> Option<WinPath> {
    let norm = normalize_posix_guest_path(posix_path).ok()?;
    let root = mount_root.trim_end_matches('/');
    let prefix = format!("{root}/");
    let rest = norm.strip_prefix(&prefix)?;
    let mut parts = rest.splitn(2, '/');
    let drive_part = parts.next()?;
    if drive_part.len() != 1 {
        return None;
    }
    let drive_ch = drive_part.chars().next()?;
    if !drive_ch.is_ascii_alphabetic() {
        return None;
    }
    let tail = parts.next().unwrap_or("");
    let win_raw = if tail.is_empty() {
        format!("{}:\\", drive_ch.to_ascii_uppercase())
    } else {
        format!(
            "{}:\\{}",
            drive_ch.to_ascii_uppercase(),
            tail.replace('/', "\\")
        )
    };
    WinPath::parse(&win_raw).ok()
}

/// Checks whether a normalized POSIX path points at a sensitive system or user secret directory.
pub fn is_sensitive_posix_path(posix_path: &str) -> Option<&'static str> {
    let norm = match normalize_posix_guest_path(posix_path) {
        Ok(p) => p,
        Err(_) => return Some("invalid_posix_path"),
    };
    if norm == "/" {
        return Some("posix_root_denied");
    }
    for sys in ["/etc", "/root", "/proc", "/sys", "/dev"] {
        if norm == sys || norm.starts_with(&format!("{sys}/")) {
            return Some("posix_system_path_denied");
        }
    }
    let segs: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
    if segs.len() == 1 && matches!(segs[0], "home" | "sandbox" | "mnt") {
        return Some("broad_posix_root_denied");
    }
    const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".azure", ".kube", ".gpg"];
    if segs.len() >= 3 && segs[0] == "home" && SECRET_DIRS.contains(&segs[2]) {
        return Some("posix_user_secret_directory_denied");
    }
    if segs.len() == 2 && segs[0] == "home" {
        return Some("bare_posix_home_denied");
    }
    if segs.len() >= 2 && segs[0] == "sandbox" && SECRET_DIRS.contains(&segs[1]) {
        return Some("posix_user_secret_directory_denied");
    }
    None
}

/// Validates a POSIX or WSL DrvFS path (`/mnt/<drive>/...`) against both POSIX
/// and Windows sensitive-path and bare-Orca guards.
pub fn check_wsl_or_drvfs_mount_path(
    posix_path: &str,
    wsl_mount_root: &str,
    user_profile: Option<&WinPath>,
    appdata: Option<&WinPath>,
    local_appdata: Option<&WinPath>,
) -> Option<&'static str> {
    let norm = match normalize_posix_guest_path(posix_path) {
        Ok(p) => p,
        Err(_) => return Some("invalid_posix_path"),
    };
    let root = wsl_mount_root.trim_end_matches('/');
    if norm == root {
        return Some("wsl_mount_root_denied");
    }
    if let Some(reason) = is_sensitive_posix_path(&norm) {
        return Some(reason);
    }
    if let Some(win_path) = drvfs_to_win_path(&norm, wsl_mount_root) {
        if let Some(reason) =
            is_sensitive_windows_path(&win_path, user_profile, appdata, local_appdata)
        {
            return Some(reason);
        }
        if is_bare_orca_guarded_win_path(&win_path, appdata) {
            return Some("bare_orca_root_denied");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_paths_and_translates_to_drvfs() {
        let p = WinPath::parse(r"C:\Users\Alice\code\repo").expect("parse win path");
        assert_eq!(p.drive(), 'c');
        assert_eq!(p.to_windows_string(), r"C:\Users\Alice\code\repo");
        assert_eq!(
            p.to_wsl_drvfs("/mnt").expect("drvfs"),
            "/mnt/c/Users/Alice/code/repo"
        );

        let ext = WinPath::parse(r"\\?\D:/Apps/Tool/mytool.EXE").expect("parse extended");
        assert_eq!(ext.drive(), 'd');
        assert_eq!(ext.extension_lower().as_deref(), Some("exe"));
        assert_eq!(
            ext.to_wsl_drvfs("/mnt/").expect("drvfs"),
            "/mnt/d/Apps/Tool/mytool.EXE"
        );

        let normalized = WinPath::parse(r"C:\Users\Alice\..\Bob\proj").expect("normalize ..");
        assert_eq!(normalized.to_windows_string(), r"C:\Users\Bob\proj");
    }

    #[test]
    fn rejects_invalid_unc_and_traversal_paths() {
        assert!(WinPath::parse(r"\\server\share\dir").is_err());
        assert!(WinPath::parse(r"relative\path").is_err());
        assert!(WinPath::parse(r"C:relative").is_err());
        assert!(WinPath::parse(r"C:\a\..\..\escape").is_err());
        assert!(WinPath::parse(r"C:\bad:stream\file").is_err());
        assert!(WinPath::parse("C:\\bad\0path").is_err());
        assert!(WinPath::parse("C:\\bad\npath").is_err());
    }

    #[test]
    fn denylist_blocks_sensitive_windows_directories() {
        let profile = WinPath::parse(r"C:\Users\Alice").expect("profile");
        let appdata = WinPath::parse(r"C:\Users\Alice\AppData\Roaming").expect("appdata");
        let local = WinPath::parse(r"C:\Users\Alice\AppData\Local").expect("local");

        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\").expect("root"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_some()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\.ssh").expect("ssh"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_some()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\AppData\Roaming\Microsoft\Protect\S-1-5")
                    .expect("dpapi"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_some()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\AppData\Roaming\Microsoft\Credentials")
                    .expect("cred"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_some()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Windows\System32\config\SAM").expect("sam"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_some()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\code\project").expect("ok"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\AppData\Roaming\Orca\chat-scratch\abc123")
                    .expect("scratch"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );

        // Ancestors of protected paths must also be blocked.
        for ancestor in [
            r"C:\Users\Alice",
            r"C:\Users\Alice\AppData",
            r"C:\Users\Alice\AppData\Roaming",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Roaming\Microsoft",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
        ] {
            assert!(
                is_sensitive_windows_path(
                    &WinPath::parse(ancestor).expect("parse ancestor"),
                    Some(&profile),
                    Some(&appdata),
                    Some(&local),
                )
                .is_some(),
                "expected ancestor to be blocked: {ancestor}"
            );
        }
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Program Files\ToolX64").expect("tool dir"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );
        assert!(
            is_sensitive_windows_path(
                &WinPath::parse(r"C:\Users\Alice\code\my.app").expect("dotted dir"),
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );

        // Unified POSIX/DrvFS checker catches /mnt/c/... bypasses too.
        for blocked in [
            "/mnt",
            "/mnt/c",
            "/mnt/c/Users/Alice/.ssh",
            "/mnt/c/Users/Alice/AppData",
            "/mnt/c/Users/Alice/AppData/Roaming/Orca",
            "/mnt/c/Users/Alice/AppData/Roaming/Orca/chat-scratch",
            "/home",
            "/sandbox",
        ] {
            assert!(
                check_wsl_or_drvfs_mount_path(
                    blocked,
                    "/mnt",
                    Some(&profile),
                    Some(&appdata),
                    Some(&local),
                )
                .is_some(),
                "expected blocked DrvFS/POSIX path: {blocked}"
            );
        }
        assert!(
            check_wsl_or_drvfs_mount_path(
                "/mnt/c/Users/Alice/AppData/Roaming/Orca/chat-scratch/abc123",
                "/mnt",
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );
        assert!(
            check_wsl_or_drvfs_mount_path(
                "/mnt/c/Users/Alice/code/my.app",
                "/mnt",
                Some(&profile),
                Some(&appdata),
                Some(&local),
            )
            .is_none()
        );
    }

    #[test]
    fn parses_wsl_unc_posix_paths_and_drvfs_reverse_mapping() {
        let unc = parse_wsl_unc_path(r"\\wsl.localhost\Ubuntu\home\alice\proj")
            .expect("parse wsl unc")
            .expect("some unc");
        assert_eq!(unc.distro, "Ubuntu");
        assert_eq!(unc.posix_path, "/home/alice/proj");

        let unc2 = parse_wsl_unc_path(r"\\wsl$\Arch-WSL3\usr\local\bin\tool")
            .expect("parse wsl$")
            .expect("some unc2");
        assert_eq!(unc2.distro, "Arch-WSL3");
        assert_eq!(unc2.posix_path, "/usr/local/bin/tool");

        assert!(
            parse_wsl_unc_path(r"C:\Users\Alice")
                .expect("win path")
                .is_none()
        );
        assert!(parse_wsl_unc_path(r"\\wsl.localhost\Ubuntu\a\..\..\escape").is_err());

        let win = drvfs_to_win_path("/mnt/c/Program Files/Tool/app.exe", "/mnt").expect("reverse");
        assert_eq!(win.to_windows_string(), r"C:\Program Files\Tool\app.exe");
        assert!(drvfs_to_win_path("/usr/local/bin/app", "/mnt").is_none());

        assert!(is_sensitive_posix_path("/").is_some());
        assert!(is_sensitive_posix_path("/etc/shadow").is_some());
        assert!(is_sensitive_posix_path("/home/alice/.ssh").is_some());
        assert!(is_sensitive_posix_path("/home/alice").is_some());
        assert!(is_sensitive_posix_path("/home/alice/code/proj").is_none());
        assert!(is_sensitive_posix_path("/usr/local/bin/tool").is_none());
    }
}
