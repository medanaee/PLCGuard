//! Stable, cross-platform hardware identifier (Windows / macOS / Linux).
//!
//! Combines OS-level machine UUIDs with firmware/SMBIOS identifiers and hashes them
//! with SHA-256 into a compact, privacy-preserving 32-hex-character fingerprint.

use sha2::{Digest, Sha256};

/// Hashes non-empty hardware identifiers into a stable 32-hex-character machine ID.
pub fn fingerprint(parts: &[&str]) -> Option<String> {
    let clean: Vec<String> = parts
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty() && s != "none" && s != "default string" && s != "to be filled by o.e.m." && s != "00000000-0000-0000-0000-000000000000")
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"plcguard/hwid/v1\0");
    for p in clean {
        h.update(p.as_bytes());
        h.update(b"\0");
    }
    let d = h.finalize();
    Some(d[..16].iter().map(|b| format!("{b:02x}")).collect())
}

/// Returns a stable hardware ID unique to this physical machine.
pub fn machine_id() -> String {
    if let Some(id) = machine_id_os() {
        return id;
    }
    // Last-resort fallback (should never be reached on standard Windows/macOS/Linux).
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "unknown".into());
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    fingerprint(&[&host, os, arch]).unwrap_or_else(|| "00000000000000000000000000000000".into())
}

#[cfg(windows)]
fn machine_id_os() -> Option<String> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut parts: Vec<String> = vec![];

    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Cryptography") {
        if let Ok(v) = k.get_value::<String, _>("MachineGuid") {
            parts.push(format!("guid:{v}"));
        }
    }
    if let Ok(k) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001") {
        if let Ok(v) = k.get_value::<String, _>("HwProfileGuid") {
            parts.push(format!("hwprof:{v}"));
        }
    }
    if let Ok(bios) = hklm.open_subkey("HARDWARE\\DESCRIPTION\\System\\BIOS") {
        for key in ["SystemManufacturer", "SystemProductName", "BaseBoardManufacturer", "BaseBoardProduct", "BIOSReleaseDate"] {
            if let Ok(v) = bios.get_value::<String, _>(key) {
                if !v.trim().is_empty() {
                    parts.push(format!("{key}:{v}"));
                }
            }
        }
    }
    let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    fingerprint(&refs)
}

#[cfg(target_os = "macos")]
fn machine_id_os() -> Option<String> {
    let mut parts: Vec<String> = vec![];
    if let Some(t) = crate::fw::run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]) {
        for key in ["IOPlatformUUID", "IOPlatformSerialNumber"] {
            if let Some(val) = t.lines().find_map(|l| {
                if !l.contains(key) {
                    return None;
                }
                let (_, rest) = l.split_once('=')?;
                let v = rest.trim().trim_matches('"').trim();
                (!v.is_empty()).then(|| v.to_string())
            }) {
                parts.push(format!("{key}:{val}"));
            }
        }
    }
    if let Some(m) = crate::fw::run("sysctl", &["-n", "hw.model"]) {
        if !m.trim().is_empty() {
            parts.push(format!("model:{}", m.trim()));
        }
    }
    let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    fingerprint(&refs)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn machine_id_os() -> Option<String> {
    let mut parts: Vec<String> = vec![];
    for (tag, path) in [
        ("mid", "/etc/machine-id"),
        ("dbus", "/var/lib/dbus/machine-id"),
        ("uuid", "/sys/class/dmi/id/product_uuid"),
        ("serial", "/sys/class/dmi/id/product_serial"),
        ("board", "/sys/class/dmi/id/board_serial"),
        ("vendor", "/sys/class/dmi/id/sys_vendor"),
        ("product", "/sys/class/dmi/id/product_name"),
    ] {
        if let Ok(t) = std::fs::read_to_string(path) {
            let t = t.trim();
            if !t.is_empty() {
                parts.push(format!("{tag}:{t}"));
            }
        }
    }
    let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    fingerprint(&refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_distinct() {
        let a = fingerprint(&["guid:1111", "board:abc"]).unwrap();
        let b = fingerprint(&["guid:1111", "board:abc"]).unwrap();
        let c = fingerprint(&["guid:2222", "board:abc"]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn machine_id_runs_here() {
        let id = machine_id();
        assert_eq!(id.len(), 32);
        assert_eq!(id, machine_id());
    }
}
