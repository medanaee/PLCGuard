//! Offline mode. With a TA's approval a student runs the exam without a network: Wi-Fi, Ethernet and
//! Bluetooth have to be off. State is checked and logged all the time (hash-chained, so editing is
//! visible); at the end the log is sealed with the app key and saved, and sent to the TAs as soon as
//! the machine is online again.

use plcguard_core::crypto::{open, seal, Nonce12};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use sysinfo::Networks;

const AAD: &[u8] = b"plcguard/offline-log/v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub ts_ms: i64,
    /// "start" | "check" | "event" | "end"
    pub kind: String,
    pub detail: String,
    /// true when something that gives network access was found switched on
    pub online: bool,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogFile {
    pub student_id: String,
    pub session: String,
    pub started_ms: i64,
    pub ended_ms: i64,
    pub entries: Vec<Entry>,
}

fn link(prev: &str, ts: i64, kind: &str, detail: &str, online: bool) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(ts.to_be_bytes());
    h.update(kind.as_bytes());
    h.update([0]);
    h.update(detail.as_bytes());
    h.update([online as u8]);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
pub struct Log {
    pub entries: Vec<Entry>,
}

impl Log {
    pub fn push(&mut self, ts_ms: i64, kind: &str, detail: &str, online: bool) {
        let prev = self.entries.last().map(|e| e.hash.clone()).unwrap_or_default();
        let hash = link(&prev, ts_ms, kind, detail, online);
        self.entries.push(Entry { ts_ms, kind: kind.into(), detail: detail.into(), online, hash });
    }
}

/// Every entry must hash correctly on top of the previous one.
pub fn verify_chain(entries: &[Entry]) -> bool {
    let mut prev = String::new();
    for e in entries {
        if e.hash != link(&prev, e.ts_ms, &e.kind, &e.detail, e.online) {
            return false;
        }
        prev = e.hash.clone();
    }
    true
}

/// nonce(12) ‖ ciphertext
pub fn seal_log(key: &[u8; 32], f: &LogFile) -> Vec<u8> {
    let plain = serde_json::to_vec(f).expect("serialisable");
    let (n, ct) = seal(key, AAD, &plain);
    let mut out = n.0.to_vec();
    out.extend(ct);
    out
}

pub fn open_log(key: &[u8; 32], blob: &[u8]) -> Option<LogFile> {
    if blob.len() < 13 {
        return None;
    }
    let n: [u8; 12] = blob[..12].try_into().ok()?;
    let plain = open(key, AAD, &Nonce12(n), &blob[12..]).ok()?;
    serde_json::from_slice(&plain).ok()
}

// ----------------------------------------------------------------- what is switched on

pub(crate) fn ignorable(name: &str) -> bool {
    let n = name.to_lowercase();
    ["loopback", "vethernet", "virtualbox", "vmware", "hyper-v", "wsl", "docker", "isatap", "teredo", "pseudo", "veth", "br-", "virbr", "vmnet", "lo"]
        .iter()
        .any(|x| n == *x || (x.len() > 3 && n.contains(x)))
}

/// Everything found that could give this machine network access. Empty = fully offline.
pub fn network_on() -> Vec<String> {
    let mut found = vec![];
    let nets = Networks::new_with_refreshed_list();
    for (name, data) in nets.iter() {
        if ignorable(name) {
            continue;
        }
        let live = data.ip_networks().iter().any(|n| match n.addr {
            IpAddr::V4(v) => !v.is_loopback() && !v.is_link_local() && !v.is_unspecified(),
            IpAddr::V6(v) => !v.is_loopback() && (v.segments()[0] & 0xffc0) != 0xfe80 && !v.is_unspecified(),
        });
        if live {
            found.push(format!("رابط شبکه فعال است: {name}"));
        }
    }
    found.extend(bluetooth_on());
    found.extend(radios_on());
    found
}

#[cfg(target_os = "linux")]
fn rfkill(kind: &str) -> bool {
    let Ok(rd) = std::fs::read_dir("/sys/class/rfkill") else { return false };
    rd.flatten().any(|e| {
        let p = e.path();
        let rd = |f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default().trim().to_string();
        rd("type") == kind && rd("soft") == "0" && rd("hard") == "0"
    })
}

#[cfg(target_os = "linux")]
fn bluetooth_on() -> Vec<String> {
    if rfkill("bluetooth") { vec!["بلوتوث روشن است".into()] } else { vec![] }
}
#[cfg(target_os = "linux")]
fn radios_on() -> Vec<String> {
    if rfkill("wlan") { vec!["رادیوی وای‌فای روشن است".into()] } else { vec![] }
}

#[cfg(target_os = "macos")]
fn bluetooth_on() -> Vec<String> {
    let t = crate::fw::run("defaults", &["read", "/Library/Preferences/com.apple.Bluetooth", "ControllerPowerState"]).unwrap_or_default();
    if t.trim() == "1" { vec!["بلوتوث روشن است".into()] } else { vec![] }
}
#[cfg(target_os = "macos")]
fn radios_on() -> Vec<String> {
    let t = crate::fw::run("networksetup", &["-getairportpower", "en0"]).unwrap_or_default();
    if t.contains(": On") { vec!["وای‌فای روشن است".into()] } else { vec![] }
}

#[cfg(windows)]
fn bluetooth_on() -> Vec<String> {
    // a Bluetooth network connection (PAN / tethering) that is up; the radio itself cannot be read reliably
    let t = crate::fw::run(
        "powershell",
        &["-NoProfile", "-Command", "@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like '*Bluetooth*' -and $_.Status -eq 'Up' }).Count"],
    )
    .unwrap_or_default();
    if t.trim().parse::<u32>().unwrap_or(0) > 0 { vec!["اتصال شبکه‌ی بلوتوث فعال است".into()] } else { vec![] }
}
#[cfg(windows)]
fn radios_on() -> Vec<String> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> LogFile {
        let mut l = Log::default();
        l.push(1, "start", "", false);
        l.push(2, "check", "", false);
        l.push(3, "event", "رابط شبکه فعال است: Wi-Fi", true);
        l.push(4, "end", "", false);
        LogFile { student_id: "810101234".into(), session: "s".into(), started_ms: 1, ended_ms: 4, entries: l.entries }
    }

    #[test]
    fn chain_detects_editing() {
        let f = sample();
        assert!(verify_chain(&f.entries));
        let mut t = f.entries.clone();
        t[2].online = false; // hide the moment the Wi-Fi was on
        assert!(!verify_chain(&t));
        let mut d = f.entries.clone();
        d.remove(2); // delete an entry
        assert!(!verify_chain(&d));
    }

    #[test]
    fn sealed_log_roundtrip_and_wrong_key() {
        let key = plcguard_core::crypto::student_key("ABCD-EFGH", "810101234");
        let blob = seal_log(&key, &sample());
        let back = open_log(&key, &blob).expect("opens");
        assert_eq!(back.entries.len(), 4);
        assert!(open_log(&plcguard_core::crypto::student_key("ABCD-EFGH", "810101235"), &blob).is_none());
        let mut bad = blob.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(open_log(&key, &bad).is_none());
    }

    #[test]
    fn network_check_runs_here() {
        let _ = network_on();
    }
}
