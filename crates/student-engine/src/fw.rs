//! Confining the machine with the operating system's own packet filter.
//!
//! Everything is blocked except: the TA(s), the allowed sites (resolved to addresses),
//! the system DNS servers, DHCP, loopback and link-local/multicast. Forwarded traffic
//! (virtual machines behind NAT) is blocked completely.
//!
//! * Windows – Windows Filtering Platform, *dynamic* session: the filters belong to this
//!   process and vanish when it exits or crashes, so the internet comes back by itself.
//! * Linux – an own nftables table `inet plcguard`.
//! * macOS – the pf anchor `com.apple/plcguard`.
//!   On Linux/macOS a tiny watchdog process removes the rules if the app dies.

use std::net::IpAddr;
use std::process::{Command, Stdio};

#[cfg(windows)]
#[path = "fw_win.rs"]
mod imp;
#[cfg(unix)]
#[path = "fw_unix.rs"]
mod imp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Net {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Net {
    pub fn host(ip: IpAddr) -> Net {
        Net { ip, prefix: if ip.is_ipv4() { 32 } else { 128 } }
    }
    /// "1.2.3.4", "10.0.0.0/24", "2001:db8::/32"
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        match s.split_once('/') {
            Some((a, p)) => {
                let ip: IpAddr = a.trim().parse().ok()?;
                let prefix: u8 = p.trim().parse().ok()?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                (prefix <= max).then_some(Net { ip, prefix })
            }
            None => s.parse::<IpAddr>().ok().map(Net::host),
        }
    }
    pub fn is_host(&self) -> bool {
        self.prefix == if self.ip.is_ipv4() { 32 } else { 128 }
    }
    pub fn text(&self) -> String {
        if self.is_host() { self.ip.to_string() } else { format!("{}/{}", self.ip, self.prefix) }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rules {
    /// Allowed destinations (TA, allowed sites).
    pub allow: Vec<Net>,
    /// DNS servers that may be asked (port 53 only).
    pub dns: Vec<IpAddr>,
}

pub struct Firewall(imp::Backend);

impl Firewall {
    /// Needs administrator / root. Replaces any earlier rules of ours.
    pub fn enable(rules: &Rules) -> Result<Firewall, String> {
        imp::Backend::enable(rules).map(Firewall)
    }
    pub fn update(&mut self, rules: &Rules) -> Result<(), String> {
        self.0.update(rules)
    }
    /// Are our rules still in place? (someone may have removed them)
    pub fn active(&self) -> bool {
        self.0.active()
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.0.disable();
    }
}

pub fn is_admin() -> bool {
    imp::is_admin()
}

/// Removes anything an earlier (crashed) run may have left behind. Always safe to call.
pub fn cleanup_leftovers() {
    imp::cleanup_leftovers()
}

/// Starts the helper that removes the rules if this process dies (Linux/macOS; no-op on Windows,
/// where the filters disappear with the process).
pub fn spawn_watchdog() {
    imp::spawn_watchdog()
}

/// Body of the helper process (`--fw-watchdog <pid>`).
pub fn run_watchdog(parent_pid: u32) {
    imp::run_watchdog(parent_pid)
}

/// DNS servers configured on this machine.
pub fn system_dns() -> Vec<IpAddr> {
    imp::system_dns()
}

pub(crate) fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

pub(crate) fn parse_ips(text: &str) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = vec![];
    for tok in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim().trim_matches(|c| c == '[' || c == ']');
        let t = t.split('%').next().unwrap_or(t); // drop IPv6 zone ids
        if let Ok(ip) = t.parse::<IpAddr>() {
            if !v.contains(&ip) {
                v.push(ip);
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_parsing() {
        assert_eq!(Net::parse("10.1.2.3").unwrap().prefix, 32);
        assert_eq!(Net::parse("10.1.2.0/24").unwrap().text(), "10.1.2.0/24");
        assert_eq!(Net::parse("2001:db8::/32").unwrap().prefix, 32);
        assert!(Net::parse("10.1.2.0/40").is_none());
        assert!(Net::parse("elearn.ut.ac.ir").is_none());
    }

    #[test]
    fn dns_text_parsing() {
        let v = parse_ips("8.8.8.8 1.1.1.1\r\nfe80::1%12 8.8.8.8");
        assert_eq!(v.len(), 3);
    }

    #[test]
    fn cleanup_is_harmless_without_rules() {
        cleanup_leftovers();
    }
}
