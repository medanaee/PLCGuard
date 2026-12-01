//! Cross-platform connection polling (Windows / macOS / Linux) using the OS
//! socket tables. Fallback mode that needs no elevated rights.

use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Clone, Debug)]
pub struct Conn {
    pub ip: IpAddr,
    pub port: u16,
    pub pid: u32,
    pub process: String,
}

pub struct Scanner {
    sys: System,
}
impl Scanner {
    pub fn new() -> Self {
        Scanner { sys: System::new() }
    }

    /// All established TCP connections with a non-local peer address.
    pub fn scan(&mut self) -> Vec<Conn> {
        let infos = match get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) {
            Ok(v) => v,
            Err(_) => return vec![],
        };
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut out = vec![];
        for si in infos {
            if let ProtocolSocketInfo::Tcp(t) = si.protocol_socket_info {
                if t.state != TcpState::Established || is_local(&t.remote_addr) {
                    continue;
                }
                let pid = si.associated_pids.first().copied().unwrap_or(0);
                let process = self
                    .sys
                    .process(Pid::from_u32(pid))
                    .map(|p| p.name().to_string_lossy().to_string())
                    .unwrap_or_else(|| "?".into());
                out.push(Conn { ip: t.remote_addr, port: t.remote_port, pid, process });
            }
        }
        out
    }
}

/// Loopback, LAN, link-local, multicast: never flagged (TA traffic, DHCP, mDNS …).
pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_loopback() || v.is_private() || v.is_link_local() || v.is_multicast() || v.is_unspecified() || v.is_broadcast()
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_local(&IpAddr::V4(m));
            }
            let seg = v.segments();
            v.is_loopback() || v.is_multicast() || v.is_unspecified() || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Remembers the IPs allow-listed domains resolved to (CDNs rotate addresses).
#[derive(Default)]
pub struct AllowedIps {
    seen: HashMap<IpAddr, (Instant, String)>,
    pub ever_resolved: bool,
}
impl AllowedIps {
    const KEEP: Duration = Duration::from_secs(15 * 60);

    /// Merge freshly resolved addresses and drop stale ones.
    pub fn merge(&mut self, found: Vec<(IpAddr, String)>) {
        for (ip, name) in found {
            self.seen.insert(ip, (Instant::now(), name));
            self.ever_resolved = true;
        }
        self.seen.retain(|_, (t, _)| t.elapsed() < Self::KEEP);
    }
    /// Drop cached IPs for domains that are no longer in the allow-list.
    pub fn retain_domains(&mut self, domains: &[String]) {
        let keep: HashSet<String> = domains
            .iter()
            .map(|d| d.trim().trim_start_matches("*.").to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self.seen.retain(|_, (_, name)| keep.contains(name));
    }
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.seen.contains_key(ip)
    }
    pub fn name_of(&self, ip: &IpAddr) -> Option<String> {
        self.seen.get(ip).map(|(_, n)| n.clone())
    }
    pub fn snapshot(&self) -> HashSet<IpAddr> {
        self.seen.keys().copied().collect()
    }
}

/// Resolve domains to addresses (blocking, run in a thread; 8 lookups in parallel).
pub fn resolve(domains: &[String]) -> Vec<(IpAddr, String)> {
    let names: Vec<String> = domains
        .iter()
        .map(|d| d.trim().trim_start_matches("*.").to_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let out = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for chunk in names.chunks(names.len().div_ceil(8).max(1)) {
            let out = &out;
            s.spawn(move || {
                for d in chunk {
                    if let Ok(addrs) = (d.as_str(), 443).to_socket_addrs() {
                        let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
                        o.extend(addrs.map(|a| (a.ip(), d.clone())));
                    }
                }
            });
        }
    });
    out.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// `list` holds lowercase names without ".exe"; a trailing '*' means prefix match.
pub fn is_browser(process: &str, list: &[String]) -> bool {
    let p = process.to_lowercase();
    let p = p.strip_suffix(".exe").unwrap_or(&p);
    list.iter().any(|e| match e.strip_suffix('*') {
        Some(prefix) => p.starts_with(prefix),
        None => p == e,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ranges() {
        assert!(is_local(&"192.168.1.5".parse().unwrap()));
        assert!(is_local(&"127.0.0.1".parse().unwrap()));
        assert!(is_local(&"fe80::1".parse().unwrap()));
        assert!(!is_local(&"8.8.8.8".parse().unwrap()));
        assert!(!is_local(&"2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn scan_runs_on_this_os() {
        // Must not panic and must only return non-local peers.
        for c in Scanner::new().scan() {
            assert!(!is_local(&c.ip));
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn browser_matching() {
        let l = plcguard_core::protocol::default_browsers();
        for yes in ["chrome.exe", "Chrome.exe", "firefox.exe", "msedge.exe", "brave.exe", "Google Chrome Helper", "com.apple.WebKit.Networking", "opera.exe"] {
            assert!(is_browser(yes, &l), "{yes}");
        }
        // embedded webviews and system/background programs are NOT browsers
        for no in ["msedgewebview2.exe", "Code.exe", "svchost.exe", "SearchApp.exe", "ms-teams.exe", "xray.exe", "copilotapp.exe", "happd.exe"] {
            assert!(!is_browser(no, &l), "{no}");
        }
    }
}

impl Scanner {
    /// Process owning the local socket on `port` (TCP or UDP), if it can be found.
    pub fn lookup_port(&mut self, udp: bool, port: u16) -> Option<(u32, String)> {
        let flags = if udp { ProtocolFlags::UDP } else { ProtocolFlags::TCP };
        let infos = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, flags).ok()?;
        let pid = infos.into_iter().find_map(|si| {
            let lp = match &si.protocol_socket_info {
                ProtocolSocketInfo::Tcp(t) => t.local_port,
                ProtocolSocketInfo::Udp(u) => u.local_port,
            };
            (lp == port).then(|| si.associated_pids.first().copied()).flatten()
        })?;
        self.sys.refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);
        let name = self.sys.process(Pid::from_u32(pid))?.name().to_string_lossy().to_string();
        Some((pid, name))
    }
}
