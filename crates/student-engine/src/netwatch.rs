//! Watches what happens to the network of this machine (Wi-Fi switched off, another Wi-Fi, another
//! network…) so that the reason of an outage is in the log once the machine is connected again.

use std::collections::BTreeMap;
use std::net::IpAddr;
use sysinfo::Networks;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetSnap {
    /// interface name → its routable IPv4 addresses
    pub ifaces: BTreeMap<String, Vec<String>>,
    /// name of the Wi-Fi network, when it can be read
    pub ssid: Option<String>,
    /// Access Point MAC address (BSSID), lowercase colon-separated, when it can be read
    pub bssid: Option<String>,
}

fn kind_of(name: &str) -> &'static str {
    let n = name.to_lowercase();
    if n.starts_with("wl") || n.contains("wi-fi") || n.contains("wifi") || n.contains("wireless") || n.contains("wlan") {
        "وای‌فای"
    } else if n.contains("eth") || n.starts_with("en") || n.contains("lan") {
        "اترنت"
    } else {
        "رابط شبکه"
    }
}

pub fn snapshot() -> NetSnap {
    let mut s = NetSnap::default();
    let nets = Networks::new_with_refreshed_list();
    for (name, data) in nets.iter() {
        if crate::offline::ignorable(name) {
            continue;
        }
        let ips: Vec<String> = data
            .ip_networks()
            .iter()
            .filter_map(|n| match n.addr {
                IpAddr::V4(v) if !v.is_loopback() && !v.is_link_local() && !v.is_unspecified() => Some(v.to_string()),
                _ => None,
            })
            .collect();
        if !ips.is_empty() {
            s.ifaces.insert(name.clone(), ips);
        }
    }
    let (ssid, bssid) = wifi_info();
    s.ssid = ssid;
    s.bssid = bssid;
    s
}

#[cfg(windows)]
fn wifi_info() -> (Option<String>, Option<String>) {
    let Some(t) = crate::fw::run("netsh", &["wlan", "show", "interfaces"]) else {
        return (None, None);
    };
    let ssid = t.lines().find_map(|l| {
        let l = l.trim();
        if l.starts_with("SSID") && !l.starts_with("SSID name") {
            l.split_once(':').and_then(|(_, v)| clean(v))
        } else {
            None
        }
    });
    let bssid = parse_windows_bssid(&t);
    (ssid, bssid)
}

#[cfg(not(windows))]
fn wifi_info() -> (Option<String>, Option<String>) {
    (ssid(), current_bssid())
}

/// Normalises a Wi-Fi Access Point BSSID (MAC address) to lowercase `aa:bb:cc:dd:ee:ff`.
/// Handles `-` separators, `nmcli` escaped `\:` colons, and macOS single-digit octets.
pub fn normalize_bssid(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace("\\:", ":").replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for p in parts {
        if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let v = u8::from_str_radix(p, 16).ok()?;
        out.push(format!("{v:02x}"));
    }
    let mac = out.join(":");
    if mac == "00:00:00:00:00:00" {
        return None;
    }
    Some(mac)
}

pub fn current_ssid() -> Option<String> {
    ssid()
}

/// Parses `netsh wlan show interfaces` output for the AP BSSID line (works on Windows 10/11
/// including 24H2 where the label is "AP BSSID" instead of "BSSID").
pub fn parse_windows_bssid(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.to_lowercase().contains("bssid") {
            normalize_bssid(v)
        } else {
            None
        }
    })
}

#[cfg(windows)]
pub fn current_bssid() -> Option<String> {
    let t = crate::fw::run("netsh", &["wlan", "show", "interfaces"])?;
    parse_windows_bssid(&t)
}

#[cfg(target_os = "macos")]
pub fn current_bssid() -> Option<String> {
    if let Some(t) = crate::fw::run("ipconfig", &["getsummary", "en0"]) {
        if let Some(m) = t.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case("bssid")).then(|| normalize_bssid(v)).flatten()
        }) {
            return Some(m);
        }
    }
    if let Some(t) = crate::fw::run(
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
        &["-I"],
    ) {
        if let Some(m) = t.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case("bssid")).then(|| normalize_bssid(v)).flatten()
        }) {
            return Some(m);
        }
    }
    if let Some(t) = crate::fw::run("wdutil", &["info"]) {
        if let Some(m) = t.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case("bssid")).then(|| normalize_bssid(v)).flatten()
        }) {
            return Some(m);
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn current_bssid() -> Option<String> {
    if let Some(t) = crate::fw::run("iwgetid", &["-a", "-r"]) {
        if let Some(m) = normalize_bssid(&t) {
            return Some(m);
        }
    }
    if let Some(t) = crate::fw::run("nmcli", &["-t", "-f", "active,bssid", "dev", "wifi"]) {
        if let Some(m) = t.lines().find_map(|l| l.strip_prefix("yes:").and_then(normalize_bssid)) {
            return Some(m);
        }
    }
    if let Some(devs) = crate::fw::run("iw", &["dev"]) {
        for line in devs.lines() {
            if let Some(iface) = line.trim().strip_prefix("Interface ") {
                if let Some(link) = crate::fw::run("iw", &["dev", iface.trim(), "link"]) {
                    if let Some(m) = link.lines().find_map(|l| {
                        let l = l.trim();
                        l.strip_prefix("Connected to ")
                            .and_then(|rest| rest.split_whitespace().next())
                            .and_then(normalize_bssid)
                    }) {
                        return Some(m);
                    }
                }
            }
        }
    }
    None
}

fn clean(t: &str) -> Option<String> {
    let t = t.trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[cfg(windows)]
fn ssid() -> Option<String> {
    let t = crate::fw::run("netsh", &["wlan", "show", "interfaces"])?;
    t.lines().find_map(|l| {
        let l = l.trim();
        // "SSID : name" (but not "BSSID")
        if l.starts_with("SSID") && !l.starts_with("SSID name") {
            l.split_once(':').and_then(|(_, v)| clean(v))
        } else {
            None
        }
    })
}

#[cfg(target_os = "macos")]
fn ssid() -> Option<String> {
    let t = crate::fw::run("networksetup", &["-getairportnetwork", "en0"])?;
    if t.contains("not associated") {
        return None;
    }
    t.split_once(": ").and_then(|(_, v)| clean(v))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn ssid() -> Option<String> {
    crate::fw::run("iwgetid", &["-r"]).and_then(|t| clean(&t)).or_else(|| {
        let t = crate::fw::run("nmcli", &["-t", "-f", "active,ssid", "dev", "wifi"])?;
        t.lines().find_map(|l| l.strip_prefix("yes:").and_then(clean))
    })
}

fn subnet(ip: &str) -> String {
    ip.rsplit_once('.').map(|(a, _)| a.to_string()).unwrap_or_else(|| ip.to_string())
}

/// What changed between two snapshots, in words the TA understands.
pub fn diff(old: &NetSnap, new: &NetSnap) -> Vec<String> {
    let mut out = vec![];
    for (name, ips) in &old.ifaces {
        match new.ifaces.get(name) {
            None => out.push(format!("{} «{name}» قطع شد (خاموش شد یا از شبکه جدا شد)", kind_of(name))),
            Some(now) if subnet(&now[0]) != subnet(&ips[0]) => {
                out.push(format!("شبکه عوض شد روی «{name}»: {} ← {}", ips[0], now[0]));
            }
            _ => {}
        }
    }
    for (name, ips) in &new.ifaces {
        if !old.ifaces.contains_key(name) {
            out.push(format!("{} «{name}» وصل شد ({})", kind_of(name), ips[0]));
        }
    }
    match (&old.ssid, &new.ssid) {
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => out.push(format!("وای‌فای از «{a}» به «{b}» عوض شد")),
        (Some(a), None) => out.push(format!("از وای‌فای «{a}» جدا شد")),
        (None, Some(b)) => out.push(format!("به وای‌فای «{b}» وصل شد")),
        _ => {}
    }
    out
}

/// Whether an interface name looks like a VPN tunnel or virtual hypervisor switch.
pub fn is_virtual_iface(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    ["tun", "tap", "xray", "vethernet", "docker", "wsl", "vbox", "vmware", "hyper-v", "tailscale", "wg", "virbr", "utun", "sing-box", "clash", "mihomo", "openvpn", "wireguard", "nordlynx", "zerotier"]
        .iter()
        .any(|k| l.contains(k))
}

/// All non-loopback, non-link-local IPv4 networks `(iface_name, ip, prefix)`, sorted with real Wi-Fi/LAN first.
pub fn local_ipv4_networks() -> Vec<(String, std::net::Ipv4Addr, u8)> {
    let nets = Networks::new_with_refreshed_list();
    let mut out = Vec::new();
    for (name, data) in &nets {
        for n in data.ip_networks() {
            if let IpAddr::V4(v4) = n.addr {
                if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                    out.push((name.clone(), v4, n.prefix));
                }
            }
        }
    }
    out.sort_by_key(|(name, _, _)| {
        let l = name.to_ascii_lowercase();
        let rank = if is_virtual_iface(&l) {
            2
        } else if l.contains("wi-fi") || l.contains("wifi") || l.contains("wlan") || l.starts_with("wl") || l == "en0" {
            0
        } else {
            1
        };
        (rank, name.clone())
    });
    out
}

/// Deduplicated non-loopback IPv4 addresses of this machine (real Wi-Fi/LAN first, then others).
pub fn local_ipv4_list() -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (_, ip, _) in local_ipv4_networks() {
        let s = ip.to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

/// Directed subnet broadcast address for `ip/prefix` (e.g. `172.30.19.215/23` -> `172.30.19.255`).
pub fn directed_broadcast(ip: std::net::Ipv4Addr, prefix: u8) -> Option<std::net::Ipv4Addr> {
    if prefix == 0 || prefix >= 31 {
        return None;
    }
    let mask = !0u32 << (32 - prefix);
    let bcast = (u32::from(ip) & mask) | !mask;
    Some(std::net::Ipv4Addr::from(bcast))
}

/// Host IPv4 addresses in `ip/prefix` (capped at `/22` = 1024 IPs), prioritizing the `/24` around `ip` first.
pub fn subnet_hosts(ip: std::net::Ipv4Addr, prefix: u8) -> Vec<std::net::Ipv4Addr> {
    if prefix >= 31 {
        return vec![];
    }
    let eff_prefix = prefix.max(22); // cap to at most 1024 addresses
    let ip_u = u32::from(ip);
    let mask = !0u32 << (32 - eff_prefix);
    let net = ip_u & mask;
    let bcast = net | !mask;
    let my_slash24 = ip_u & 0xFFFF_FF00;

    let mut same24 = Vec::new();
    let mut rest = Vec::new();
    for h in (net + 1)..bcast {
        if h == ip_u {
            continue;
        }
        let addr = std::net::Ipv4Addr::from(h);
        if (h & 0xFFFF_FF00) == my_slash24 {
            same24.push(addr);
        } else {
            rest.push(addr);
        }
    }
    same24.extend(rest);
    same24
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(ifs: &[(&str, &str)], ssid: Option<&str>) -> NetSnap {
        NetSnap { ifaces: ifs.iter().map(|(n, ip)| (n.to_string(), vec![ip.to_string()])).collect(), ssid: ssid.map(String::from), bssid: None }
    }

    #[test]
    fn bssid_normalisation_and_parsing() {
        assert_eq!(normalize_bssid("AA:BB:CC:DD:EE:FF").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(normalize_bssid("aa-bb-cc-dd-ee-ff").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(normalize_bssid("AA\\:BB\\:CC\\:DD\\:EE\\:FF").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(normalize_bssid("0:a:bb:cc:dd:ee").as_deref(), Some("00:0a:bb:cc:dd:ee"));
        assert_eq!(normalize_bssid("00:00:00:00:00:00"), None);
        assert_eq!(normalize_bssid("<redacted>"), None);
        let sample = "    SSID                   : UT-Wifi\r\n    AP BSSID               : D4:6E:0E:11:22:33\r\n";
        assert_eq!(parse_windows_bssid(sample).as_deref(), Some("d4:6e:0e:11:22:33"));
    }

    #[test]
    fn wifi_switched_off_and_on() {
        let on = snap(&[("Wi-Fi", "172.24.128.5")], Some("UT-Wifi"));
        let off = snap(&[], None);
        let d = diff(&on, &off);
        assert!(d.iter().any(|x| x.contains("وای‌فای «Wi-Fi» قطع شد")), "{d:?}");
        assert!(d.iter().any(|x| x.contains("از وای‌فای «UT-Wifi» جدا شد")));
        let back = diff(&off, &on);
        assert!(back.iter().any(|x| x.contains("وصل شد")));
    }

    #[test]
    fn other_wifi_and_other_network() {
        let a = snap(&[("Wi-Fi", "172.24.128.5")], Some("UT-Wifi"));
        let b = snap(&[("Wi-Fi", "192.168.43.9")], Some("Phone"));
        let d = diff(&a, &b);
        assert!(d.iter().any(|x| x.contains("شبکه عوض شد")), "{d:?}");
        assert!(d.iter().any(|x| x.contains("از «UT-Wifi» به «Phone» عوض شد")));
        // a new address in the same network is not a change
        assert!(diff(&a, &snap(&[("Wi-Fi", "172.24.128.77")], Some("UT-Wifi"))).is_empty());
        assert!(diff(&a, &a).is_empty());
    }

    #[test]
    fn snapshot_runs_here() {
        let _ = snapshot();
    }

    #[test]
    fn broadcast_and_subnet_hosts() {
        let ip: std::net::Ipv4Addr = "172.30.19.215".parse().unwrap();
        assert_eq!(directed_broadcast(ip, 23), Some("172.30.19.255".parse().unwrap()));
        assert_eq!(directed_broadcast(ip, 24), Some("172.30.19.255".parse().unwrap()));
        let hosts24 = subnet_hosts(ip, 24);
        assert_eq!(hosts24.len(), 253); // 254 minus self
        assert!(!hosts24.contains(&ip));
        let hosts23 = subnet_hosts(ip, 23);
        assert_eq!(hosts23.len(), 509); // 510 minus self
        // First 253 entries should be from the same /24 (172.30.19.x)
        assert_eq!(hosts23[0].octets()[2], 19);
        let _ = local_ipv4_list();
    }
}
