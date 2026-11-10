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
    s.ssid = ssid();
    s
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
        (Some(a), Some(b)) if a != b => out.push(format!("وای‌فای از «{a}» به «{b}» عوض شد")),
        (Some(a), None) => out.push(format!("از وای‌فای «{a}» جدا شد")),
        (None, Some(b)) => out.push(format!("به وای‌فای «{b}» وصل شد")),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(ifs: &[(&str, &str)], ssid: Option<&str>) -> NetSnap {
        NetSnap { ifaces: ifs.iter().map(|(n, ip)| (n.to_string(), vec![ip.to_string()])).collect(), ssid: ssid.map(String::from) }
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
}
