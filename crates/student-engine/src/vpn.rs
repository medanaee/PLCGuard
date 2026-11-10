//! Detection of VPNs / proxies / tunnels. A tunnel hides the real destination of
//! every connection, so instead of trying to see through it we treat its mere
//! presence as a violation. Works without elevated rights on all platforms.

use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use std::net::IpAddr;
use sysinfo::{Networks, Pid, ProcessesToUpdate, System};

/// Ports on which local SOCKS/HTTP proxy clients (v2ray, clash, shadowsocks …) listen by default.
const PROXY_PORTS: [u16; 12] = [1080, 1081, 2080, 7890, 7891, 7897, 10808, 10809, 20170, 20171, 10801, 10810];

pub fn is_tunnel_iface(name: &str) -> bool {
    let n = name.to_lowercase();
    const NOT_VPN: [&str; 9] = ["vethernet", "virtualbox", "vmware", "hyper-v", "loopback", "bluetooth", "docker", "wsl", "isatap"];
    if NOT_VPN.iter().any(|x| n.contains(x)) {
        return false;
    }
    const PREFIX: [&str; 12] = ["tun", "tap", "utun", "wg", "ppp", "nordlynx", "proton", "tailscale", "zt", "warp", "vpn", "ipsec"];
    const CONTAINS: [&str; 14] = [
        "wintun", "wireguard", "openvpn", "tap-windows", "tap-win32", "nordlynx", "clash", "mihomo", "v2ray", "xray", "hiddify", "sing-tun",
        "cloudflare warp", "vpn",
    ];
    PREFIX.iter().any(|p| n.starts_with(p)) || CONTAINS.iter().any(|c| n.contains(c))
}

fn norm(proc_name: &str) -> String {
    let p = proc_name.to_lowercase();
    p.strip_suffix(".exe").unwrap_or(&p).to_string()
}

pub fn proc_listed(name: &str, list: &[String]) -> bool {
    let p = norm(name);
    list.iter().any(|e| e == &p)
}

fn tunnel_interfaces() -> Vec<String> {
    let nets = Networks::new_with_refreshed_list();
    let mut out = vec![];
    for (name, data) in nets.iter() {
        if !is_tunnel_iface(name) {
            continue;
        }
        // Only an adapter that actually holds a routable IPv4 address counts (dormant ones don't).
        let active = data.ip_networks().iter().any(|n| match n.addr {
            IpAddr::V4(v) => !v.is_link_local() && !v.is_loopback() && !v.is_unspecified(),
            _ => false,
        });
        if active {
            out.push(name.clone());
        }
    }
    out
}

#[cfg(windows)]
fn system_proxy() -> Option<String> {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let k = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings").ok()?;
    let enabled: u32 = k.get_value("ProxyEnable").unwrap_or(0);
    if enabled == 1 {
        let s: String = k.get_value("ProxyServer").unwrap_or_default();
        return Some(format!("پروکسی سیستم فعال است ({s})"));
    }
    let pac: String = k.get_value("AutoConfigURL").unwrap_or_default();
    (!pac.is_empty()).then(|| format!("اسکریپت پروکسی (PAC) تنظیم شده: {pac}"))
}

#[cfg(target_os = "macos")]
fn system_proxy() -> Option<String> {
    let out = std::process::Command::new("scutil").arg("--proxy").output().ok()?;
    let t = String::from_utf8_lossy(&out.stdout);
    for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"] {
        if t.lines().any(|l| {
            let l = l.trim();
            l.starts_with(key) && l.ends_with(": 1")
        }) {
            return Some(format!("پروکسی سیستم فعال است ({key})"));
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
fn system_proxy() -> Option<String> {
    for k in ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if std::env::var(k).map_or(false, |v| !v.trim().is_empty()) {
            return Some(format!("متغیر پروکسی {k} تنظیم شده"));
        }
    }
    let out = std::process::Command::new("gsettings").args(["get", "org.gnome.system.proxy", "mode"]).output().ok()?;
    let mode = String::from_utf8_lossy(&out.stdout);
    let mode = mode.trim().trim_matches('\'');
    (!mode.is_empty() && mode != "none").then(|| format!("پروکسی گنوم فعال است ({mode})"))
}

fn proxy_listeners(sys: &System) -> Vec<String> {
    let Ok(infos) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) else { return vec![] };
    let mut out = vec![];
    for si in infos {
        if let ProtocolSocketInfo::Tcp(t) = si.protocol_socket_info {
            if t.state == TcpState::Listen && PROXY_PORTS.contains(&t.local_port) {
                let pid = si.associated_pids.first().copied().unwrap_or(0);
                let name = sys.process(Pid::from_u32(pid)).map(|p| p.name().to_string_lossy().to_string()).unwrap_or_else(|| "?".into());
                out.push(format!("پورت پروکسی محلی {} باز است ({name})", t.local_port));
            }
        }
    }
    out
}

/// Every sign of a VPN / proxy / tunnel currently present. Empty = clean.
pub fn detect(vpn_procs: &[String]) -> Vec<String> {
    let mut found = vec![];
    for n in tunnel_interfaces() {
        found.push(format!("آداپتور تونل/VPN فعال: {n}"));
    }
    if let Some(p) = system_proxy() {
        found.push(p);
    }
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut seen = std::collections::HashSet::new();
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy().to_string();
        if proc_listed(&name, vpn_procs) && seen.insert(norm(&name)) {
            found.push(format!("برنامه VPN/پروکسی در حال اجرا: {name}"));
        }
    }
    found.extend(proxy_listeners(&sys));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_names() {
        for yes in ["tun0", "wg0", "utun3", "tailscale0", "ppp0", "Wintun Userspace Tunnel", "WireGuard Tunnel", "TAP-Windows Adapter V9", "NordLynx", "Fortinet SSL VPN Virtual Ethernet Adapter", "Clash"] {
            assert!(is_tunnel_iface(yes), "{yes}");
        }
        for no in ["Ethernet", "Wi-Fi", "vEthernet (WSL)", "VirtualBox Host-Only Network", "Loopback Pseudo-Interface 1", "eth0", "wlan0", "en0", "Bluetooth Network Connection"] {
            assert!(!is_tunnel_iface(no), "{no}");
        }
    }

    #[test]
    fn process_names() {
        let l = plcguard_core::protocol::default_vpn();
        assert!(proc_listed("xray.exe", &l));
        assert!(proc_listed("v2rayN.exe", &l));
        assert!(proc_listed("Clash for Windows.exe", &l) || proc_listed("clash-verge.exe", &l));
        assert!(!proc_listed("chrome.exe", &l));
        assert!(!proc_listed("Code.exe", &l));
    }

    #[test]
    fn detect_runs_here() {
        for f in detect(&plcguard_core::protocol::default_vpn()) {
            println!("FOUND: {f}");
        }
    }
}

/// AI assistants / coding agents / local model runners that are running right now.
pub fn detect_ai(ai_procs: &[String]) -> Vec<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut seen = std::collections::HashSet::new();
    let mut out = vec![];
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy().to_string();
        if proc_listed(&name, ai_procs) && seen.insert(norm(&name)) {
            out.push(format!("برنامه هوش مصنوعی در حال اجرا: {name}"));
        }
    }
    out
}

/// Virtual machines / emulators / container hosts that are running right now.
pub fn detect_vm(vm_procs: &[String]) -> Vec<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut seen = std::collections::HashSet::new();
    let mut out = vec![];
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy().to_string();
        if proc_listed(&name, vm_procs) && seen.insert(norm(&name)) {
            out.push(format!("ماشین مجازی / شبیه‌ساز در حال اجرا: {name}"));
        }
    }
    out
}
