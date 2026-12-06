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
fn run_gsettings(args: &[&str]) -> Option<String> {
    let run = |cmd: &mut std::process::Command| -> Option<String> {
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).trim().trim_matches('\'').to_string())
    };

    if let Ok(sudo_user) = std::env::var("SUDO_USER").or_else(|_| std::env::var("PLCGUARD_REAL_USER")) {
        let u = sudo_user.trim();
        if !u.is_empty() && u != "root" {
            let uid = std::process::Command::new("id")
                .args(["-u", u])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            if !uid.is_empty() {
                let mut cmd = std::process::Command::new("sudo");
                cmd.args([
                    "-u",
                    u,
                    "--",
                    "env",
                    &format!("XDG_RUNTIME_DIR=/run/user/{uid}"),
                    &format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
                    "gsettings",
                ]);
                cmd.args(args);
                if let Some(res) = run(&mut cmd) {
                    return Some(res);
                }
            }
        }
    }

    let mut cmd = std::process::Command::new("gsettings");
    cmd.args(args);
    run(&mut cmd)
}

/// Validates whether a proxy URL/host:port string represents a genuinely active proxy.
/// Filters out empty/placeholder values ("none", "direct", "off") and dead loopback
/// proxy leftovers (e.g. `http://127.0.0.1:7890` when nothing is listening on port 7890).
pub fn is_live_proxy_endpoint(raw: &str) -> bool {
    let s = raw.trim().trim_matches('\'').trim_matches('"').trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_lowercase();
    if matches!(lower.as_str(), "none" | "direct" | "off" | "false" | "0" | "null") {
        return false;
    }

    // Strip optional scheme (http://, https://, socks5://, socks5h://, socks4://, socks://)
    let after_scheme = match s.split_once("://") {
        Some((_, rest)) => rest,
        None => s,
    };
    // Strip path/query
    let authority = after_scheme.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return false;
    }
    // Strip optional userinfo (user:pass@)
    let hostport = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);

    let (host, port_opt): (&str, Option<u16>) = if let Some(rest) = hostport.strip_prefix('[') {
        // IPv6 literal: [::1]:7890
        let Some((h, after)) = rest.split_once(']') else { return false };
        let p = after.strip_prefix(':').and_then(|ps| ps.parse::<u16>().ok());
        (h, p)
    } else if let Some((h, ps)) = hostport.rsplit_once(':') {
        let p = ps.parse::<u16>().ok();
        (h, p)
    } else {
        (hostport, None)
    };

    let host_l = host.trim().to_lowercase();
    if host_l.is_empty() {
        return false;
    }
    if port_opt == Some(0) {
        return false;
    }

    let is_loopback = host_l == "localhost"
        || host_l == "127.0.0.1"
        || host_l == "::1"
        || host_l == "0.0.0.0"
        || host_l.starts_with("127.");

    if is_loopback {
        // Only count a loopback proxy if something is actually listening on that TCP port.
        let port = port_opt.unwrap_or(8080);
        let addr: std::net::SocketAddr = if host_l == "::1" {
            std::net::SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port)
        } else {
            std::net::SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
        };
        return std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(150)).is_ok();
    }

    // Non-loopback remote/LAN proxy host configured
    true
}

#[cfg(all(unix, not(target_os = "macos")))]
fn system_proxy() -> Option<String> {
    for k in ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if let Ok(v) = std::env::var(k) {
            if is_live_proxy_endpoint(&v) {
                return Some(format!("متغیر پروکسی {k} تنظیم شده ({})", v.trim()));
            }
        }
    }
    let mode = run_gsettings(&["get", "org.gnome.system.proxy", "mode"])?;
    match mode.as_str() {
        "" | "none" => None,
        "auto" => {
            // GNOME `auto` mode with an empty autoconfig-url is inactive (common false positive).
            let pac = run_gsettings(&["get", "org.gnome.system.proxy", "autoconfig-url"]).unwrap_or_default();
            if !pac.is_empty() && pac != "none" {
                Some(format!("پروکسی خودکار سیستم (PAC) فعال است ({pac})"))
            } else {
                None
            }
        }
        "manual" => {
            for proto in ["http", "https", "socks"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let host = run_gsettings(&["get", &schema, "host"]).unwrap_or_default();
                let port: u16 = run_gsettings(&["get", &schema, "port"])
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0);
                if !host.is_empty() && port > 0 {
                    let endpoint = format!("{host}:{port}");
                    if is_live_proxy_endpoint(&endpoint) {
                        return Some(format!("پروکسی سیستم فعال است ({proto}: {endpoint})"));
                    }
                }
            }
            None
        }
        _ => None,
    }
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
    fn local_llm_and_vm_matching() {
        let ai = plcguard_core::protocol::default_ai_procs();
        for yes in ["ollama.exe", "ollama", "LM Studio.exe", "llama-server", "koboldcpp.exe", "gpt4all.exe", "jan.exe"] {
            assert!(proc_listed(yes, &ai), "expected AI/LLM match: {yes}");
        }
        for no in ["Code.exe", "gcc.exe", "python.exe", "explorer.exe", "chrome.exe"] {
            assert!(!proc_listed(no, &ai), "unexpected AI/LLM match: {no}");
        }
        let vm = plcguard_core::protocol::default_vm_procs();
        for yes in ["vmware-vmx.exe", "VirtualBoxVM.exe", "qemu-system-x86_64"] {
            assert!(proc_listed(yes, &vm), "expected VM match: {yes}");
        }
        assert!(!proc_listed("Code.exe", &vm));
    }

    #[test]
    fn proxy_endpoint_validation() {
        for inactive in ["", "  ", "none", "direct", "off", "false", "0", "http://", "http://127.0.0.1:0", "http://127.0.0.1:1"] {
            assert!(!is_live_proxy_endpoint(inactive), "should ignore inactive proxy: {inactive}");
        }
        for remote in ["http://proxy.uni.edu:8080", "socks5://192.168.1.50:1080", "10.0.0.2:3128"] {
            assert!(is_live_proxy_endpoint(remote), "should detect remote proxy: {remote}");
        }
        // A live local listener MUST be detected
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_live_proxy_endpoint(&format!("http://127.0.0.1:{port}")));
        drop(listener);
        // Once closed, the stale loopback URL must NOT trigger a false positive
        assert!(!is_live_proxy_endpoint(&format!("http://127.0.0.1:{port}")));
    }

    #[test]
    fn detect_runs_here() {
        for f in detect(&plcguard_core::protocol::default_vpn()) {
            println!("FOUND: {f}");
        }
    }
}

/// Dedicated default ports of local LLM servers (Ollama 11434, LM Studio 1234, GPT4All 4891, KoboldCpp 5001).
const LLM_PORTS: [u16; 4] = [11434, 1234, 4891, 5001];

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
    // Also catch local LLM servers listening on their default ports even if the executable was renamed.
    if let Ok(infos) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) {
        let mut seen_ports = std::collections::HashSet::new();
        for si in infos {
            if let ProtocolSocketInfo::Tcp(t) = si.protocol_socket_info {
                if t.state == TcpState::Listen && LLM_PORTS.contains(&t.local_port) && seen_ports.insert(t.local_port) {
                    let pid = si.associated_pids.first().copied().unwrap_or(0);
                    let name = sys.process(Pid::from_u32(pid)).map(|p| p.name().to_string_lossy().to_string()).unwrap_or_else(|| "?".into());
                    out.push(format!("سرور مدل لوکال روی پورت {} باز است ({name})", t.local_port));
                }
            }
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

/// Summary of an automatic close attempt for unauthorized apps.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct CloseResult {
    pub killed: Vec<String>,
    pub failed: Vec<String>,
    pub proxy_disabled: bool,
}

fn kill_matching(sys: &System, list: &[String], extra_pids: &std::collections::HashSet<u32>) -> CloseResult {
    let me = std::process::id();
    let mut killed_set = std::collections::HashSet::new();
    let mut failed_set = std::collections::HashSet::new();
    let mut res = CloseResult::default();
    for (pid, p) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == me || pid_u32 == 0 {
            continue;
        }
        let name = p.name().to_string_lossy().to_string();
        let matched = proc_listed(&name, list) || extra_pids.contains(&pid_u32);
        if !matched {
            continue;
        }
        let key = norm(&name);
        if p.kill() {
            if killed_set.insert(key) {
                res.killed.push(name);
            }
        } else if failed_set.insert(key) {
            res.failed.push(name);
        }
    }
    res
}

fn proxy_listener_pids() -> std::collections::HashSet<u32> {
    let mut pids = std::collections::HashSet::new();
    let Ok(infos) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) else { return pids };
    for si in infos {
        if let ProtocolSocketInfo::Tcp(t) = si.protocol_socket_info {
            if t.state == TcpState::Listen && PROXY_PORTS.contains(&t.local_port) {
                for &pid in &si.associated_pids {
                    if pid != 0 {
                        pids.insert(pid);
                    }
                }
            }
        }
    }
    pids
}

#[cfg(windows)]
fn disable_system_proxy() -> bool {
    use winreg::{enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE}, RegKey};
    let Ok(k) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", KEY_READ | KEY_WRITE)
    else {
        return false;
    };
    let mut changed = false;
    if k.get_value::<u32, _>("ProxyEnable").unwrap_or(0) == 1 && k.set_value("ProxyEnable", &0u32).is_ok() {
        changed = true;
    }
    if !k.get_value::<String, _>("AutoConfigURL").unwrap_or_default().is_empty() && k.delete_value("AutoConfigURL").is_ok() {
        changed = true;
    }
    changed
}

#[cfg(target_os = "macos")]
fn disable_system_proxy() -> bool {
    false
}

#[cfg(all(unix, not(target_os = "macos")))]
fn disable_system_proxy() -> bool {
    let mut changed = false;
    for k in ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if std::env::var_os(k).is_some() {
            std::env::remove_var(k);
            changed = true;
        }
    }
    if let Some(mode) = run_gsettings(&["get", "org.gnome.system.proxy", "mode"]) {
        if !mode.is_empty() && mode != "none" {
            if run_gsettings(&["set", "org.gnome.system.proxy", "mode", "none"]).is_some() {
                changed = true;
            }
        }
    }
    changed
}

/// Closes running VPN/proxy apps, proxy port listeners, and disables system proxy when possible.
pub fn close_vpn(vpn_procs: &[String]) -> CloseResult {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let extra = proxy_listener_pids();
    let mut res = kill_matching(&sys, vpn_procs, &extra);
    res.proxy_disabled = disable_system_proxy();
    res
}

/// Closes running processes matching `procs` (used for AI assistants or VM software).
pub fn close_procs(procs: &[String]) -> CloseResult {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut wsl_shut_down = false;
    #[cfg(windows)]
    {
        let has_wsl = sys.processes().values().any(|p| {
            let n = norm(&p.name().to_string_lossy());
            (n == "vmmem" || n == "vmmemwsl" || n.starts_with("vmmem") || n == "wsl" || n == "wslhost")
                && proc_listed(&p.name().to_string_lossy(), procs)
        });
        if has_wsl {
            use std::os::windows::process::CommandExt;
            if std::process::Command::new("wsl")
                .args(["--shutdown"])
                .creation_flags(0x0800_0000)
                .status()
                .map_or(false, |s| s.success())
            {
                wsl_shut_down = true;
                std::thread::sleep(std::time::Duration::from_millis(600));
                sys.refresh_processes(ProcessesToUpdate::All, true);
            }
        }
    }
    let mut res = kill_matching(&sys, procs, &std::collections::HashSet::new());
    if wsl_shut_down {
        res.killed.push("WSL (vmmemWSL)".into());
    }
    res
}
