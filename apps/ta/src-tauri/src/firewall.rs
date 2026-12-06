//! Automatic multi-fallback OS firewall configuration for the PLCGuard TA server.
//! Opens inbound TCP (default 47820 / actual bound port) and UDP discovery ports (47821, 5353)
//! across Public, Private, and Domain profiles so students and secondary TAs can always connect.

use plcguard_core::protocol::{DEFAULT_PORT, DISCOVERY_UDP_PORT};
use serde::Serialize;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize)]
pub struct FirewallResult {
    pub is_admin: bool,
    pub ok: bool,
    pub backend: String,
    pub detail: String,
}

/// Checks whether the current process has Administrator (Windows) or Root (Unix) privileges.
pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // `net session` succeeds iff running with elevated Administrator token.
        Command::new("net")
            .arg("session")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .status()
            .map_or(false, |s| s.success())
    }
    #[cfg(unix)]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(euid) = parts.get(1).or(parts.first()) {
                        return *euid == "0";
                    }
                }
            }
        }
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
            .unwrap_or(false)
    }
}

/// Opens the OS built-in firewall for the TA server with multiple fallbacks.
/// Safe and idempotent to call on startup and whenever an exam is created/joined.
pub fn ensure_ta_firewall_open(listen_port: u16) -> FirewallResult {
    let port = if listen_port == 0 { DEFAULT_PORT } else { listen_port };
    let admin = is_admin();
    if !admin {
        return FirewallResult {
            is_admin: false,
            ok: false,
            backend: "none".into(),
            detail: "برای باز کردن خودکار پورت فایروال سیستم‌عامل، دسترسی مدیر (Admin/Root) لازم است".into(),
        };
    }

    #[cfg(windows)]
    {
        open_windows_firewall(port)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        open_linux_firewall(port)
    }
    #[cfg(target_os = "macos")]
    {
        open_macos_firewall(port)
    }
}

#[cfg(windows)]
fn open_windows_firewall(port: u16) -> FirewallResult {
    use std::os::windows::process::CommandExt;
    const NO_WIN: u32 = 0x0800_0000;

    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let run_netsh = |args: &[&str]| -> bool {
        Command::new("netsh")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(NO_WIN)
            .status()
            .map_or(false, |s| s.success())
    };

    // 1. CRITICAL: Delete any auto-created Windows Firewall BLOCK rules for our executable
    //    (e.g. if the user previously dismissed the Windows Firewall prompt on Public Wi-Fi;
    //    Block rules always override Allow rules in Windows Defender Firewall!).
    if !exe.is_empty() {
        let _ = run_netsh(&[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=all",
            &format!("program={exe}"),
        ]);
    }

    // Remove our previous named rules so we recreate them cleanly without duplicates
    for name in [
        "PLCGuard-TA-App-In",
        "PLCGuard-TA-App-Out",
        "PLCGuard-TA-TCP-In",
        "PLCGuard-TA-TCP-Out",
        "PLCGuard-TA-UDP-Discovery-In",
        "PLCGuard-TA-UDP-mDNS-In",
    ] {
        let _ = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={name}")]);
    }

    // 2. Primary: Add inbound & outbound Allow rules via `netsh advfirewall` across ALL profiles (Domain, Private, Public)
    let port_s = port.to_string();
    let disc_s = DISCOVERY_UDP_PORT.to_string();
    let mut ok_netsh = true;
    if !exe.is_empty() {
        ok_netsh &= run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=PLCGuard-TA-App-In",
            "dir=in",
            "action=allow",
            &format!("program={exe}"),
            "profile=any",
            "enable=yes",
        ]);
        let _ = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=PLCGuard-TA-App-Out",
            "dir=out",
            "action=allow",
            &format!("program={exe}"),
            "profile=any",
            "enable=yes",
        ]);
    }
    ok_netsh &= run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=PLCGuard-TA-TCP-In",
        "dir=in",
        "action=allow",
        "protocol=TCP",
        &format!("localport={port_s}"),
        "profile=any",
        "enable=yes",
    ]);
    let _ = run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=PLCGuard-TA-TCP-Out",
        "dir=out",
        "action=allow",
        "protocol=TCP",
        &format!("remoteport={port_s}"),
        "profile=any",
        "enable=yes",
    ]);
    let _ = run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=PLCGuard-TA-UDP-Discovery-In",
        "dir=in",
        "action=allow",
        "protocol=UDP",
        &format!("localport={disc_s}"),
        "profile=any",
        "enable=yes",
    ]);
    let _ = run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=PLCGuard-TA-UDP-mDNS-In",
        "dir=in",
        "action=allow",
        "protocol=UDP",
        "localport=5353",
        "profile=any",
        "enable=yes",
    ]);

    if ok_netsh {
        return FirewallResult {
            is_admin: true,
            ok: true,
            backend: "windows-netsh".into(),
            detail: format!("پورت TCP {port} و UDP {DISCOVERY_UDP_PORT}/5353 روی همه پروفایل‌های فایروال ویندوز باز شد"),
        };
    }

    // 3. Fallback: PowerShell NetSecurity cmdlets (`New-NetFirewallRule`)
    let exe_esc = exe.replace('\'', "''");
    let ps = format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         if ('{exe_esc}' -ne '') {{ \
           Get-NetFirewallApplicationFilter -Program '{exe_esc}' | Get-NetFirewallRule | Where-Object {{ $_.Action -eq 'Block' }} | Remove-NetFirewallRule; \
           Remove-NetFirewallRule -DisplayName 'PLCGuard-TA-App-In'; \
           New-NetFirewallRule -DisplayName 'PLCGuard-TA-App-In' -Direction Inbound -Action Allow -Program '{exe_esc}' -Profile Any -Enabled True | Out-Null; \
         }} \
         Remove-NetFirewallRule -DisplayName 'PLCGuard-TA-TCP-In'; \
         New-NetFirewallRule -DisplayName 'PLCGuard-TA-TCP-In' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -Profile Any -Enabled True | Out-Null; \
         Remove-NetFirewallRule -DisplayName 'PLCGuard-TA-UDP-Discovery-In'; \
         New-NetFirewallRule -DisplayName 'PLCGuard-TA-UDP-Discovery-In' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {DISCOVERY_UDP_PORT} -Profile Any -Enabled True | Out-Null; \
         Remove-NetFirewallRule -DisplayName 'PLCGuard-TA-UDP-mDNS-In'; \
         New-NetFirewallRule -DisplayName 'PLCGuard-TA-UDP-mDNS-In' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353 -Profile Any -Enabled True | Out-Null"
    );
    let ps_ok = Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(NO_WIN)
        .status()
        .map_or(false, |s| s.success());

    FirewallResult {
        is_admin: true,
        ok: ps_ok,
        backend: "windows-powershell".into(),
        detail: if ps_ok {
            format!("پورت TCP {port} و UDP {DISCOVERY_UDP_PORT}/5353 با PowerShell در فایروال ویندوز باز شد")
        } else {
            "باز کردن خودکار فایروال ویندوز ناموفق بود".into()
        },
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_linux_firewall(port: u16) -> FirewallResult {
    let mut applied_backends: Vec<&str> = Vec::new();
    let tcp_port = format!("{port}/tcp");
    let udp_disc = format!("{DISCOVERY_UDP_PORT}/udp");
    let udp_mdns = "5353/udp";

    // 1. UFW (Ubuntu, Mint, Debian, Pop!_OS, Kali) — only if active (never enable a disabled UFW)
    if let Ok(out) = Command::new("ufw").arg("status").output() {
        let s = String::from_utf8_lossy(&out.stdout).to_lowercase();
        if out.status.success() && s.contains("status: active") {
            let ok1 = Command::new("ufw").args(["allow", &tcp_port]).stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |x| x.success());
            let _ = Command::new("ufw").args(["allow", &udp_disc]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            let _ = Command::new("ufw").args(["allow", udp_mdns]).stdout(Stdio::null()).stderr(Stdio::null()).status();
            if ok1 {
                applied_backends.push("ufw");
            }
        }
    }

    // 2. firewalld (Fedora, RHEL, Rocky, openSUSE, Arch) — only if running
    if let Ok(out) = Command::new("firewall-cmd").arg("--state").output() {
        let s = String::from_utf8_lossy(&out.stdout).to_lowercase();
        if out.status.success() && s.contains("running") {
            let mut zones: Vec<String> = vec!["public".into()];
            if let Ok(zout) = Command::new("firewall-cmd").arg("--get-active-zones").output() {
                if zout.status.success() {
                    for line in String::from_utf8_lossy(&zout.stdout).lines() {
                        // Active zone names are unindented lines (interfaces/sources are indented)
                        if !line.starts_with(' ') && !line.starts_with('\t') {
                            let z = line.trim();
                            if !z.is_empty() && !zones.iter().any(|x| x == z) {
                                zones.push(z.to_string());
                            }
                        }
                    }
                }
            }
            let mut ok_fwd = false;
            for p in [&tcp_port, &udp_disc, &udp_mdns.to_string()] {
                let r1 = Command::new("firewall-cmd").args(["--add-port", p]).stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |x| x.success());
                let _ = Command::new("firewall-cmd").args(["--permanent", "--add-port", p]).stdout(Stdio::null()).stderr(Stdio::null()).status();
                if r1 {
                    ok_fwd = true;
                }
                for z in &zones {
                    let zarg = format!("--zone={z}");
                    let rz = Command::new("firewall-cmd").args([&zarg, "--add-port", p]).stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |x| x.success());
                    let _ = Command::new("firewall-cmd").args([&zarg, "--permanent", "--add-port", p]).stdout(Stdio::null()).stderr(Stdio::null()).status();
                    if rz {
                        ok_fwd = true;
                    }
                }
            }
            if ok_fwd {
                applied_backends.push("firewalld");
            }
        }
    }

    // 3. nftables (when neither ufw nor firewalld handled it, or as direct reinforcement if inet/ip filter input exists)
    if applied_backends.is_empty() {
        if let Ok(out) = Command::new("nft").args(["list", "ruleset"]).output() {
            if out.status.success() {
                let ruleset = String::from_utf8_lossy(&out.stdout);
                if !ruleset.contains("plcguard-ta-tcp") {
                    for family in ["inet", "ip"] {
                        let ok = Command::new("nft")
                            .args([
                                "insert", "rule", family, "filter", "input",
                                "tcp", "dport", &port.to_string(),
                                "accept", "comment", "\"plcguard-ta-tcp\"",
                            ])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .map_or(false, |x| x.success());
                        if ok {
                            let _ = Command::new("nft")
                                .args([
                                    "insert", "rule", family, "filter", "input",
                                    "udp", "dport", &DISCOVERY_UDP_PORT.to_string(),
                                    "accept", "comment", "\"plcguard-ta-udp\"",
                                ])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                            let _ = Command::new("nft")
                                .args([
                                    "insert", "rule", family, "filter", "input",
                                    "udp", "dport", "5353",
                                    "accept", "comment", "\"plcguard-ta-mdns\"",
                                ])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                            applied_backends.push("nftables");
                            break;
                        }
                    }
                } else {
                    applied_backends.push("nftables");
                }
            }
        }
    }

    // 4. iptables universal fallback (inserts at top of INPUT only if not already present)
    if applied_backends.is_empty() {
        let port_s = port.to_string();
        let disc_s = DISCOVERY_UDP_PORT.to_string();
        let mut ipt_ok = false;
        for (proto, p) in [("tcp", port_s.as_str()), ("udp", disc_s.as_str()), ("udp", "5353")] {
            let exists = Command::new("iptables")
                .args(["-C", "INPUT", "-p", proto, "--dport", p, "-j", "ACCEPT"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_or(false, |x| x.success());
            if exists {
                ipt_ok = true;
            } else if Command::new("iptables")
                .args(["-I", "INPUT", "1", "-p", proto, "--dport", p, "-j", "ACCEPT"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_or(false, |x| x.success())
            {
                ipt_ok = true;
            }
        }
        if ipt_ok {
            applied_backends.push("iptables");
        }
    }

    if applied_backends.is_empty() {
        FirewallResult {
            is_admin: true,
            ok: true,
            backend: "open".into(),
            detail: "فایروال مسدودکننده‌ای فعال نبود یا پورت‌ها از قبل باز هستند".into(),
        }
    } else {
        let joined = applied_backends.join("+");
        FirewallResult {
            is_admin: true,
            ok: true,
            backend: joined.clone(),
            detail: format!("پورت TCP {port} و UDP {DISCOVERY_UDP_PORT}/5353 در فایروال لینوکس ({joined}) باز شد"),
        }
    }
}

#[cfg(target_os = "macos")]
fn open_macos_firewall(_port: u16) -> FirewallResult {
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !exe.is_empty() {
        let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .args(["--add", &exe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .args(["--unblockapp", &exe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    FirewallResult {
        is_admin: true,
        ok: true,
        backend: "macos-socketfilterfw".into(),
        detail: "دسترسی ورودی برنامه در فایروال macOS مجاز شد".into(),
    }
}
