//! Linux (nftables) and macOS (pf) backends, plus the watchdog that removes the rules when the
//! app dies. Neither survives a reboot, so a reboot is always a way out.

#[allow(unused_imports)]
use super::{parse_ips, run, Net, Rules};
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};

pub struct Backend;

pub fn is_admin() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn feed(cmd: &str, args: &[&str], input: &str) -> Result<String, String> {
    let mut ch = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{cmd}: {e}"))?;
    ch.stdin.take().expect("piped").write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = ch.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{cmd} {}: {}", args.join(" "), text.trim()))
    }
}

// ------------------------------------------------------------------- Linux (nftables)

#[cfg(not(target_os = "macos"))]
fn nft_script(r: &Rules, with_conntrack: bool) -> String {
    let elems = |it: Vec<String>| if it.is_empty() { String::new() } else { format!("elements = {{ {} }}", it.join(", ")) };
    let a4: Vec<String> = r.allow.iter().filter(|n| n.ip.is_ipv4()).map(Net::text).collect();
    let a6: Vec<String> = r.allow.iter().filter(|n| n.ip.is_ipv6()).map(Net::text).collect();
    let d4: Vec<String> = r.dns.iter().filter(|d| d.is_ipv4()).map(|d| d.to_string()).collect();
    let d6: Vec<String> = r.dns.iter().filter(|d| d.is_ipv6()).map(|d| d.to_string()).collect();
    let ct_rule = if with_conntrack {
        "             ct state established,related accept\n"
    } else {
        ""
    };
    format!(
        "add table inet plcguard\n\
         delete table inet plcguard\n\
         table inet plcguard {{\n\
           set allow4 {{ type ipv4_addr; flags interval; auto-merge; {} }}\n\
           set allow6 {{ type ipv6_addr; flags interval; auto-merge; {} }}\n\
           set dns4 {{ type ipv4_addr; {} }}\n\
           set dns6 {{ type ipv6_addr; {} }}\n\
           chain plc_output {{\n\
             type filter hook output priority -200; policy accept;\n\
             oifname \"lo\" accept\n\
             ip daddr @allow4 accept\n\
             ip6 daddr @allow6 accept\n\
             ip daddr {{ 224.0.0.0/4, 255.255.255.255 }} accept\n\
             ip6 daddr {{ ff00::/8, fe80::/10 }} accept\n\
             udp dport {{ 67, 68, 547 }} accept\n\
             ip daddr @dns4 meta l4proto {{ tcp, udp }} th dport 53 accept\n\
             ip6 daddr @dns6 meta l4proto {{ tcp, udp }} th dport 53 accept\n\
             drop\n\
           }}\n\
           chain plc_input {{\n\
             type filter hook input priority -200; policy accept;\n\
             iifname \"lo\" accept\n\
{ct_rule}\
             ip saddr @allow4 accept\n\
             ip6 saddr @allow6 accept\n\
             udp sport {{ 67, 68, 547 }} accept\n\
             udp dport {{ 47821, 5353 }} accept\n\
             ip saddr @dns4 meta l4proto {{ tcp, udp }} th sport 53 accept\n\
             ip6 saddr @dns6 meta l4proto {{ tcp, udp }} th sport 53 accept\n\
             drop\n\
           }}\n\
           chain plc_forward {{ type filter hook forward priority -200; policy drop; }}\n\
         }}\n",
        elems(a4),
        elems(a6),
        elems(d4),
        elems(d6)
    )
}

// ------------------------------------------------------------------------ macOS (pf)

#[cfg(target_os = "macos")]
const ANCHOR: &str = "com.apple/plcguard";
#[cfg(target_os = "macos")]
const TOKEN_FILE: &str = "/var/run/plcguard-pf-token";

#[cfg(target_os = "macos")]
fn pf_rules(r: &Rules) -> String {
    let list = |it: Vec<String>| if it.is_empty() { "127.0.0.1".to_string() } else { it.join(", ") };
    let allow = list(r.allow.iter().map(Net::text).collect());
    let dns = list(r.dns.iter().map(|d| d.to_string()).collect());
    format!(
        "table <plc_allow> {{ {allow} }}\n\
         table <plc_dns> {{ {dns} }}\n\
         pass out quick on lo0 all\n\
         pass out quick inet from any to <plc_allow>\n\
         pass out quick inet6 from any to <plc_allow>\n\
         pass out quick from any to {{ 224.0.0.0/4, 255.255.255.255, ff00::/8, fe80::/10 }}\n\
         pass out quick proto udp from any to any port {{ 67, 68, 547 }}\n\
         pass out quick proto {{ tcp, udp }} from any to <plc_dns> port 53\n\
         block return out quick all\n"
    )
}

impl Backend {
    pub fn enable(rules: &Rules) -> Result<Backend, String> {
        if !is_admin() {
            return Err("برنامه باید با دسترسی root اجرا شود".into());
        }
        cleanup_leftovers();
        spawn_watchdog();
        let b = Backend;
        b.apply(rules)?;
        Ok(b)
    }

    #[cfg(not(target_os = "macos"))]
    fn apply(&self, rules: &Rules) -> Result<(), String> {
        // Best-effort load netfilter modules (helps on minimal Arch/custom kernels)
        for m in ["nf_tables", "nf_conntrack", "nft_ct"] {
            let _ = Command::new("modprobe")
                .args(["-q", m])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        // Try stateful (with `ct state established,related accept`) first; if the kernel
        // lacks `nft_ct`/`nf_conntrack` (e.g. unrebooted Arch kernel upgrade), fall back
        // cleanly to the stateless ruleset which still permits all replies from @allow/@dns/DHCP.
        match feed("nft", &["-f", "-"], &nft_script(rules, true)) {
            Ok(_) => Ok(()),
            Err(first_err) => {
                feed("nft", &["-f", "-"], &nft_script(rules, false))
                    .map(|_| ())
                    .map_err(|fallback_err| format!("{first_err} | fallback: {fallback_err}"))
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn apply(&self, rules: &Rules) -> Result<(), String> {
        if std::fs::read_to_string(TOKEN_FILE).is_err() {
            // `pfctl -E` prints "Token : <n>"; keep it so the watchdog can release pf again
            let out = run("pfctl", &["-E"]).unwrap_or_default();
            if let Some(tok) = out.lines().find_map(|l| l.split_once("Token :").map(|(_, t)| t.trim().to_string())) {
                let _ = std::fs::write(TOKEN_FILE, tok);
            }
        }
        feed("pfctl", &["-a", ANCHOR, "-f", "-"], &pf_rules(rules))?;
        let _ = run("pfctl", &["-F", "states"]); // cut the connections that exist right now
        Ok(())
    }

    pub fn update(&mut self, rules: &Rules) -> Result<(), String> {
        self.apply(rules)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn active(&self) -> bool {
        Command::new("nft").args(["list", "table", "inet", "plcguard"]).stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |s| s.success())
    }

    #[cfg(target_os = "macos")]
    pub fn active(&self) -> bool {
        run("pfctl", &["-a", ANCHOR, "-sr"]).map_or(false, |t| t.contains("block return out quick"))
    }

    pub fn disable(&mut self) {
        cleanup_leftovers();
    }
}

pub fn cleanup_leftovers() {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = Command::new("nft").args(["delete", "table", "inet", "plcguard"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = run("pfctl", &["-a", ANCHOR, "-F", "all"]);
        if let Ok(tok) = std::fs::read_to_string(TOKEN_FILE) {
            let _ = run("pfctl", &["-X", tok.trim()]);
            let _ = std::fs::remove_file(TOKEN_FILE);
        }
    }
}

pub fn spawn_watchdog() {
    use std::os::unix::process::CommandExt;
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .args(["--fw-watchdog", &std::process::id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0) // survives the parent (own process group)
            .spawn();
    }
}

fn pid_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

pub fn run_watchdog(parent: u32) {
    while pid_alive(parent) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    cleanup_leftovers();
}

pub fn system_dns() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = vec![];
    #[cfg(target_os = "macos")]
    if let Some(t) = run("scutil", &["--dns"]) {
        for l in t.lines().filter(|l| l.trim_start().starts_with("nameserver[")) {
            if let Some((_, ip)) = l.split_once(':') {
                out.extend(parse_ips(ip));
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
            if let Ok(t) = std::fs::read_to_string(f) {
                for l in t.lines().filter(|l| l.trim_start().starts_with("nameserver")) {
                    out.extend(parse_ips(l.trim_start().trim_start_matches("nameserver")));
                }
            }
        }
        if let Some(t) = run("resolvectl", &["dns"]) {
            out.extend(parse_ips(&t));
        }
    }
    out.sort();
    out.dedup();
    out
}
