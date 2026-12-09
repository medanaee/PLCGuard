#![cfg(all(unix, not(target_os = "macos")))]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Major Linux desktop environments & compositors we have dedicated bridges for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopEnv {
    Gnome,
    Kde,
    Cinnamon,
    Xfce,
    Hyprland,
    Sway,
    Mate,
    Other(String),
}

impl DesktopEnv {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Gnome => "gnome",
            Self::Kde => "kde",
            Self::Cinnamon => "cinnamon",
            Self::Xfce => "xfce",
            Self::Hyprland => "hyprland",
            Self::Sway => "sway",
            Self::Mate => "mate",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// Resolved desktop user & graphical session environment.
/// Works identically whether PLCGuard was launched as a normal user, via `sudo`,
/// via `pkexec`, or via the in-app `relaunch_elevated` flow.
#[derive(Debug, Clone)]
pub struct SessionContext {
    pub is_root: bool,
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub display: String,
    pub xauthority: String,
    pub wayland_display: String,
    pub xdg_runtime_dir: String,
    pub dbus_address: String,
    pub xdg_current_desktop: String,
    pub desktop_session: String,
    pub xdg_session_type: String,
    pub hyprland_sig: String,
    pub sway_sock: String,
    pub desktop_env: DesktopEnv,
}

impl SessionContext {
    pub fn discover() -> Self {
        let euid = current_euid();
        let is_root = euid == 0;

        let (user, uid, gid, home) = resolve_desktop_user(is_root, euid);
        let proc_env = if is_root && uid != 0 {
            read_user_session_env_from_proc(uid)
        } else {
            HashMap::new()
        };

        let get_env = |key: &str| -> String {
            if let Ok(v) = std::env::var(key) {
                let t = v.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
            proc_env.get(key).cloned().unwrap_or_default()
        };

        let mut xdg_runtime_dir = get_env("XDG_RUNTIME_DIR");
        if xdg_runtime_dir.is_empty() && uid != 0 {
            let candidate = format!("/run/user/{uid}");
            if Path::new(&candidate).is_dir() {
                xdg_runtime_dir = candidate;
            }
        }

        let mut dbus_address = get_env("DBUS_SESSION_BUS_ADDRESS");
        if dbus_address.is_empty() && !xdg_runtime_dir.is_empty() {
            let bus = format!("{xdg_runtime_dir}/bus");
            if Path::new(&bus).exists() {
                dbus_address = format!("unix:path={bus}");
            }
        }

        let mut display = get_env("DISPLAY");
        if display.is_empty() {
            if Path::new("/tmp/.X11-unix/X0").exists() {
                display = ":0".to_string();
            } else if Path::new("/tmp/.X11-unix/X1").exists() {
                display = ":1".to_string();
            }
        }

        let mut xauthority = get_env("XAUTHORITY");
        if xauthority.is_empty() {
            let default_xauth = home.join(".Xauthority");
            if default_xauth.exists() {
                xauthority = default_xauth.to_string_lossy().into_owned();
            }
        }

        let mut wayland_display = get_env("WAYLAND_DISPLAY");
        if wayland_display.is_empty() && !xdg_runtime_dir.is_empty() {
            for cand in ["wayland-0", "wayland-1"] {
                if Path::new(&format!("{xdg_runtime_dir}/{cand}")).exists() {
                    wayland_display = cand.to_string();
                    break;
                }
            }
        }

        let xdg_current_desktop = get_env("XDG_CURRENT_DESKTOP");
        let desktop_session = get_env("DESKTOP_SESSION");
        let xdg_session_type = get_env("XDG_SESSION_TYPE");
        let mut hyprland_sig = get_env("HYPRLAND_INSTANCE_SIGNATURE");
        if hyprland_sig.is_empty() {
            hyprland_sig = discover_hyprland_sig(&xdg_runtime_dir);
        }

        let mut sway_sock = get_env("SWAYSOCK");
        if sway_sock.is_empty() {
            sway_sock = discover_sway_sock(&xdg_runtime_dir);
        }

        let desktop_env = detect_desktop_env(
            &xdg_current_desktop,
            &desktop_session,
            &hyprland_sig,
            &sway_sock,
        );

        Self {
            is_root,
            user,
            uid,
            gid,
            home,
            display,
            xauthority,
            wayland_display,
            xdg_runtime_dir,
            dbus_address,
            xdg_current_desktop,
            desktop_session,
            xdg_session_type,
            hyprland_sig,
            sway_sock,
            desktop_env,
        }
    }

    /// Environment pairs needed to talk to the user's graphical/D-Bus session.
    pub fn session_env_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        let mut push = |k: &str, v: &str| {
            if !v.is_empty() {
                pairs.push((k.to_string(), v.to_string()));
            }
        };
        push("HOME", &self.home.to_string_lossy());
        push("USER", &self.user);
        push("DISPLAY", &self.display);
        push("XAUTHORITY", &self.xauthority);
        push("WAYLAND_DISPLAY", &self.wayland_display);
        push("XDG_RUNTIME_DIR", &self.xdg_runtime_dir);
        push("DBUS_SESSION_BUS_ADDRESS", &self.dbus_address);
        push("XDG_CURRENT_DESKTOP", &self.xdg_current_desktop);
        push("DESKTOP_SESSION", &self.desktop_session);
        push("XDG_SESSION_TYPE", &self.xdg_session_type);
        push("HYPRLAND_INSTANCE_SIGNATURE", &self.hyprland_sig);
        push("SWAYSOCK", &self.sway_sock);
        pairs
    }

    /// Runs a command inside the real desktop user's session (dropping privileges
    /// via `sudo -u <user>` if currently running as root).
    pub fn run_as_user(&self, program: &str, args: &[&str]) -> std::io::Result<Output> {
        if self.is_root && self.uid != 0 && !self.user.is_empty() && self.user != "root" {
            let mut cmd = Command::new("sudo");
            cmd.args(["-u", &self.user, "--", "env"]);
            for (k, v) in self.session_env_pairs() {
                cmd.arg(format!("{k}={v}"));
            }
            cmd.arg(program);
            cmd.args(args);
            let out = cmd.output();
            if out.is_ok() {
                return out;
            }
            // Fallback to `runuser` if `sudo` failed for any reason
            let mut cmd2 = Command::new("runuser");
            cmd2.args(["-u", &self.user, "--", "env"]);
            for (k, v) in self.session_env_pairs() {
                cmd2.arg(format!("{k}={v}"));
            }
            cmd2.arg(program);
            cmd2.args(args);
            return cmd2.output();
        }

        let mut cmd = Command::new(program);
        for (k, v) in self.session_env_pairs() {
            cmd.env(k, v);
        }
        cmd.args(args);
        cmd.output()
    }

    /// Spawns a detached background process inside the real desktop user's session.
    pub fn spawn_as_user(&self, program: &str, args: &[&str]) -> std::io::Result<()> {
        if self.is_root && self.uid != 0 && !self.user.is_empty() && self.user != "root" {
            let mut cmd = Command::new("sudo");
            cmd.args(["-u", &self.user, "--", "env"]);
            for (k, v) in self.session_env_pairs() {
                cmd.arg(format!("{k}={v}"));
            }
            cmd.arg(program);
            cmd.args(args);
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            return Ok(());
        }

        let mut cmd = Command::new(program);
        for (k, v) in self.session_env_pairs() {
            cmd.env(k, v);
        }
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        Ok(())
    }

    /// Writes a file into the desktop user's home/config dir and ensures proper ownership.
    pub fn write_user_file(&self, path: &Path, content: &str, executable: bool) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            self.chown_to_user(parent);
        }
        fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
        let mode = if executable { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        self.chown_to_user(path);
        Ok(())
    }

    /// Writes a system-wide file when running as root (best-effort fallback).
    pub fn write_system_file(&self, path: &Path, content: &str, executable: bool) -> Result<(), String> {
        if !self.is_root {
            return Err("not root".into());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
        let mode = if executable { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        Ok(())
    }

    /// Recursively fixes ownership of `path` to the desktop user when running as root.
    pub fn chown_to_user(&self, path: &Path) {
        if self.is_root && self.uid != 0 {
            let owner = format!("{}:{}", self.uid, self.gid);
            let _ = Command::new("chown")
                .args(["-R", &owner, &path.to_string_lossy()])
                .status();
        }
    }

    /// Calls a D-Bus method on the user's session bus with multiple CLI fallbacks (`gdbus`, `busctl`, `dbus-send`).
    pub fn dbus_call_string(
        &self,
        dest: &str,
        object_path: &str,
        method: &str,
        arg: Option<&str>,
    ) -> Result<String, String> {
        // Attempt 1: gdbus
        let mut gdbus_args = vec![
            "call",
            "--session",
            "--dest",
            dest,
            "--object-path",
            object_path,
            "--method",
            method,
        ];
        if let Some(a) = arg {
            gdbus_args.push(a);
        }
        if let Ok(out) = self.run_as_user("gdbus", &gdbus_args) {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
        }

        // Attempt 2: busctl --user
        if let Some((iface, member)) = method.rsplit_once('.') {
            let mut busctl_args = vec!["--user", "call", dest, object_path, iface, member];
            if let Some(a) = arg {
                busctl_args.push("s");
                busctl_args.push(a);
            }
            if let Ok(out) = self.run_as_user("busctl", &busctl_args) {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
                }
            }
        }

        // Attempt 3: dbus-send
        let dest_arg = format!("--dest={dest}");
        let mut send_args = vec![
            "--session",
            "--print-reply=literal",
            &dest_arg,
            object_path,
            method,
        ];
        let owned_arg;
        if let Some(a) = arg {
            owned_arg = format!("string:{a}");
            send_args.push(&owned_arg);
        }
        if let Ok(out) = self.run_as_user("dbus-send", &send_args) {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }

        Err(format!("D-Bus call {dest} {method} failed across gdbus/busctl/dbus-send"))
    }
}

/// Collects environment variables to preserve across `sudo` in `relaunch_elevated`.
pub fn preserved_session_env_for_sudo() -> Vec<String> {
    let keys = [
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        "XDG_SESSION_TYPE",
        "GNOME_SHELL_SESSION_MODE",
        "KDE_FULL_SESSION",
        "KDE_SESSION_VERSION",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "SWAYSOCK",
        "I3SOCK",
        "SESSION_MANAGER",
    ];
    let mut vars = Vec::new();
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                vars.push(format!("{k}={v}"));
            }
        }
    }
    // Preserve real user identity explicitly so the elevated process always knows who owns the desktop.
    if let Ok(user) = std::env::var("USER") {
        if !user.trim().is_empty() && user.trim() != "root" {
            vars.push(format!("PLCGUARD_REAL_USER={}", user.trim()));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() && home.trim() != "/root" {
            vars.push(format!("PLCGUARD_REAL_HOME={}", home.trim()));
        }
    }
    let uid = current_euid();
    if uid != 0 {
        vars.push(format!("PLCGUARD_REAL_UID={uid}"));
        let pulse = format!("/run/user/{uid}/pulse/native");
        if Path::new(&pulse).exists() {
            vars.push(format!("PULSE_SERVER=unix:{pulse}"));
        }
    }
    vars
}

fn current_euid() -> u32 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(euid_str) = parts.get(1).or(parts.first()) {
                    if let Ok(v) = euid_str.parse::<u32>() {
                        return v;
                    }
                }
            }
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn resolve_desktop_user(is_root: bool, euid: u32) -> (String, u32, u32, PathBuf) {
    // 1. Explicit preserved env or SUDO_USER / PKEXEC_UID
    if is_root {
        for key in ["PLCGUARD_REAL_USER", "SUDO_USER"] {
            if let Ok(u) = std::env::var(key) {
                let u = u.trim();
                if !u.is_empty() && u != "root" {
                    if let Some(info) = lookup_passwd_by_name(u) {
                        return info;
                    }
                }
            }
        }
        for key in ["PLCGUARD_REAL_UID", "PKEXEC_UID", "SUDO_UID"] {
            if let Ok(uid_s) = std::env::var(key) {
                if let Ok(uid) = uid_s.trim().parse::<u32>() {
                    if uid != 0 {
                        if let Some(info) = lookup_passwd_by_uid(uid) {
                            return info;
                        }
                    }
                }
            }
        }
        // 2. Scan /run/user/<uid> for an active graphical session
        if let Ok(entries) = fs::read_dir("/run/user") {
            let mut uids: Vec<u32> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
                .filter(|&u| u >= 1000)
                .collect();
            uids.sort();
            for uid in uids {
                if Path::new(&format!("/run/user/{uid}/bus")).exists() {
                    if let Some(info) = lookup_passwd_by_uid(uid) {
                        return info;
                    }
                }
            }
        }
    }

    if let Some(info) = lookup_passwd_by_uid(euid) {
        return info;
    }

    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"));
    (user, euid, euid, home)
}

fn lookup_passwd_by_name(name: &str) -> Option<(String, u32, u32, PathBuf)> {
    let content = fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 && parts[0] == name {
            let uid = parts[2].parse().ok()?;
            let gid = parts[3].parse().ok()?;
            return Some((parts[0].to_string(), uid, gid, PathBuf::from(parts[5])));
        }
    }
    None
}

fn lookup_passwd_by_uid(target_uid: u32) -> Option<(String, u32, u32, PathBuf)> {
    let content = fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 {
            if let Ok(uid) = parts[2].parse::<u32>() {
                if uid == target_uid {
                    let gid = parts[3].parse().ok()?;
                    return Some((parts[0].to_string(), uid, gid, PathBuf::from(parts[5])));
                }
            }
        }
    }
    None
}

/// Reads graphical session environment variables from the user's running compositor/DE process in `/proc`.
fn read_user_session_env_from_proc(target_uid: u32) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let interesting_comms = [
        "gnome-shell",
        "kwin_wayland",
        "kwin_x11",
        "plasmashell",
        "cinnamon",
        "xfce4-session",
        "xfwm4",
        "Hyprland",
        "sway",
        "mate-session",
        "marco",
        "systemd",
    ];
    let wanted_keys = [
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        "XDG_SESSION_TYPE",
        "HYPRLAND_INSTANCE_SIGNATURE",
        "SWAYSOCK",
    ];

    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let p = entry.path();
        let Ok(comm) = fs::read_to_string(p.join("comm")) else {
            continue;
        };
        let comm = comm.trim();
        if !interesting_comms.iter().any(|&c| c.eq_ignore_ascii_case(comm)) {
            continue;
        }
        let Ok(status) = fs::read_to_string(p.join("status")) else {
            continue;
        };
        let mut uid_match = false;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(u) = rest.split_whitespace().next() {
                    if u.parse::<u32>().ok() == Some(target_uid) {
                        uid_match = true;
                    }
                }
                break;
            }
        }
        if !uid_match {
            continue;
        }
        let Ok(raw_env) = fs::read(p.join("environ")) else {
            continue;
        };
        for item in raw_env.split(|&b| b == 0) {
            if let Ok(s) = std::str::from_utf8(item) {
                if let Some((k, v)) = s.split_once('=') {
                    if wanted_keys.contains(&k) && !v.is_empty() && !map.contains_key(k) {
                        map.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    map
}

fn discover_hyprland_sig(xdg_runtime_dir: &str) -> String {
    for base in [format!("{xdg_runtime_dir}/hypr"), "/tmp/hypr".to_string()] {
        if let Ok(entries) = fs::read_dir(&base) {
            for e in entries.flatten() {
                if e.path().is_dir() && e.path().join(".socket.sock").exists() {
                    return e.file_name().to_string_lossy().into_owned();
                }
            }
        }
    }
    String::new()
}

fn discover_sway_sock(xdg_runtime_dir: &str) -> String {
    if xdg_runtime_dir.is_empty() {
        return String::new();
    }
    if let Ok(entries) = fs::read_dir(xdg_runtime_dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("sway-ipc.") && name.ends_with(".sock") {
                return e.path().to_string_lossy().into_owned();
            }
        }
    }
    String::new()
}

fn detect_desktop_env(
    xdg_current_desktop: &str,
    desktop_session: &str,
    hyprland_sig: &str,
    sway_sock: &str,
) -> DesktopEnv {
    let combined = format!("{xdg_current_desktop}:{desktop_session}").to_lowercase();
    if !hyprland_sig.is_empty() || combined.contains("hyprland") {
        return DesktopEnv::Hyprland;
    }
    if !sway_sock.is_empty() || combined.contains("sway") {
        return DesktopEnv::Sway;
    }
    if combined.contains("cinnamon") || combined.contains("x-cinnamon") {
        return DesktopEnv::Cinnamon;
    }
    if combined.contains("kde") || combined.contains("plasma") {
        return DesktopEnv::Kde;
    }
    if combined.contains("gnome") || combined.contains("ubuntu") || combined.contains("pop") || combined.contains("zorin") {
        // Double-check it's not XFCE/KDE/Cinnamon on Ubuntu
        if !combined.contains("xfce") && !combined.contains("mate") {
            return DesktopEnv::Gnome;
        }
    }
    if combined.contains("xfce") {
        return DesktopEnv::Xfce;
    }
    if combined.contains("mate") {
        return DesktopEnv::Mate;
    }

    // Fallback: inspect running window managers / shells in /proc
    let running = list_running_comms();
    if running.iter().any(|c| c == "Hyprland") {
        return DesktopEnv::Hyprland;
    }
    if running.iter().any(|c| c == "sway") {
        return DesktopEnv::Sway;
    }
    if running.iter().any(|c| c == "cinnamon") {
        return DesktopEnv::Cinnamon;
    }
    if running.iter().any(|c| c == "kwin_wayland" || c == "kwin_x11" || c == "plasmashell") {
        return DesktopEnv::Kde;
    }
    if running.iter().any(|c| c == "gnome-shell") {
        return DesktopEnv::Gnome;
    }
    if running.iter().any(|c| c == "xfwm4" || c == "xfce4-session") {
        return DesktopEnv::Xfce;
    }
    if running.iter().any(|c| c == "marco" || c == "mate-session") {
        return DesktopEnv::Mate;
    }

    DesktopEnv::Other(if xdg_current_desktop.is_empty() {
        "unknown".into()
    } else {
        xdg_current_desktop.to_string()
    })
}

fn list_running_comms() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for e in entries.flatten() {
        let fname = e.file_name();
        if !fname.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(e.path().join("comm")) {
            out.push(comm.trim().to_string());
        }
    }
    out
}
