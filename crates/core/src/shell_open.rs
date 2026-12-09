//! Cross-platform helpers to open a downloaded/exported file or reveal it in its containing folder.
//! Works across Windows, macOS, and all Linux desktop environments (GNOME, KDE, Cinnamon, XFCE,
//! MATE, LXQt, Hyprland, Sway) — including when the app is running as `root` via `sudo`.

use std::path::Path;

/// Opens a file with the OS default application.
pub fn open_file(path_str: &str) -> Result<(), String> {
    let p = Path::new(path_str.trim());
    if path_str.trim().is_empty() || !p.exists() {
        return Err("فایل موردنظر در این مسیر پیدا نشد".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        let canonical = p.to_string_lossy().replace('/', "\\");
        let ok = std::process::Command::new("cmd")
            .args(["/C", "start", "", &canonical])
            .creation_flags(NO_WIN)
            .spawn()
            .is_ok();
        if !ok {
            std::process::Command::new("explorer")
                .arg(&canonical)
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(p)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_open_file(p)
    }
}

/// Opens the containing folder (highlighting the exact file when supported by the OS file manager).
pub fn open_folder(path_str: &str) -> Result<(), String> {
    let p = Path::new(path_str.trim());
    if path_str.trim().is_empty() {
        return Err("مسیر نامعتبر است".into());
    }
    let target_dir = if p.is_dir() {
        p.to_path_buf()
    } else if let Some(parent) = p.parent() {
        parent.to_path_buf()
    } else {
        p.to_path_buf()
    };
    if !target_dir.exists() {
        return Err("پوشه موردنظر پیدا نشد".into());
    }

    #[cfg(windows)]
    {
        let canonical = p.to_string_lossy().replace('/', "\\");
        let dir_s = target_dir.to_string_lossy().replace('/', "\\");
        if p.is_file() {
            // `/select,<path>` opens Explorer and highlights the exact file!
            let res = std::process::Command::new("explorer")
                .arg(format!("/select,{canonical}"))
                .spawn();
            if res.is_ok() {
                return Ok(());
            }
        }
        std::process::Command::new("explorer")
            .arg(&dir_s)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        if p.is_file() {
            std::process::Command::new("open")
                .args(["-R", &p.to_string_lossy()])
                .spawn()
                .map_err(|e| e.to_string())?;
        } else {
            std::process::Command::new("open")
                .arg(&target_dir)
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_open_folder(p, &target_dir)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_open_file(path: &Path) -> Result<(), String> {
    let target = path.to_string_lossy().into_owned();
    let script = r#"xdg-open "$1" >/dev/null 2>&1 || gio open "$1" >/dev/null 2>&1 || kde-open "$1" >/dev/null 2>&1 || kde-open5 "$1" >/dev/null 2>&1 || exo-open "$1" >/dev/null 2>&1"#;
    spawn_in_desktop_session("sh", &["-c", script, "plcguard-open", &target])
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_open_folder(path: &Path, dir: &Path) -> Result<(), String> {
    let dir_s = dir.to_string_lossy().into_owned();
    if path.is_file() {
        let uri = file_uri(path);
        // Try FreeDesktop FileManager1.ShowItems first (highlights the exact file in Nautilus, Dolphin,
        // Nemo, Thunar, Caja, PCManFM-Qt), falling back cleanly to opening the parent directory.
        let script = r#"
gdbus call --session --dest org.freedesktop.FileManager1 --object-path /org/freedesktop/FileManager1 --method org.freedesktop.FileManager1.ShowItems "['$1']" "" >/dev/null 2>&1 \
|| dbus-send --session --dest=org.freedesktop.FileManager1 --type=method_call /org/freedesktop/FileManager1 org.freedesktop.FileManager1.ShowItems array:string:"$1" string:"" >/dev/null 2>&1 \
|| xdg-open "$2" >/dev/null 2>&1 \
|| gio open "$2" >/dev/null 2>&1 \
|| kde-open "$2" >/dev/null 2>&1 \
|| exo-open "$2" >/dev/null 2>&1 \
|| nautilus "$2" >/dev/null 2>&1 \
|| dolphin "$2" >/dev/null 2>&1 \
|| nemo "$2" >/dev/null 2>&1 \
|| thunar "$2" >/dev/null 2>&1 \
|| caja "$2" >/dev/null 2>&1 \
|| pcmanfm "$2" >/dev/null 2>&1
"#;
        return spawn_in_desktop_session("sh", &["-c", script, "plcguard-folder", &uri, &dir_s]);
    }
    let script = r#"xdg-open "$1" >/dev/null 2>&1 || gio open "$1" >/dev/null 2>&1 || kde-open "$1" >/dev/null 2>&1 || exo-open "$1" >/dev/null 2>&1 || nautilus "$1" >/dev/null 2>&1 || dolphin "$1" >/dev/null 2>&1 || nemo "$1" >/dev/null 2>&1 || thunar "$1" >/dev/null 2>&1 || pcmanfm "$1" >/dev/null 2>&1"#;
    spawn_in_desktop_session("sh", &["-c", script, "plcguard-folder", &dir_s])
}

#[cfg(all(unix, not(target_os = "macos")))]
fn file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::from("file://");
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(*b as char);
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_in_desktop_session(prog: &str, args: &[&str]) -> Result<(), String> {
    use std::process::{Command, Stdio};

    let euid = current_euid();
    if euid == 0 {
        if let Some((user, uid, home)) = resolve_desktop_user() {
            let mut env_pairs = Vec::new();
            let runtime = format!("/run/user/{uid}");
            env_pairs.push(format!("HOME={}", home.to_string_lossy()));
            env_pairs.push(format!("USER={user}"));
            if Path::new(&runtime).is_dir() {
                env_pairs.push(format!("XDG_RUNTIME_DIR={runtime}"));
                let bus = format!("{runtime}/bus");
                if Path::new(&bus).exists() {
                    env_pairs.push(format!("DBUS_SESSION_BUS_ADDRESS=unix:path={bus}"));
                }
            }
            for k in [
                "DISPLAY",
                "XAUTHORITY",
                "WAYLAND_DISPLAY",
                "XDG_CURRENT_DESKTOP",
                "DESKTOP_SESSION",
                "XDG_SESSION_TYPE",
                "HYPRLAND_INSTANCE_SIGNATURE",
                "SWAYSOCK",
            ] {
                if let Ok(v) = std::env::var(k) {
                    if !v.trim().is_empty() {
                        env_pairs.push(format!("{k}={v}"));
                    }
                }
            }
            // Auto-discover WAYLAND_DISPLAY when `sudo` stripped it (critical on Hyprland/KDE/GNOME Wayland).
            if !env_pairs.iter().any(|e| e.starts_with("WAYLAND_DISPLAY=")) && Path::new(&runtime).is_dir() {
                let mut wl_cand: Option<String> = None;
                for name in ["wayland-1", "wayland-0"] {
                    if Path::new(&format!("{runtime}/{name}")).exists() {
                        wl_cand = Some(name.to_string());
                        break;
                    }
                }
                if wl_cand.is_none() {
                    if let Ok(entries) = std::fs::read_dir(&runtime) {
                        for e in entries.flatten() {
                            let n = e.file_name().to_string_lossy().into_owned();
                            if n.starts_with("wayland-") && !n.ends_with(".lock") {
                                wl_cand = Some(n);
                                break;
                            }
                        }
                    }
                }
                if let Some(wl) = wl_cand {
                    env_pairs.push(format!("WAYLAND_DISPLAY={wl}"));
                    if !env_pairs.iter().any(|e| e.starts_with("XDG_SESSION_TYPE=")) {
                        env_pairs.push("XDG_SESSION_TYPE=wayland".into());
                    }
                }
            }
            // Auto-discover HYPRLAND_INSTANCE_SIGNATURE from /run/user/<uid>/hypr/*
            if !env_pairs.iter().any(|e| e.starts_with("HYPRLAND_INSTANCE_SIGNATURE=")) {
                let hypr_dir = Path::new(&runtime).join("hypr");
                if let Ok(entries) = std::fs::read_dir(&hypr_dir) {
                    for e in entries.flatten() {
                        if e.path().is_dir() {
                            let sig = e.file_name().to_string_lossy().into_owned();
                            if !sig.is_empty() {
                                env_pairs.push(format!("HYPRLAND_INSTANCE_SIGNATURE={sig}"));
                                break;
                            }
                        }
                    }
                }
            }
            if !env_pairs.iter().any(|e| e.starts_with("DISPLAY=")) && Path::new("/tmp/.X11-unix/X0").exists() {
                env_pairs.push("DISPLAY=:0".into());
            }

            let mut cmd = Command::new("sudo");
            cmd.args(["-u", &user, "--", "env"])
                .args(&env_pairs)
                .arg(prog)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if cmd.spawn().is_ok() {
                return Ok(());
            }

            let mut cmd2 = Command::new("runuser");
            cmd2.args(["-u", &user, "--", "env"])
                .args(&env_pairs)
                .arg(prog)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if cmd2.spawn().is_ok() {
                return Ok(());
            }
        }
    }

    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn current_euid() -> u32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(v) = parts.get(1).or(parts.first()).and_then(|s| s.parse().ok()) {
                    return v;
                }
            }
        }
    }
    0
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_desktop_user() -> Option<(String, u32, std::path::PathBuf)> {
    let lookup_name = |name: &str| -> Option<(String, u32, std::path::PathBuf)> {
        let content = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in content.lines() {
            let p: Vec<&str> = line.split(':').collect();
            if p.len() >= 6 && p[0] == name {
                let uid = p[2].parse::<u32>().ok()?;
                if uid != 0 {
                    return Some((p[0].to_string(), uid, std::path::PathBuf::from(p[5])));
                }
            }
        }
        None
    };
    let lookup_uid = |target: u32| -> Option<(String, u32, std::path::PathBuf)> {
        let content = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in content.lines() {
            let p: Vec<&str> = line.split(':').collect();
            if p.len() >= 6 && p[2].parse::<u32>().ok() == Some(target) {
                return Some((p[0].to_string(), target, std::path::PathBuf::from(p[5])));
            }
        }
        None
    };

    for key in ["PLCGUARD_REAL_USER", "SUDO_USER"] {
        if let Ok(u) = std::env::var(key) {
            let u = u.trim();
            if !u.is_empty() && u != "root" {
                if let Some(info) = lookup_name(u) {
                    return Some(info);
                }
            }
        }
    }
    for key in ["PLCGUARD_REAL_UID", "PKEXEC_UID", "SUDO_UID"] {
        if let Ok(s) = std::env::var(key) {
            if let Ok(uid) = s.trim().parse::<u32>() {
                if uid != 0 {
                    if let Some(info) = lookup_uid(uid) {
                        return Some(info);
                    }
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/run/user") {
        let mut uids: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|&u| u >= 1000)
            .collect();
        uids.sort();
        for uid in uids {
            if let Some(info) = lookup_uid(uid) {
                return Some(info);
            }
        }
    }
    None
}
