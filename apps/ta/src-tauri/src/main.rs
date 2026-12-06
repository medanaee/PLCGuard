#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod firewall;

use plcguard_ta_engine::{DefaultParams, SavedRoster, Snapshot, StudentDetail, TaConfig, TaEngine};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

struct App {
    eng: Arc<TaEngine>,
}

fn with_port(a: &str) -> String {
    let a = a.trim();
    if a.contains(':') { a.to_string() } else { format!("{a}:47820") }
}

#[tauri::command]
fn get_snapshot(st: State<'_, App>) -> Snapshot {
    st.eng.snapshot()
}

/// Saved default list of allowed sites (factory default + everything saved before, merged between TAs).
#[tauri::command]
fn default_allowlist(st: State<'_, App>) -> Vec<String> {
    st.eng.default_allowlist()
}

/// Saves the default allowed sites for future exams; shared with the other TAs. Returns how many entries changed.
#[tauri::command]
fn save_default_allowlist(st: State<'_, App>, list: Vec<String>) -> usize {
    st.eng.save_default_allowlist(list)
}

#[tauri::command]
fn default_params(st: State<'_, App>) -> DefaultParams {
    st.eng.default_params()
}

#[tauri::command]
fn save_default_params(st: State<'_, App>, params: DefaultParams) -> DefaultParams {
    st.eng.save_default_params(params)
}

#[tauri::command]
fn saved_rosters(st: State<'_, App>) -> Vec<SavedRoster> {
    st.eng.saved_rosters()
}

#[tauri::command]
fn save_roster_preset(st: State<'_, App>, id: Option<String>, name: String, text: String) -> Result<Vec<SavedRoster>, String> {
    st.eng.save_roster_preset(id, name, text)
}

#[tauri::command]
fn delete_roster_preset(st: State<'_, App>, id: String) -> Vec<SavedRoster> {
    st.eng.delete_roster_preset(id)
}

#[tauri::command]
fn open_file(path: String) -> Result<(), String> {
    plcguard_core::shell_open::open_file(&path)
}

#[tauri::command]
fn open_folder(path: String) -> Result<(), String> {
    plcguard_core::shell_open::open_folder(&path)
}

#[tauri::command]
fn admin_status(st: State<'_, App>) -> serde_json::Value {
    let port = st.eng.listen_port();
    serde_json::json!({
        "is_admin": firewall::is_admin(),
        "os": std::env::consts::OS,
        "port": port,
    })
}

#[tauri::command]
async fn fix_firewall(st: State<'_, App>) -> Result<firewall::FirewallResult, String> {
    let port = st.eng.listen_port();
    tauri::async_runtime::spawn_blocking(move || firewall::ensure_ta_firewall_open(port))
        .await
        .map_err(|e| e.to_string())
}

/// Restarts the TA app with Administrator (Windows) or Root (Linux via sudo password / macOS) privileges
/// so it can automatically open the OS firewall inbound ports for students and secondary TAs.
#[tauri::command]
async fn relaunch_elevated(app: AppHandle, password: Option<String>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let pw = password.unwrap_or_default();
        if pw.is_empty() {
            return Err("لطفاً رمز عبور sudo را وارد کنید".into());
        }
        let mut check = Command::new("sudo")
            .args(["-S", "-k", "-v"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("اجرای sudo ناموفق بود: {e}"))?;
        if let Some(mut stdin) = check.stdin.take() {
            let _ = writeln!(stdin, "{pw}");
        }
        let out = check.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("رمز عبور sudo اشتباه است".into());
        }
        let _ = Command::new("xhost").arg("+SI:localuser:root").status();
        let mut env_args = Vec::new();
        for k in [
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_CURRENT_DESKTOP",
            "DESKTOP_SESSION",
            "XDG_SESSION_TYPE",
        ] {
            if let Ok(v) = std::env::var(k) {
                if !v.trim().is_empty() {
                    env_args.push(format!("{k}={v}"));
                }
            }
        }
        if let Ok(user) = std::env::var("USER") {
            let u = user.trim();
            if !u.is_empty() && u != "root" {
                env_args.push(format!("PLCGUARD_REAL_USER={u}"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let h = home.trim();
            if !h.is_empty() && h != "/root" {
                env_args.push(format!("PLCGUARD_REAL_HOME={h}"));
            }
        }
        env_args.push("GDK_BACKEND=x11".to_string());
        env_args.push("WEBKIT_DISABLE_DMABUF_RENDERER=1".to_string());
        let mut child = Command::new("sudo")
            .args(["-S", "-b", "env"])
            .args(&env_args)
            .arg(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("اجرای نسخه روت ناموفق بود: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{pw}");
            let _ = stdin.flush();
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
        app.exit(0);
        return Ok(());
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let _ = password;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    &format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display()),
                ])
                .creation_flags(0x0800_0000)
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        #[cfg(target_os = "macos")]
        {
            let script = format!("do shell script \"'{}' >/dev/null 2>&1 &\" with administrator privileges", exe.display());
            std::process::Command::new("osascript")
                .args(["-e", &script])
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        app.exit(0);
        Ok(())
    }
}

#[tauri::command]
async fn create_exam(st: State<'_, App>, name: String, ta_name: String, allowlist: Vec<String>, room_prefix: Option<String>) -> Result<String, String> {
    let port = st.eng.listen_port();
    std::thread::spawn(move || {
        let _ = firewall::ensure_ta_firewall_open(port);
    });
    let eng = st.eng.clone();
    tauri::async_runtime::spawn_blocking(move || eng.create_exam(&name, &ta_name, allowlist, room_prefix.as_deref().unwrap_or("")))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn join_exam(st: State<'_, App>, room: String, addr: String, ta_name: String) -> Result<(), String> {
    let port = st.eng.listen_port();
    std::thread::spawn(move || {
        let _ = firewall::ensure_ta_firewall_open(port);
    });
    let target = if addr.trim().is_empty() { String::new() } else { with_port(&addr) };
    st.eng.join_exam(&room, &target, &ta_name).await
}

#[tauri::command]
fn cancel_join(st: State<'_, App>) {
    st.eng.cancel_join()
}

#[tauri::command]
fn decide_join(st: State<'_, App>, ta_id: String, approve: bool) {
    st.eng.decide_join(&ta_id, approve)
}

#[tauri::command]
fn update_spec(st: State<'_, App>, allowlist: Vec<String>, grace_s: u32, tolerance_s: u32, warn_s: u32) -> Result<(), String> {
    st.eng.update_spec(allowlist, grace_s, tolerance_s, warn_s)
}

#[tauri::command]
fn refresh_required_bssid(st: State<'_, App>) -> Result<Option<String>, String> {
    st.eng.refresh_required_ssid()
}

#[tauri::command]
fn student_detail(st: State<'_, App>, student: String) -> StudentDetail {
    st.eng.student_detail(&student)
}

/// Any TA: sends an OS notification (with optional image) and/or toggles blue border or mellow sound for one student (or "*" for all).
#[tauri::command]
fn signal_student(st: State<'_, App>, student: String, notify: Option<String>, image: Option<String>, blue_border: Option<bool>, sound: Option<bool>) -> Result<(), String> {
    st.eng.signal_student_full(&student, notify, image, blue_border, sound)
}

/// Any TA: lets a student take the exam offline (or withdraws it).
#[tauri::command]
fn grant_offline(st: State<'_, App>, student: String, allow: bool) -> Result<(), String> {
    st.eng.grant_offline(&student, allow)
}

/// Any TA: grants or revokes a narrow per-student, per-item exemption for THIS exam only.
#[tauri::command]
fn set_exemption(st: State<'_, App>, student: String, category: String, item: String, allow: bool) -> Result<(), String> {
    st.eng.set_exemption(&student, &category, &item, allow)
}

/// Any TA: dismisses a student's false-positive report without granting an exemption.
#[tauri::command]
fn dismiss_fp_report(st: State<'_, App>, student: String, category: String, item: String) -> Result<(), String> {
    st.eng.dismiss_fp_report(&student, &category, &item)
}

/// Decrypts the student's offline log and saves it as CSV in the user's export folder.
#[tauri::command]
fn save_offline_log(app: AppHandle, st: State<'_, App>, student: String) -> Result<String, String> {
    let csv = st.eng.offline_log_csv(&student)?;
    let dir = resolve_export_dir(&app);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("offline-{student}.csv"));
    std::fs::write(&path, csv).map_err(|e| e.to_string())?;
    chown_export_path(&dir);
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn set_roster(st: State<'_, App>, text: String) -> Result<usize, String> {
    st.eng.set_roster(&text)
}

#[tauri::command]
fn append_roster(st: State<'_, App>, text: String) -> Result<(usize, usize), String> {
    st.eng.append_roster(&text)
}

#[tauri::command]
fn start_exam(st: State<'_, App>) -> Result<(), String> {
    st.eng.start_exam()
}

#[tauri::command]
fn pause_exam(st: State<'_, App>) -> Result<(), String> {
    st.eng.pause_exam()
}

#[tauri::command]
fn resume_exam(st: State<'_, App>) -> Result<(), String> {
    st.eng.resume_exam()
}

#[tauri::command]
fn end_exam(st: State<'_, App>) -> Result<(), String> {
    st.eng.end_exam()
}

#[tauri::command]
fn clear_overlay(st: State<'_, App>, student: Option<String>) -> Result<(), String> {
    st.eng.clear_overlay(student)
}

#[tauri::command]
fn reset_exam(st: State<'_, App>) {
    st.eng.reset_exam()
}

#[tauri::command]
fn add_peer(st: State<'_, App>, addr: String) {
    st.eng.add_peer(&with_port(&addr))
}

#[tauri::command]
fn stage_file_chunk(id: String, chunk: Vec<u8>, reset: bool) -> Result<String, String> {
    use std::io::Write;
    let safe_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if safe_id.is_empty() {
        return Err("شناسه نامعتبر".into());
    }
    let path = std::env::temp_dir().join(format!("plcguard-ta-stage-{safe_id}"));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(reset)
        .append(!reset)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(&chunk).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn add_shared_file(st: State<'_, App>, name: String, path: String) -> Result<plcguard_core::protocol::SharedFileMeta, String> {
    let p = std::path::PathBuf::from(&path);
    let res = st.eng.add_shared_file(&name, &p);
    let _ = std::fs::remove_file(&p);
    res
}

#[tauri::command]
fn remove_shared_file(st: State<'_, App>, file_id: String) -> Result<(), String> {
    st.eng.remove_shared_file(&file_id)
}

#[tauri::command]
fn set_files_visible(st: State<'_, App>, visible: bool) -> Result<(), String> {
    st.eng.set_files_visible(visible)
}

#[tauri::command]
fn set_uploads_open(st: State<'_, App>, open: bool) -> Result<(), String> {
    st.eng.set_uploads_open(open)
}

#[tauri::command]
fn set_max_upload_mb(st: State<'_, App>, max_mb: u32) -> Result<(), String> {
    st.eng.set_max_upload_mb(max_mb)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_linux_real_user() -> Option<(u32, u32, std::path::PathBuf)> {
    let lookup_name = |name: &str| -> Option<(u32, u32, std::path::PathBuf)> {
        let content = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in content.lines() {
            let p: Vec<&str> = line.split(':').collect();
            if p.len() >= 6 && p[0] == name {
                let uid = p[2].parse::<u32>().ok()?;
                let gid = p[3].parse::<u32>().ok()?;
                if uid != 0 {
                    return Some((uid, gid, std::path::PathBuf::from(p[5])));
                }
            }
        }
        None
    };
    let lookup_uid = |target: u32| -> Option<(u32, u32, std::path::PathBuf)> {
        let content = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in content.lines() {
            let p: Vec<&str> = line.split(':').collect();
            if p.len() >= 6 && p[2].parse::<u32>().ok() == Some(target) {
                let gid = p[3].parse::<u32>().ok()?;
                return Some((target, gid, std::path::PathBuf::from(p[5])));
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
    // Fallback: scan /run/user/<uid> (>= 1000) for the active desktop user session
    if let Ok(entries) = std::fs::read_dir("/run/user") {
        let mut uids: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .filter(|&u| u >= 1000)
            .collect();
        uids.sort();
        for uid in uids {
            if let Some(info) = lookup_uid(uid) {
                if info.2.is_dir() {
                    return Some(info);
                }
            }
        }
    }
    // Fallback: explicit PLCGUARD_REAL_HOME
    if let Ok(h) = std::env::var("PLCGUARD_REAL_HOME") {
        let p = std::path::PathBuf::from(h.trim());
        if p.is_dir() && p != std::path::Path::new("/root") {
            return Some((1000, 1000, p));
        }
    }
    None
}

/// Ensures files/folders exported while running as root on Linux are owned by the real desktop user.
fn chown_export_path(path: &std::path::Path) {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if firewall::is_admin() {
            if let Some((uid, gid, _)) = resolve_linux_real_user() {
                let owner = format!("{uid}:{gid}");
                let _ = std::process::Command::new("chown")
                    .args(["-R", &owner, &path.to_string_lossy()])
                    .status();
            }
        }
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let _ = path;
    }
}

/// Resolves a human-accessible export directory with multi-step fallbacks.
/// On Linux when running as root (`sudo`), resolves the real desktop user's
/// `Downloads/PLCGuard` -> `Documents/PLCGuard` -> `Desktop/PLCGuard` -> `~/PLCGuard` -> `/tmp/PLCGuard-exports`
/// so exported reports & student files NEVER end up trapped inside `/root/PLCGuard`.
fn resolve_export_dir(app: &AppHandle) -> std::path::PathBuf {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some((_, _, home)) = resolve_linux_real_user() {
            for sub in ["Downloads", "Documents", "Desktop"] {
                let cand = home.join(sub);
                if cand.is_dir() {
                    return cand.join("PLCGuard");
                }
            }
            if home.is_dir() && home != std::path::Path::new("/root") {
                return home.join("PLCGuard");
            }
        }
        // If running as root and no real user home was found, use /tmp rather than /root
        if firewall::is_admin() {
            return std::path::PathBuf::from("/tmp/PLCGuard-exports");
        }
    }
    if let Ok(d) = app.path().document_dir() {
        return d.join("PLCGuard");
    }
    if let Ok(d) = app.path().download_dir() {
        return d.join("PLCGuard");
    }
    if let Ok(h) = app.path().home_dir() {
        return h.join("PLCGuard");
    }
    if let Ok(d) = app.path().app_data_dir() {
        return d.join("exports");
    }
    std::env::temp_dir().join("PLCGuard-exports")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[tauri::command]
fn export_upload(app: AppHandle, st: State<'_, App>, file_id: String) -> Result<String, String> {
    let base = resolve_export_dir(&app);
    let dir = base.join("uploads");
    let res = st.eng.export_upload(&file_id, &dir)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_all_uploads(app: AppHandle, st: State<'_, App>) -> Result<(usize, String), String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("exam-files-{}.zip", now_secs()));
    let res = st.eng.export_uploads_zip(&path)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_student_uploads_zip(app: AppHandle, st: State<'_, App>, student_id: String) -> Result<(usize, String), String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("files-{}-{}.zip", student_id, now_secs()));
    let res = st.eng.export_student_uploads_zip(&student_id, &path)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_student_report_zip(app: AppHandle, st: State<'_, App>, student_id: String) -> Result<String, String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("report-{}-{}.zip", student_id, now_secs()));
    let res = st.eng.export_student_zip(&student_id, &path, false)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_student_all_zip(app: AppHandle, st: State<'_, App>, student_id: String) -> Result<String, String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("student-full-{}-{}.zip", student_id, now_secs()));
    let res = st.eng.export_student_zip(&student_id, &path, true)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_all_data_zip(app: AppHandle, st: State<'_, App>) -> Result<String, String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("exam-full-{}.zip", now_secs()));
    let res = st.eng.export_all_data_zip(&path)?;
    chown_export_path(&base);
    Ok(res)
}

#[tauri::command]
fn export_reports_zip(app: AppHandle, st: State<'_, App>) -> Result<String, String> {
    let base = resolve_export_dir(&app);
    let path = base.join(format!("exam-reports-{}.zip", now_secs()));
    let res = st.eng.export_reports_zip(&path)?;
    chown_export_path(&base);
    Ok(res)
}

/// Writes a CSV into the user's export folder and returns its path.
#[tauri::command]
fn save_export(app: AppHandle, st: State<'_, App>, kind: String) -> Result<String, String> {
    let dir = resolve_export_dir(&app);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = now_secs();
    let path = dir.join(format!("exam-{kind}-{ts}.csv"));
    std::fs::write(&path, st.eng.export_csv(&kind)).map_err(|e| e.to_string())?;
    chown_export_path(&dir);
    Ok(path.to_string_lossy().into_owned())
}

fn install_crash_log() {
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        let path = std::env::temp_dir().join("plcguard-ta-crash.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            use std::io::Write;
            let _ = writeln!(f, "{info}\n{bt}\n");
        }
    }));
}

fn main() {
    install_crash_log();
    tauri::Builder::default()
        .setup(|app| {
            let handle = app.handle().clone();
            let dir = app.path().app_data_dir()?;
            let sink: plcguard_ta_engine::Sink = Arc::new(move |s: Snapshot| {
                let _ = handle.emit("ta-snapshot", &s);
            });
            let eng = tauri::async_runtime::block_on(TaEngine::open(TaConfig { data_dir: dir, listen_port: 0 }, sink))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let port = eng.listen_port();
            // Automatically open the OS firewall inbound ports on startup when running with Admin/Root rights.
            std::thread::spawn(move || {
                let _ = firewall::ensure_ta_firewall_open(port);
            });
            app.manage(App { eng: Arc::new(eng) });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            admin_status, fix_firewall, relaunch_elevated, open_file, open_folder,
            get_snapshot, default_allowlist, save_default_allowlist, default_params, save_default_params, saved_rosters, save_roster_preset, delete_roster_preset, student_detail, signal_student, grant_offline, set_exemption, dismiss_fp_report, save_offline_log, create_exam, join_exam, cancel_join, decide_join, update_spec, refresh_required_bssid, set_roster, append_roster, start_exam, pause_exam, resume_exam, end_exam, clear_overlay, add_peer, reset_exam, save_export,
            stage_file_chunk, add_shared_file, remove_shared_file, set_files_visible, set_uploads_open, set_max_upload_mb, export_upload, export_all_uploads, export_student_uploads_zip, export_student_report_zip, export_student_all_zip, export_all_data_zip, export_reports_zip
        ])
        .run(tauri::generate_context!())
        .expect("error while running PLCGuard TA");
}
