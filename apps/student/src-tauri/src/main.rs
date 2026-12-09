#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(all(unix, not(target_os = "macos")))]
mod linux_wm;

use plcguard_student_engine::{StudentConfig, StudentEngine, UiState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

#[derive(Default)]
struct App {
    engine: Mutex<Option<Arc<StudentEngine>>>,
}

static OVERLAY_ON: AtomicBool = AtomicBool::new(false);
static OVERLAY_CLICKABLE: AtomicBool = AtomicBool::new(false);
static ELEVATING: AtomicBool = AtomicBool::new(false);
static VPN_ON: AtomicBool = AtomicBool::new(false);
static SOUND_ON: AtomicBool = AtomicBool::new(false);
static LAST_NOTIFY_ID: std::sync::LazyLock<Mutex<String>> = std::sync::LazyLock::new(|| Mutex::new(String::new()));

/// Unmutes and raises the OS master output volume to 100% before playing the mellow TA alert melody.
fn unmute_and_max_volume() {
    std::thread::spawn(|| {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // VK_VOLUME_UP (0xAF = 175) both unmutes and steps volume up by 2% per press -> 50 presses = 100%.
            let script = "$w = New-Object -ComObject WScript.Shell; 1..50 | ForEach-Object { $w.SendKeys([char]175) }";
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
                .creation_flags(0x0800_0000)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("osascript")
                .args(["-e", "set volume output muted false", "-e", "set volume output volume 100"])
                .status();
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let real_user = std::env::var("PLCGUARD_REAL_USER")
                .or_else(|_| std::env::var("SUDO_USER"))
                .ok();
            if let Some(sudo_user) = real_user {
                let u = sudo_user.trim();
                if !u.is_empty() && u != "root" {
                    let uid = std::process::Command::new("id")
                        .args(["-u", u])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .unwrap_or_default();
                    if !uid.is_empty() {
                        let xdg = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
                        let _ = std::process::Command::new("sudo")
                            .args(["-u", u, "env", &xdg, "pactl", "set-sink-mute", "@DEFAULT_SINK@", "0"])
                            .status();
                        let _ = std::process::Command::new("sudo")
                            .args(["-u", u, "env", &xdg, "pactl", "set-sink-volume", "@DEFAULT_SINK@", "100%"])
                            .status();
                        let _ = std::process::Command::new("sudo")
                            .args(["-u", u, "env", &xdg, "amixer", "-q", "sset", "Master", "100%", "unmute"])
                            .status();
                        return;
                    }
                }
            }
            let _ = std::process::Command::new("pactl").args(["set-sink-mute", "@DEFAULT_SINK@", "0"]).status();
            let _ = std::process::Command::new("pactl").args(["set-sink-volume", "@DEFAULT_SINK@", "100%"]).status();
            let _ = std::process::Command::new("amixer").args(["-q", "sset", "Master", "100%", "unmute"]).status();
        }
    });
}

/// Sends a native OS notification (Windows Toast, macOS Notification Center, Linux notify-send under SUDO_USER).
fn send_os_notification(body: &str) {
    let text = body.trim().to_string();
    if text.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let esc = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\'', "''");
            let script = format!(
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
                 $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
                 $nodes = $xml.GetElementsByTagName('text'); \
                 $nodes.Item(0).AppendChild($xml.CreateTextNode('PLCGuard — پیام TA')) > $null; \
                 $nodes.Item(1).AppendChild($xml.CreateTextNode('{esc}')) > $null; \
                 $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
                 [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast)"
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
                .creation_flags(0x0800_0000)
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            let esc = text.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!("display notification \"{esc}\" with title \"PLCGuard\" subtitle \"پیام TA\"");
            let _ = std::process::Command::new("osascript").args(["-e", &script]).status();
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let real_user = std::env::var("PLCGUARD_REAL_USER")
                .or_else(|_| std::env::var("SUDO_USER"))
                .ok();
            if let Some(sudo_user) = real_user {
                let u = sudo_user.trim();
                if !u.is_empty() && u != "root" {
                    let uid = std::process::Command::new("id")
                        .args(["-u", u])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .unwrap_or_default();
                    if !uid.is_empty() {
                        let _ = std::process::Command::new("sudo")
                            .args(["-u", u, "env", &format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"), "notify-send", "-a", "PLCGuard", "PLCGuard — پیام TA", &text])
                            .status();
                        return;
                    }
                }
            }
            let _ = std::process::Command::new("notify-send").args(["-a", "PLCGuard", "PLCGuard — پیام TA", &text]).status();
        }
    });
}

#[derive(serde::Serialize)]
struct OverlayPayload {
    red: bool,
    blue: bool,
    sound: bool,
    accepted: bool,
    phase: String,
    violation: bool,
    sid: String,
    online: bool,
    notify_id: String,
    notify: Option<String>,
    notify_image: Option<String>,
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_monitor_rect(app: &AppHandle) -> Option<linux_wm::OverlayRect> {
    let m = app.primary_monitor().ok()??;
    let p = m.position();
    let s = m.size();
    // Keep height 2px shorter than exact monitor height so GNOME Mutter never treats
    // this undecorated overlay as legacy-fullscreen (which hides the top bar & Ubuntu Dock).
    Some(linux_wm::OverlayRect {
        x: p.x,
        y: p.y,
        width: s.width as i32,
        height: (s.height as i32 - 2).max(100),
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_force_overlay_top(app: &AppHandle, w: &tauri::WebviewWindow) {
    let click_through = !OVERLAY_CLICKABLE.load(Ordering::SeqCst);
    // CRITICAL: Never call `w.set_fullscreen(true)` on Linux!
    // Compositors (Mutter, KWin, Xfwm4, Muffin) unredirect `_NET_WM_STATE_FULLSCREEN` windows
    // and drop their alpha channel, turning transparent overlays completely opaque black.
    let _ = w.set_fullscreen(false);
    let _ = w.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
    let _ = w.set_always_on_top(true);
    let _ = w.set_visible_on_all_workspaces(true);
    let _ = w.set_skip_taskbar(true);
    let _ = w.set_ignore_cursor_events(click_through);
    if let Ok(Some(m)) = app.primary_monitor() {
        let sf = m.scale_factor();
        let p = m.position().to_logical::<f64>(sf);
        let s = m.size().to_logical::<f64>(sf);
        let h = (s.height - 2.0).max(100.0);
        let _ = w.set_position(tauri::Position::Logical(tauri::LogicalPosition::new(p.x, p.y)));
        let _ = w.set_size(tauri::Size::Logical(tauri::LogicalSize::new(s.width, h)));
    }
    linux_wm::pin_overlay_async(linux_monitor_rect(app), click_through);
}

/// Show / update / hide the full-screen, click-through overlay (red/blue border, Dynamic Island status pill, and TA toast).
fn sync_overlay(app: &AppHandle, payload: Option<OverlayPayload>) {
    let on = payload.is_some();
    let was_on = OVERLAY_ON.swap(on, Ordering::SeqCst);
    let js = payload.and_then(|p| serde_json::to_string(&serde_json::json!({
        "red": p.red,
        "blue": p.blue,
        "sound": p.sound,
        "accepted": p.accepted,
        "phase": p.phase,
        "violation": p.violation,
        "sid": p.sid,
        "online": p.online,
        "notifyId": p.notify_id,
        "notify": p.notify,
        "notifyImage": p.notify_image,
    })).ok()).map(|j| format!("window.__setOverlay && window.__setOverlay({j});"));

    let a = app.clone();
    let _ = app.run_on_main_thread(move || {
        if !on {
            #[cfg(all(unix, not(target_os = "macos")))]
            linux_wm::unpin_overlay_async();
            if let Some(w) = a.get_webview_window("overlay") {
                let _ = w.close();
            }
            return;
        }
        if let Some(w) = a.get_webview_window("overlay") {
            // Do NOT repeatedly resize/reposition/re-set background on an already-open overlay window:
            // on Wayland (KDE/Hyprland), calling set_size/set_position/set_background_color on every
            // state tick interrupts the WebKitGTK frame cycle and freezes/stacks frames!
            #[cfg(not(all(unix, not(target_os = "macos"))))]
            {
                let _ = w.set_always_on_top(true);
                let _ = w.set_ignore_cursor_events(!OVERLAY_CLICKABLE.load(Ordering::SeqCst));
            }
            if let Some(code) = js {
                let _ = w.eval(&code);
            }
            return;
        }
        if was_on {
            // Recreate if closed unexpectedly
        }
        let mut b = WebviewWindowBuilder::new(&a, "overlay", WebviewUrl::App("overlay.html".into()))
            .title("PLCGuardOverlay")
            .transparent(true)
            .background_color(tauri::window::Color(0, 0, 0, 0))
            .decorations(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .resizable(cfg!(all(unix, not(target_os = "macos"))))
            .shadow(false)
            .focused(false)
            .visible_on_all_workspaces(true);
        if let Ok(Some(m)) = a.primary_monitor() {
            let sf = m.scale_factor();
            let p = m.position().to_logical::<f64>(sf);
            let s = m.size().to_logical::<f64>(sf);
            let h = if cfg!(all(unix, not(target_os = "macos"))) {
                (s.height - 2.0).max(100.0)
            } else {
                s.height
            };
            b = b.position(p.x, p.y).inner_size(s.width, h);
        }
        if let Ok(w) = b.build() {
            let _ = w.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
            let _ = w.set_ignore_cursor_events(true);
            let _ = w.set_always_on_top(true);
            let _ = w.set_visible_on_all_workspaces(true);
            #[cfg(all(unix, not(target_os = "macos")))]
            linux_force_overlay_top(&a, &w);

            let w2 = w.clone();
            let a2 = a.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                let w3 = w2.clone();
                #[cfg(all(unix, not(target_os = "macos")))]
                let a3 = a2.clone();
                let _ = a2.run_on_main_thread(move || {
                    let _ = w3.set_ignore_cursor_events(!OVERLAY_CLICKABLE.load(Ordering::SeqCst));
                    let _ = w3.set_always_on_top(true);
                    #[cfg(all(unix, not(target_os = "macos")))]
                    linux_force_overlay_top(&a3, &w3);
                });
                if let Some(code) = js {
                    let _ = w2.eval(&code);
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                    let w4 = w2.clone();
                    let a4 = a2.clone();
                    let _ = a2.run_on_main_thread(move || {
                        linux_force_overlay_top(&a4, &w4);
                    });
                }
            });
        }
    });
}

#[tauri::command]
async fn start_session(app: AppHandle, st: State<'_, App>, room_code: String, student_id: String, manual: Vec<String>) -> Result<(), String> {
    if !plcguard_student_engine::fw::is_admin() {
        return Err("برنامه باید با دسترسی مدیر (Admin / Root) اجرا شود".into());
    }
    if st.engine.lock().unwrap().is_some() {
        return Err("قبلاً شروع شده است".into());
    }
    let manual = manual
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| if s.contains(':') { s } else { format!("{s}:47820") })
        .collect();
    let a = app.clone();
    let sink: Arc<dyn Fn(UiState) + Send + Sync> = Arc::new(move |s: UiState| {
        if !s.last_notify_id.is_empty() {
            let mut last = LAST_NOTIFY_ID.lock().unwrap_or_else(|e| e.into_inner());
            if *last != s.last_notify_id {
                *last = s.last_notify_id.clone();
                if let Some(ref msg) = s.last_notify {
                    send_os_notification(msg);
                }
            }
        }
        let sound_now = !s.finished && s.sound;
        if SOUND_ON.swap(sound_now, Ordering::SeqCst) != sound_now && sound_now {
            unmute_and_max_volume();
        }
        let active_violation = s.overlay.is_some()
            || !s.vpn.is_empty()
            || !s.ai.is_empty()
            || !s.vm.is_empty()
            || !s.devices.is_empty()
            || (s.phase == "running" && s.accepted && s.firewall != "on" && !s.offline_active);
        let phase_out = if s.finished { "ended".to_string() } else { s.phase.clone() };
        sync_overlay(
            &a,
            Some(OverlayPayload {
                red: s.overlay.is_some(),
                blue: s.blue_border,
                sound: sound_now,
                accepted: s.accepted,
                phase: phase_out,
                violation: active_violation,
                sid: s.student_id.clone(),
                online: s.tas.iter().any(|t| t.connected),
                notify_id: s.last_notify_id.clone(),
                notify: s.last_notify.clone(),
                notify_image: s.last_notify_image.clone(),
            }),
        );
        // A VPN / unauthorized device switching on pulls the main window to the front until it is closed again.
        let vpn_on = !s.vpn.is_empty() || !s.ai.is_empty() || !s.vm.is_empty() || !s.devices.is_empty();
        if VPN_ON.swap(vpn_on, Ordering::SeqCst) != vpn_on {
            #[cfg(all(unix, not(target_os = "macos")))]
            if vpn_on {
                linux_wm::focus_main_window_async();
            }
            let a2 = a.clone();
            let _ = a.run_on_main_thread(move || {
                if let Some(w) = a2.get_webview_window("main") {
                    if vpn_on {
                        let _ = w.unminimize();
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                    let _ = w.set_always_on_top(vpn_on);
                }
            });
        }
        let _ = a.emit("student-state", &s);
    });
    let eng = StudentEngine::start(
        StudentConfig {
            room_code,
            student_id,
            manual_addrs: manual,
            app_ver: env!("CARGO_PKG_VERSION").into(),
            data_dir: app.path().app_data_dir().map_err(|e| e.to_string())?,
            light: false,
            ..Default::default()
        },
        sink,
    )?;
    *st.engine.lock().unwrap() = Some(Arc::new(eng));
    Ok(())
}

#[tauri::command]
fn get_state(st: State<'_, App>) -> Option<UiState> {
    st.engine.lock().unwrap().as_ref().map(|e| e.state())
}

/// Leaves the current session (allowed before the exam starts, or when rejected) so the student can edit login info.
#[tauri::command]
fn overlay_set_clickable(app: AppHandle, clickable: bool) {
    OVERLAY_CLICKABLE.store(clickable, Ordering::SeqCst);
    #[cfg(all(unix, not(target_os = "macos")))]
    linux_wm::set_overlay_click_through_async(!clickable);
    let a = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(w) = a.get_webview_window("overlay") {
            let _ = w.set_ignore_cursor_events(!clickable);
        }
    });
}

#[tauri::command]
fn focus_main_window(app: AppHandle) {
    #[cfg(all(unix, not(target_os = "macos")))]
    linux_wm::focus_main_window_async();
    let a = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(w) = a.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
            let _ = w.emit("focus-notifications", ());
        }
    });
}

#[tauri::command]
fn admin_status() -> serde_json::Value {
    serde_json::json!({
        "is_admin": plcguard_student_engine::fw::is_admin(),
        "os": std::env::consts::OS,
    })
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
fn linux_wm_status() -> serde_json::Value {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_wm::bridge_status()
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        serde_json::json!({ "desktop_env": "non-linux", "native_bridge_ready": false })
    }
}

#[tauri::command]
async fn leave_session(app: AppHandle, st: State<'_, App>) -> Result<(), String> {
    let eng = st.engine.lock().unwrap().clone();
    if let Some(e) = eng {
        let s = e.state();
        if s.accepted && (s.phase == "running" || s.phase == "paused") {
            return Err("پس از شروع آزمون امکان بازگشت وجود ندارد".into());
        }
        *st.engine.lock().unwrap() = None;
        e.stop().await;
    }
    sync_overlay(
        &app,
        Some(OverlayPayload {
            red: false,
            blue: false,
            sound: false,
            accepted: false,
            phase: "waiting".into(),
            violation: false,
            sid: String::new(),
            online: false,
            notify_id: String::new(),
            notify: None,
            notify_image: None,
        }),
    );
    Ok(())
}


#[derive(serde::Serialize)]
struct Findings {
    vpn: Vec<String>,
    ai: Vec<String>,
    vm: Vec<String>,
    devices: Vec<String>,
    vm_guest: Option<String>,
    is_admin: bool,
    os: String,
}

/// VPN/proxy, AI-app, virtual-machine, Bluetooth/USB/phone, guest-VM and privilege status right now (first screen, before a session exists).
#[tauri::command]
async fn vpn_status() -> Findings {
    tauri::async_runtime::spawn_blocking(|| {
        use plcguard_core::protocol::{default_ai_procs, default_vm_procs, default_vpn};
        use plcguard_student_engine::{devices, fw, vm_guest, vpn};
        Findings {
            vpn: vpn::detect(&default_vpn()),
            ai: vpn::detect_ai(&default_ai_procs()),
            vm: vpn::detect_vm(&default_vm_procs()),
            devices: devices::detect_devices(),
            vm_guest: vm_guest::detect(),
            is_admin: fw::is_admin(),
            os: std::env::consts::OS.into(),
        }
    })
    .await
    .unwrap_or(Findings {
        vpn: vec![],
        ai: vec![],
        vm: vec![],
        devices: vec![],
        vm_guest: None,
        is_admin: false,
        os: std::env::consts::OS.into(),
    })
}

/// Automatically closes unauthorized apps/devices ("vpn" | "ai" | "vm" | "device" | "all").
#[tauri::command]
async fn close_unauthorized(st: State<'_, App>, kind: String) -> Result<plcguard_student_engine::vpn::CloseResult, String> {
    let eng = st.engine.lock().unwrap().clone();
    if let Some(e) = eng {
        return Ok(e.close_unauthorized(&kind).await);
    }
    let res = tauri::async_runtime::spawn_blocking(move || {
        use plcguard_core::protocol::{default_ai_procs, default_vm_procs, default_vpn};
        use plcguard_student_engine::{devices, vpn};
        match kind.as_str() {
            "vpn" => vpn::close_vpn(&default_vpn()),
            "ai" => vpn::close_procs(&default_ai_procs()),
            "vm" => vpn::close_procs(&default_vm_procs()),
            "bluetooth" => {
                let killed = devices::disable_bluetooth_only(&std::collections::HashSet::new());
                vpn::CloseResult { killed, failed: vec![], proxy_disabled: false }
            }
            "device" => {
                let killed = devices::enforce_lockdown(&std::collections::HashSet::new());
                vpn::CloseResult { killed, failed: vec![], proxy_disabled: false }
            }
            _ => {
                let mut r = vpn::close_vpn(&default_vpn());
                for extra in [vpn::close_procs(&default_ai_procs()), vpn::close_procs(&default_vm_procs())] {
                    r.killed.extend(extra.killed);
                    r.failed.extend(extra.failed);
                }
                r.killed.extend(devices::enforce_lockdown(&std::collections::HashSet::new()));
                r
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(res)
}

#[tauri::command]
fn report_false_positive(st: State<'_, App>, category: String, item: String, note: Option<String>) -> Result<(), String> {
    engine(&st)?.report_false_positive(&category, &item, note.as_deref().unwrap_or(""));
    Ok(())
}

fn engine(st: &State<'_, App>) -> Result<Arc<StudentEngine>, String> {
    st.engine.lock().unwrap().clone().ok_or_else(|| "جلسه شروع نشده است".to_string())
}

/// Switches the system firewall on: everything blocked except the TAs and the allowed sites.
#[tauri::command]
async fn enable_firewall(st: State<'_, App>) -> Result<(), String> {
    engine(&st)?.enable_firewall().await
}

/// Re-runs the check made after the firewall came on.
#[tauri::command]
async fn run_selftest(st: State<'_, App>) -> Result<(), String> {
    engine(&st)?.run_selftest().await
}

#[tauri::command]
fn request_offline(st: State<'_, App>, reason: String) -> Result<(), String> {
    engine(&st)?.request_offline(&reason);
    Ok(())
}

#[tauri::command]
fn start_offline(st: State<'_, App>) -> Result<(), String> {
    engine(&st)?.start_offline()
}

#[tauri::command]
fn finish_offline(st: State<'_, App>) -> Result<String, String> {
    engine(&st)?.finish_offline()
}

#[tauri::command]
fn stage_file_chunk(id: String, chunk: Vec<u8>, reset: bool) -> Result<String, String> {
    use std::io::Write;
    let safe_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if safe_id.is_empty() {
        return Err("شناسه نامعتبر".into());
    }
    let path = std::env::temp_dir().join(format!("plcguard-st-stage-{safe_id}"));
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

/// Resolves a writable Downloads/PLCGuard directory on Windows, macOS, and Linux (including under `sudo`).
fn resolve_download_dir(app: &AppHandle) -> std::path::PathBuf {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let sudo_user = sudo_user.trim();
            if !sudo_user.is_empty() && sudo_user != "root" {
                let home = std::path::PathBuf::from("/home").join(sudo_user);
                if home.is_dir() {
                    let dl = home.join("Downloads");
                    if dl.is_dir() {
                        return dl.join("PLCGuard");
                    }
                    return home.join("PLCGuard");
                }
            }
        }
    }
    if let Ok(d) = app.path().download_dir() {
        return d.join("PLCGuard");
    }
    if let Ok(d) = app.path().document_dir() {
        return d.join("PLCGuard");
    }
    if let Ok(h) = app.path().home_dir() {
        return h.join("Downloads").join("PLCGuard");
    }
    if let Ok(d) = app.path().app_data_dir() {
        return d.join("downloads");
    }
    std::env::temp_dir().join("PLCGuard-downloads")
}

#[tauri::command]
async fn download_file(app: AppHandle, st: State<'_, App>, file_id: String) -> Result<String, String> {
    let eng = engine(&st)?;
    let dir = resolve_download_dir(&app);
    let saved = eng.download_file(&file_id, &dir).await?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // When running as root via sudo, ensure the student user can read/open the downloaded file.
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let sudo_user = sudo_user.trim();
            if !sudo_user.is_empty() && sudo_user != "root" {
                let _ = std::process::Command::new("chown").args(["-R", &format!("{sudo_user}:{sudo_user}"), &dir.to_string_lossy()]).status();
            }
        }
    }
    Ok(saved)
}

#[tauri::command]
async fn upload_file(st: State<'_, App>, name: String, path: String) -> Result<plcguard_core::protocol::UploadedFileMeta, String> {
    let eng = engine(&st)?;
    let p = std::path::PathBuf::from(&path);
    let res = eng.upload_file(&name, &p).await;
    let _ = std::fs::remove_file(&p);
    res
}

#[tauri::command]
async fn delete_upload(st: State<'_, App>, file_id: String) -> Result<(), String> {
    engine(&st)?.delete_upload(&file_id).await
}

#[tauri::command]
async fn refresh_my_uploads(st: State<'_, App>) -> Result<Vec<plcguard_core::protocol::UploadedFileMeta>, String> {
    engine(&st)?.refresh_my_uploads().await
}

/// Restart this app with administrator/root rights.
/// On Linux, accepts the user's `sudo` password from the in-app dialog, verifies it, and relaunches as root.
#[tauri::command]
async fn relaunch_elevated(app: AppHandle, st: State<'_, App>, password: Option<String>) -> Result<(), String> {
    if ELEVATING.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            ELEVATING.store(false, Ordering::SeqCst);
            return Err(e.to_string());
        }
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let pw = password.unwrap_or_default();
        if pw.is_empty() {
            ELEVATING.store(false, Ordering::SeqCst);
            return Err("لطفاً رمز عبور sudo را وارد کنید".into());
        }
        // 1. Verify password first while keeping the current window open.
        let pw_check = pw.clone();
        let verify_res = tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
            let mut check = Command::new("sudo")
                .args(["-S", "-k", "-v"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("اجرای sudo ناموفق بود: {e}"))?;
            if let Some(mut stdin) = check.stdin.take() {
                let _ = writeln!(stdin, "{pw_check}");
            }
            let out = check.wait_with_output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err("رمز عبور sudo اشتباه است".into());
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?;
        if let Err(e) = verify_res {
            ELEVATING.store(false, Ordering::SeqCst);
            return Err(e);
        }

        let eng = st.engine.lock().unwrap().clone();
        if let Some(e) = eng {
            e.stop().await;
        }

        // 2. While the current window stays visible (no premature disappear!), install & activate
        //    the Linux DE extension/script as root via `--install-linux-wm` and wait for completion.
        let exe_install = exe.clone();
        let pw_install = pw.clone();
        let mut base_env = linux_wm::preserved_session_env_for_sudo();
        // Do NOT force `GDK_BACKEND=x11` or `WEBKIT_DISABLE_DMABUF_RENDERER=1` on Wayland (KDE/Hyprland):
        // forcing XWayland + disabling DMA-BUF on WebKitGTK 2.46+ breaks transparent alpha buffer clearing
        // and causes overlay frames to stack/freeze! Only apply NVIDIA-safe flags when an NVIDIA GPU is present.
        if std::path::Path::new("/proc/driver/nvidia/version").exists() {
            base_env.push("WEBKIT_DMABUF_RENDERER_FORCE_SHM=1".to_string());
            base_env.push("__NV_DISABLE_EXPLICIT_SYNC=1".to_string());
        }
        let env_for_install = base_env.clone();

        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = Command::new("xhost").arg("+SI:localuser:root").status();
            if let Ok(mut helper) = Command::new("sudo")
                .args(["-S", "env"])
                .args(&env_for_install)
                .arg(&exe_install)
                .arg("--install-linux-wm")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = helper.stdin.take() {
                    let _ = writeln!(stdin, "{pw_install}");
                }
                let _ = helper.wait();
            }
        })
        .await;

        // 3. Now launch ONE SINGLE elevated root instance (with PLCGUARD_POST_INSTALL_RESTART=1
        //    so it never re-spawns or clones) and immediately close this non-root window.
        let mut launch_env = base_env;
        launch_env.push("PLCGUARD_POST_INSTALL_RESTART=1".to_string());
        let mut child = match Command::new("sudo")
            .args(["-S", "-b", "env"])
            .args(&launch_env)
            .arg(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                ELEVATING.store(false, Ordering::SeqCst);
                return Err(format!("اجرای نسخه روت ناموفق بود: {e}"));
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{pw}");
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        app.exit(0);
        return Ok(());
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let _ = password;
        let eng = st.engine.lock().unwrap().clone();
        if let Some(e) = eng {
            e.stop().await;
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display())])
                .creation_flags(0x0800_0000)
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        #[cfg(target_os = "macos")]
        {
            let script = format!("do shell script \"'{}' >/dev/null 2>&1 &\" with administrator privileges", exe.display());
            std::process::Command::new("osascript").args(["-e", &script]).spawn().map_err(|e| e.to_string())?;
        }
        app.exit(0);
        Ok(())
    }
}
fn main() {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // IMPORTANT: Do NOT set `WEBKIT_DISABLE_DMABUF_RENDERER=1` globally!
        // On WebKitGTK 2.46+ (Arch/KDE/Hyprland Wayland), disabling DMA-BUF breaks full-surface
        // alpha clearing on transparent windows and causes frames to stack/ghost and freeze.
        // Only enable NVIDIA-safe SHM/explicit-sync flags when an NVIDIA driver is loaded.
        if std::path::Path::new("/proc/driver/nvidia/version").exists() {
            if std::env::var_os("WEBKIT_DMABUF_RENDERER_FORCE_SHM").is_none() {
                std::env::set_var("WEBKIT_DMABUF_RENDERER_FORCE_SHM", "1");
            }
            if std::env::var_os("__NV_DISABLE_EXPLICIT_SYNC").is_none() {
                std::env::set_var("__NV_DISABLE_EXPLICIT_SYNC", "1");
            }
        }
    }
    // helper modes of the same executable (never open a window)
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--fw-watchdog") {
        // Linux/macOS: removes the firewall rules if the app dies
        plcguard_student_engine::fw::run_watchdog(args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or(0));
        return;
    }
    if args.iter().any(|a| a == "--fw-cleanup") {
        plcguard_student_engine::fw::cleanup_leftovers(); // manual escape hatch
        return;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if args.iter().any(|a| a == "--install-linux-wm") {
            linux_wm::run_install_helper();
            return;
        }
        // When launched directly as root on Linux, install/activate the DE extension
        // and replace the process in-place via exec() before opening any windows (never clones).
        if linux_wm::prepare_and_maybe_restart_before_ui() {
            return;
        }
    }
    let is_admin = plcguard_student_engine::fw::is_admin();
    tauri::Builder::default()
        .manage(App::default())
        .setup(move |app| {
            // Strict rule: when NOT running as Admin/Root, do NOT open the overlay and do NOT run any WM/fallback.
            if !is_admin {
                return Ok(());
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            linux_wm::init_on_startup();
            let h = app.handle().clone();
            sync_overlay(
                &h,
                Some(OverlayPayload {
                    red: false,
                    blue: false,
                    sound: false,
                    accepted: false,
                    phase: "waiting".into(),
                    violation: false,
                    sid: String::new(),
                    online: false,
                    notify_id: String::new(),
                    notify: None,
                    notify_image: None,
                }),
            );
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![start_session, leave_session, overlay_set_clickable, focus_main_window, admin_status, open_file, open_folder, linux_wm_status, get_state, relaunch_elevated, vpn_status, close_unauthorized, report_false_positive, enable_firewall, run_selftest, request_offline, start_offline, finish_offline, stage_file_chunk, download_file, upload_file, delete_upload, refresh_my_uploads])
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let app = window.app_handle().clone();
                let eng = app.state::<App>().engine.lock().unwrap().clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(e) = eng {
                        e.stop().await; // tells the TAs the app was closed
                    }
                    app.exit(0);
                });
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running PLCGuard student");
}
