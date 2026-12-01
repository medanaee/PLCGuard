#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use plcguard_ta_engine::{Snapshot, StudentDetail, TaConfig, TaEngine};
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
async fn create_exam(st: State<'_, App>, name: String, ta_name: String, allowlist: Vec<String>, room_prefix: Option<String>) -> Result<String, String> {
    let eng = st.eng.clone();
    tauri::async_runtime::spawn_blocking(move || eng.create_exam(&name, &ta_name, allowlist, room_prefix.as_deref().unwrap_or("")))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn join_exam(st: State<'_, App>, room: String, addr: String, ta_name: String) -> Result<(), String> {
    st.eng.join_exam(&room, &with_port(&addr), &ta_name).await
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
    st.eng.refresh_required_bssid()
}

#[tauri::command]
fn student_detail(st: State<'_, App>, student: String) -> StudentDetail {
    st.eng.student_detail(&student)
}

/// Any TA: lets a student take the exam offline (or withdraws it).
#[tauri::command]
fn grant_offline(st: State<'_, App>, student: String, allow: bool) -> Result<(), String> {
    st.eng.grant_offline(&student, allow)
}

/// Decrypts the student's offline log and saves it as CSV in Documents/PLCGuard.
#[tauri::command]
fn save_offline_log(app: AppHandle, st: State<'_, App>, student: String) -> Result<String, String> {
    let csv = st.eng.offline_log_csv(&student)?;
    let dir = app.path().document_dir().map_err(|e| e.to_string())?.join("PLCGuard");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("offline-{student}.csv"));
    std::fs::write(&path, csv).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn set_roster(st: State<'_, App>, text: String) -> Result<usize, String> {
    st.eng.set_roster(&text)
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

/// Writes a CSV into the user's Documents/PLCGuard folder and returns its path.
#[tauri::command]
fn save_export(app: AppHandle, st: State<'_, App>, kind: String) -> Result<String, String> {
    let dir = app.path().document_dir().map_err(|e| e.to_string())?.join("PLCGuard");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let path = dir.join(format!("exam-{kind}-{ts}.csv"));
    std::fs::write(&path, st.eng.export_csv(&kind)).map_err(|e| e.to_string())?;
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
            app.manage(App { eng: Arc::new(eng) });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot, default_allowlist, save_default_allowlist, student_detail, grant_offline, save_offline_log, create_exam, join_exam, decide_join, update_spec, refresh_required_bssid, set_roster, start_exam, pause_exam, resume_exam, end_exam, clear_overlay, add_peer, reset_exam, save_export
        ])
        .run(tauri::generate_context!())
        .expect("error while running PLCGuard TA");
}
