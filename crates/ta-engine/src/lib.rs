mod export;
mod extras;
mod files;
mod net;
mod store;

use plcguard_core::crypto::{room_code, Identity, PubKey, Sig, Signed};
use plcguard_core::now_ms;
use plcguard_core::protocol::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::Store;
pub use extras::{DefaultParams, EventView, SavedRoster, StudentDetail};
use tokio::sync::{broadcast, oneshot};

pub type Sink = Arc<dyn Fn(Snapshot) + Send + Sync>;

#[derive(Clone)]
pub struct TaConfig {
    pub data_dir: PathBuf,
    /// 0 → default port, falling back to any free port.
    pub listen_port: u16,
}

#[derive(Clone)]
pub(crate) enum Signer {
    Root(Identity),
    Ta { id: Identity, cert: Signed },
}
impl Signer {
    pub fn pubkey(&self) -> PubKey {
        match self {
            Signer::Root(i) => i.pubkey(),
            Signer::Ta { id, .. } => id.pubkey(),
        }
    }
    pub fn cert(&self) -> Option<Signed> {
        match self {
            Signer::Root(_) => None,
            Signer::Ta { cert, .. } => Some(cert.clone()),
        }
    }
    pub fn author(&self, p: &TaPayload) -> Authored {
        match self {
            Signer::Root(i) => Authored::by_root(i, p),
            Signer::Ta { id, cert } => Authored::by_ta(id, cert, p),
        }
    }
    pub fn sign(&self, ctx: &str, m: &[u8]) -> Sig {
        match self {
            Signer::Root(i) => i.sign(ctx, m),
            Signer::Ta { id, .. } => id.sign(ctx, m),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Exam {
    pub exam_id: String,
    pub root: PubKey,
    pub signer: Signer,
    pub is_central: bool,
    pub ta_id: String,
    pub ta_name: String,
    pub room: String,
}

#[derive(Default, Clone)]
pub(crate) struct StudentRt {
    pub session: String,
    pub last_hello_session: String,
    pub host: String,
    pub os: String,
    pub hwid: String,
    pub conns: u32,
    pub last_seen_ms: i64,
    pub violations: u32,
    pub last_violation: String,
    pub flagged: bool,
    pub app_closing: bool,
    pub finished: bool,
    pub gaps_long: u32,
    pub gaps_short: u32,
    pub duplicate: bool,
    pub restarts: u32,
    pub silence_alerted: bool,
    pub last_hb_seq: u64,
    pub precise: bool,
    pub basic_alerted: bool,
    pub firewall: Option<bool>,
    pub selftest: Option<bool>,
    /// Merged stretches of presence reported by all TAs.
    pub presence_iv: Vec<(i64, i64)>,
    pub offline_requested: bool,
    pub offline_granted: bool,
    pub offline_log: bool,
    pub blue_border: bool,
    pub sound: bool,
    /// Start of the current stretch of continuous presence (0 = not present) and last time it was written out.
    pub chunk_start_ms: i64,
    pub last_emit_ms: i64,
}

#[derive(Clone, Serialize)]
pub struct Alert {
    pub id: u64,
    pub ts_ms: i64,
    pub student_id: String,
    pub kind: String,
    pub text: String,
    pub level: String,
    pub domain: String,
}

#[derive(Clone, Serialize)]
pub struct StudentRow {
    pub id: String,
    pub name: String,
    pub status: String,
    pub host: String,
    pub last_seen_ms: i64,
    pub violations: u32,
    pub last_violation: String,
    pub gaps_long: u32,
    pub gaps_short: u32,
    pub duplicate: bool,
    pub restarts: u32,
    pub in_roster: bool,
    pub firewall: String,
    pub selftest: String,
    pub present_pct: u32,
    pub offline: bool,
    pub offline_requested: bool,
    pub has_offline_log: bool,
    pub blue_border: bool,
    pub sound: bool,
}

#[derive(Clone, Serialize)]
pub struct PeerRow {
    pub ta_id: String,
    pub name: String,
    pub addr: String,
}

#[derive(Clone, Serialize)]
pub struct PendingRow {
    pub ta_id: String,
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ExemptionItem {
    pub student_id: String,
    pub student_name: String,
    pub category: String,
    pub item: String,
    pub ts_ms: i64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct FalsePositiveRow {
    pub id: String,
    pub student_id: String,
    pub student_name: String,
    pub category: String,
    pub item: String,
    pub note: String,
    pub ts_ms: i64,
}

#[derive(Clone, Serialize, Default)]
pub struct Snapshot {
    pub configured: bool,
    pub is_central: bool,
    pub ta_id: String,
    pub ta_name: String,
    pub room_code: String,
    pub exam_name: String,
    pub phase: String,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub listen_port: u16,
    pub local_addrs: Vec<String>,
    pub allowlist: Vec<String>,
    pub grace_s: u32,
    pub presence_tolerance_s: u32,
    pub silence_warn_s: u32,
    pub heartbeat_s: u32,
    pub required_ssid: Option<String>,
    pub required_bssid: Option<String>,
    pub roster_count: usize,
    pub students: Vec<StudentRow>,
    pub alerts: Vec<Alert>,
    pub peers: Vec<PeerRow>,
    pub pending: Vec<PendingRow>,
    pub fp_reports: Vec<FalsePositiveRow>,
    pub exemptions: Vec<ExemptionItem>,
    pub files_visible: bool,
    pub uploads_open: bool,
    pub max_upload_mb: u32,
    pub shared_files: Vec<SharedFileMeta>,
    pub uploaded_files: Vec<UploadedFileMeta>,
    pub dl_queued: usize,
    pub ul_queued: usize,
    pub now_ms: i64,
}

pub(crate) struct PendingJoin {
    pub name: String,
    pub pubkey: PubKey,
    pub decide: Option<oneshot::Sender<bool>>,
}

pub(crate) struct StateRec {
    pub version: u64,
    pub phase: Phase,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub paused_ms: i64,
    pub pause_start_ms: Option<i64>,
    pub paused_intervals: Vec<(i64, i64)>,
    pub resumed_ms: i64,
    pub auth: Option<Authored>,
}

pub(crate) struct Inner {
    pub cfg: TaConfig,
    pub store: Mutex<Store>,
    pub sink: Sink,
    pub exam: Mutex<Option<Exam>>,
    pub spec: Mutex<Option<(ExamSpec, Authored)>>,
    pub roster: Mutex<(u64, Vec<RosterEntry>, Option<Authored>)>,
    pub state: Mutex<StateRec>,
    pub repo: Mutex<files::RepoState>,
    pub uploads: Mutex<Vec<UploadedFileMeta>>,
    pub dl_queue: files::TransferQueue,
    pub ul_queue: files::TransferQueue,
    pub hwid_by_student: Mutex<HashMap<String, String>>,
    pub student_by_hwid: Mutex<HashMap<String, String>>,
    pub sessions: Mutex<HashMap<String, StudentRt>>,
    pub alerts: Mutex<VecDeque<Alert>>,
    pub alert_id: AtomicU64,
    pub peers: Mutex<HashMap<String, PeerRow>>,
    pub dialing: Mutex<HashSet<String>>,
    pub pending: Mutex<HashMap<String, PendingJoin>>,
    pub fp_reports: Mutex<HashMap<String, FalsePositiveRow>>,
    pub exemptions: Mutex<HashMap<String, (ExemptionItem, Authored)>>,
    pub join_cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub auth_tx: broadcast::Sender<Authored>,
    pub live_tx: broadcast::Sender<EventRecord>,
    pub lib_tx: broadcast::Sender<Vec<LibEntry>>,
    pub seen_cmds: Mutex<HashSet<String>>,
    pub port: AtomicU16,
    pub dirty: AtomicBool,
    pub conn_ids: AtomicU64,
    pub mdns: Mutex<Option<mdns_sd::ServiceDaemon>>,
    pub rt: tokio::runtime::Handle,
    pub epoch: AtomicU64,
    pub closed: AtomicBool,
}

pub struct TaEngine {
    pub(crate) inn: Arc<Inner>,
}

impl Drop for TaEngine {
    fn drop(&mut self) {
        self.inn.closed.store(true, Ordering::SeqCst);
        self.inn.epoch.fetch_add(1, Ordering::SeqCst);
        if let Some(d) = self.inn.mdns.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = d.shutdown();
        }
    }
}

type R<T> = Result<T, String>;

impl Inner {
    pub fn exam(&self) -> Option<Exam> {
        self.exam.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn dirty(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }
    pub fn spec_params(&self) -> (u32, u32, u32) {
        self.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or((10, 30, 120), |(s, _)| (s.heartbeat_s, s.silence_warn_s, s.grace_s))
    }
    /// Absence shorter than this (ms) is ignored when presence is computed; changeable live.
    pub fn presence_tol_ms(&self) -> i64 {
        self.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(10_000, |(s, _)| s.presence_tolerance_s as i64 * 1000)
    }
    pub fn phase(&self) -> Phase {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).phase.clone()
    }

    pub fn alert(&self, student: &str, kind: &str, text: String, level: &str) {
        self.alert_with(student, kind, text, level, "");
    }

    pub fn alert_with(&self, student: &str, kind: &str, text: String, level: &str, domain: &str) {
        let a = Alert {
            id: self.alert_id.fetch_add(1, Ordering::Relaxed) + 1,
            ts_ms: now_ms(),
            student_id: student.into(),
            kind: kind.into(),
            text,
            level: level.into(),
            domain: domain.into(),
        };
        let mut q = self.alerts.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(a);
        while q.len() > 500 {
            q.pop_front();
        }
        self.dirty();
    }

    /// Persist + apply the effects of an event. Returns whether it was new.
    pub fn record_event(&self, rec: EventRecord, forward: bool) -> bool {
        if !self.store.lock().unwrap_or_else(|e| e.into_inner()).insert_event(&rec) {
            return false;
        }
        self.apply_effects(&rec, true);
        if forward {
            let _ = self.live_tx.send(rec);
        }
        self.dirty();
        true
    }

    pub fn apply_effects(&self, r: &EventRecord, alerts: bool) {
        let running = self.phase() == Phase::Running;
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rt = s.entry(r.student_id.clone()).or_default();
        let detail = r.data.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
        match r.kind.as_str() {
            "violation" => {
                if self.phase() == Phase::Paused {
                    return;
                }
                let process = r.data.get("process").and_then(|v| v.as_str()).unwrap_or("");
                rt.violations += 1;
                rt.flagged = true;
                rt.last_violation = detail.clone();
                drop(s);
                if alerts {
                    let text = match process {
                        "vpn" => format!("VPN/پروکسی روشن است: {detail}"),
                        "ai" => format!("برنامه هوش مصنوعی باز شد: {detail}"),
                        "vm" => format!("ماشین مجازی باز شد: {detail}"),
                        "bypass" => detail.clone(),
                        _ => format!("تخلف: {detail}"),
                    };
                    self.alert(&r.student_id, "violation", text, "danger");
                }
            }
            "firewall" => {
                let on = r.data.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
                rt.firewall = Some(on);
                let fresh = now_ms() - rt.last_seen_ms < 15_000;
                if alerts && on && running && fresh && rt.chunk_start_ms == 0 {
                    // protected from this moment: presence starts now
                    rt.chunk_start_ms = now_ms();
                    rt.last_emit_ms = rt.chunk_start_ms;
                }
                drop(s);
                if alerts && !on && self.phase() == Phase::Running {
                    self.alert(&r.student_id, "firewall", format!("فایروال دانشجو خاموش/حذف شد: {detail}"), "danger");
                }
            }
            "offline_request" => {
                rt.offline_requested = true;
                drop(s);
                if alerts {
                    let why = r.data.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                    self.alert(&r.student_id, "offline_request", format!("درخواست حالت آفلاین (فایروال کار نمی‌کند). {why}"), "warn");
                }
            }
            "offline_grant" => {
                rt.offline_granted = r.data.get("allow").and_then(|v| v.as_bool()).unwrap_or(false);
            }
            "fp_report" => {
                let category = r.data.get("category").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let item = r.data.get("item").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let note = r.data.get("note").and_then(|v| v.as_str()).unwrap_or("").to_string();
                drop(s);
                if !category.is_empty() && !item.is_empty() {
                    let key = format!("{}|{category}|{item}", r.student_id);
                    let already_exempt = self.exemptions.lock().unwrap_or_else(|x| x.into_inner()).contains_key(&key);
                    if !already_exempt {
                        let sname = self
                            .roster
                            .lock()
                            .unwrap_or_else(|x| x.into_inner())
                            .1
                            .iter()
                            .find(|e| e.id == r.student_id)
                            .map(|e| e.name.clone())
                            .unwrap_or_default();
                        self.fp_reports.lock().unwrap_or_else(|x| x.into_inner()).insert(
                            key.clone(),
                            FalsePositiveRow {
                                id: key,
                                student_id: r.student_id.clone(),
                                student_name: sname,
                                category: category.clone(),
                                item: item.clone(),
                                note,
                                ts_ms: r.ts_ms,
                            },
                        );
                        if alerts {
                            self.alert(&r.student_id, "fp_report", format!("گزارش اشتباه برنامه ({category}): {item}"), "warn");
                        }
                    }
                }
            }
            "fp_dismiss" => {
                let category = r.data.get("category").and_then(|v| v.as_str()).unwrap_or("");
                let item = r.data.get("item").and_then(|v| v.as_str()).unwrap_or("");
                drop(s);
                let key = format!("{}|{category}|{item}", r.student_id);
                self.fp_reports.lock().unwrap_or_else(|x| x.into_inner()).remove(&key);
            }
            "exemption" => {
                let category = r.data.get("category").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let item = r.data.get("item").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let allow = r.data.get("allow").and_then(|v| v.as_bool()).unwrap_or(false);
                drop(s);
                let key = format!("{}|{category}|{item}", r.student_id);
                if allow {
                    self.fp_reports.lock().unwrap_or_else(|x| x.into_inner()).remove(&key);
                } else {
                    self.exemptions.lock().unwrap_or_else(|x| x.into_inner()).remove(&key);
                }
            }
            "offline_log" => {
                rt.offline_log = true;
                drop(s);
                if alerts {
                    self.alert(&r.student_id, "offline_log", "لاگ رمزگذاری‌شده‌ی حالت آفلاین رسید".into(), "info");
                }
            }
            "overlay" => {
                rt.flagged = true;
                drop(s);
                if alerts {
                    let why = match r.data.get("reason").and_then(|v| v.as_str()).unwrap_or("") {
                        "firewall" => "فایروال خاموش است / حذف شد",
                        "network" => "شبکه عوض شد یا قطع شد",
                        _ => "قطع ارتباط طولانی",
                    };
                    self.alert(&r.student_id, "overlay", format!("پنجره قرمز فعال شد ({why})"), "danger");
                }
            }
            "presence" => {
                if let (Some(a), Some(b)) = (r.data.get("s").and_then(|v| v.as_i64()), r.data.get("e").and_then(|v| v.as_i64())) {
                    rt.presence_iv.push((a, b.max(a)));
                    rt.presence_iv.sort();
                    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(rt.presence_iv.len());
                    for (x, y) in rt.presence_iv.drain(..) {
                        match merged.last_mut() {
                            Some(l) if x <= l.1 => l.1 = l.1.max(y), // raw: tolerance is applied when reading
                            _ => merged.push((x, y)),
                        }
                    }
                    rt.presence_iv = merged;
                }
            }
            "netchange" => {
                drop(s);
                if alerts && running {
                    self.alert(&r.student_id, "netchange", format!("تغییر شبکه: {detail}"), "warn");
                }
            }
            "selftest" => {
                let ok = r.data.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
                rt.selftest = Some(ok);
                drop(s);
                if alerts && !ok {
                    self.alert(&r.student_id, "selftest", format!("تست فایروال مشکل دارد — پیشنهاد حالت آفلاین: {detail}"), "danger");
                }
            }
            "app_closing" => {
                if self.phase() != Phase::Running {
                    return;
                }
                rt.app_closing = true;
                rt.firewall = None; // closing the app removes the firewall: presence ends here
                drop(s);
                if alerts {
                    self.alert(&r.student_id, "closing", "برنامه دانشجو بسته شد".into(), "danger");
                }
            }
            "final_log" => rt.finished = true,
            "gap_long" => {
                rt.gaps_long += 1;
                let secs = r.data.get("ms").and_then(|v| v.as_i64()).unwrap_or(0) / 1000;
                drop(s);
                if alerts {
                    self.alert(&r.student_id, "gap", format!("قطعی {secs} ثانیه‌ای (بیش از حد مجاز)"), "warn");
                }
            }
            "gap_short" => rt.gaps_short += 1,
            // a new session of the app: whatever its firewall did before says nothing about now
            // (ignore duplicate hello events from the same session connecting to a second TA)
            "hello" => {
                if let Some(hw) = r.data.get("hwid").and_then(|v| v.as_str()).filter(|h| !h.is_empty()) {
                    rt.hwid = hw.to_string();
                }
                if rt.last_hello_session != r.session {
                    rt.last_hello_session = r.session.clone();
                    rt.firewall = None;
                    rt.selftest = None;
                }
            }
            "hwid_bind" => {
                drop(s);
                if let Some(hwid) = r.data.get("hwid").and_then(|v| v.as_str()).filter(|h| !h.is_empty()) {
                    let mut hs = self.hwid_by_student.lock().unwrap_or_else(|e| e.into_inner());
                    let mut sh = self.student_by_hwid.lock().unwrap_or_else(|e| e.into_inner());
                    hs.entry(r.student_id.clone()).or_insert_with(|| hwid.to_string());
                    sh.entry(hwid.to_string()).or_insert_with(|| r.student_id.clone());
                }
            }
            _ => {}
        }
    }

    pub fn local_event(&self, student: &str, kind: &str, data: serde_json::Value) {
        let Some(ex) = self.exam() else { return };
        let seq = self.store.lock().unwrap_or_else(|e| e.into_inner()).next_local_seq();
        let now = now_ms();
        self.record_event(
            EventRecord {
                student_id: student.into(),
                session: format!("ta:{}", ex.ta_id),
                seq,
                ts_ms: now,
                recv_ms: now,
                via: ex.ta_id.clone(),
                kind: kind.into(),
                data,
            },
            false,
        );
    }

    /// Called for every authenticated message from a student connection.
    pub fn touch(&self, student: &str) {
        let now = now_ms();
        let (_, warn, grace) = self.spec_params();
        let running = self.phase() == Phase::Running;
        let (start, resumed) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.start_ms.unwrap_or(0), st.resumed_ms)
        };
        let mut gap = None;
        let mut closed_chunk = None;
        {
            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let rt = s.entry(student.to_string()).or_default();
            if running && rt.last_seen_ms > start && !rt.app_closing && !rt.offline_granted {
                let g = now - rt.last_seen_ms.max(resumed);
                if g > warn as i64 * 1000 {
                    gap = Some(g);
                    // the stretch of presence before the silence ends where we last heard from them
                    if rt.chunk_start_ms > 0 {
                        closed_chunk = Some((rt.chunk_start_ms, rt.last_seen_ms));
                    }
                    rt.chunk_start_ms = 0;
                }
            }
            if running && rt.chunk_start_ms == 0 && fw_ok(rt) {
                rt.chunk_start_ms = now;
                rt.last_emit_ms = now;
            }
            rt.last_seen_ms = now;
            rt.silence_alerted = false;
        }
        if let Some((s, e)) = closed_chunk {
            self.synced_event(student, "presence", serde_json::json!({ "s": s, "e": e }));
        }
        if let Some(g) = gap {
            let kind = if g >= grace as i64 * 1000 { "gap_long" } else { "gap_short" };
            self.local_event(student, kind, serde_json::json!({ "ms": g }));
        }
        self.dirty();
    }

    /// Like `local_event`, but shared with the other TAs (session "ps:<ta>").
    pub fn synced_event(&self, student: &str, kind: &str, data: serde_json::Value) {
        let Some(ex) = self.exam() else { return };
        let seq = self.store.lock().unwrap_or_else(|e| e.into_inner()).next_local_seq();
        let now = now_ms();
        self.record_event(
            EventRecord {
                student_id: student.into(),
                session: format!("ps:{}", ex.ta_id),
                seq,
                ts_ms: now,
                recv_ms: now,
                via: ex.ta_id.clone(),
                kind: kind.into(),
                data,
            },
            true,
        );
    }

    /// Writes finished / ongoing stretches of presence out as shared events (once a minute).
    fn presence_tick(&self) {
        let (_, warn, _) = self.spec_params();
        let running = self.phase() == Phase::Running;
        let now = now_ms();
        let mut out: Vec<(String, i64, i64)> = vec![];
        {
            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            for (id, rt) in s.iter_mut() {
                if rt.chunk_start_ms == 0 {
                    continue;
                }
                let online = now - rt.last_seen_ms <= warn as i64 * 1000;
                if !running || !online || !fw_ok(rt) {
                    out.push((id.clone(), rt.chunk_start_ms, rt.last_seen_ms));
                    rt.chunk_start_ms = 0;
                } else if now - rt.last_emit_ms >= 60_000 {
                    out.push((id.clone(), rt.chunk_start_ms, rt.last_seen_ms));
                    rt.chunk_start_ms = rt.last_seen_ms;
                    rt.last_emit_ms = now;
                }
            }
        }
        for (id, s, e) in out {
            self.synced_event(&id, "presence", serde_json::json!({ "s": s, "e": e }));
        }
    }

    /// Verify and apply a statement from a TA. True when it changed our state.
    pub fn accept_authored(&self, a: &Authored) -> bool {
        let Some(ex) = self.exam() else { return false };
        let Ok((_who, p)) = a.open(&ex.root, Some(&ex.exam_id)) else { return false };
        let changed = match p {
            TaPayload::Spec(s) => {
                let mut cur = self.spec.lock().unwrap_or_else(|e| e.into_inner());
                if s.exam_id == ex.exam_id && cur.as_ref().map_or(true, |(c, _)| s.version > c.version) {
                    self.store.lock().unwrap_or_else(|e| e.into_inner()).kv_set("spec", &serde_json::to_string(a).unwrap());
                    *cur = Some((s, a.clone()));
                    true
                } else {
                    false
                }
            }
            TaPayload::Roster { version, students } => {
                let mut cur = self.roster.lock().unwrap_or_else(|e| e.into_inner());
                if version > cur.0 {
                    self.store.lock().unwrap_or_else(|e| e.into_inner()).kv_set("roster", &serde_json::to_string(a).unwrap());
                    *cur = (version, students, Some(a.clone()));
                    true
                } else {
                    false
                }
            }
            TaPayload::State { version, phase, start_ms, end_ms, paused_ms, pause_start_ms, paused_intervals } => {
                let mut cur = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if version > cur.version {
                    self.store.lock().unwrap_or_else(|e| e.into_inner()).kv_set("state", &serde_json::to_string(a).unwrap());
                    let prev_phase = cur.phase.clone();
                    let starting = phase == Phase::Running;
                    let pausing = phase == Phase::Paused;
                    let resumed_ms = if starting && prev_phase == Phase::Paused { now_ms() } else { cur.resumed_ms };
                    *cur = StateRec { version, phase, start_ms, end_ms, paused_ms, pause_start_ms, paused_intervals, resumed_ms, auth: Some(a.clone()) };
                    drop(cur);
                    if pausing {
                        // Close active presence chunks up to now and clear any transient closing/silence flags.
                        let mut chunks = vec![];
                        {
                            let now = now_ms();
                            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            for (id, rt) in s.iter_mut() {
                                if rt.chunk_start_ms > 0 {
                                    chunks.push((id.clone(), rt.chunk_start_ms, rt.last_seen_ms.max(rt.chunk_start_ms).min(now)));
                                    rt.chunk_start_ms = 0;
                                }
                                rt.app_closing = false;
                                rt.silence_alerted = false;
                                rt.firewall = Some(false);
                            }
                        }
                        for (id, s, e) in chunks {
                            self.synced_event(&id, "presence", serde_json::json!({ "s": s, "e": e }));
                        }
                    } else if let (true, Some(t0)) = (starting, start_ms) {
                        // students who are already connected count as present from the very start / resume
                        let (_, warn, _) = self.spec_params();
                        let now = now_ms();
                        let chunk_t0 = if prev_phase == Phase::Paused { now } else { t0 };
                        let mut to_bind: Vec<(String, String)> = vec![];
                        {
                            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            let hs = self.hwid_by_student.lock().unwrap_or_else(|e| e.into_inner());
                            let sh = self.student_by_hwid.lock().unwrap_or_else(|e| e.into_inner());
                            for (id, rt) in sessions.iter_mut() {
                                if prev_phase == Phase::Paused {
                                    rt.app_closing = false;
                                    rt.silence_alerted = false;
                                }
                                if prev_phase == Phase::Pending && !rt.hwid.is_empty() && !hs.contains_key(id) && !sh.contains_key(&rt.hwid) {
                                    to_bind.push((id.clone(), rt.hwid.clone()));
                                }
                                if rt.last_seen_ms > 0 && now - rt.last_seen_ms <= warn as i64 * 1000 && rt.chunk_start_ms == 0 && fw_ok(rt) {
                                    rt.chunk_start_ms = chunk_t0;
                                    rt.last_emit_ms = now;
                                }
                            }
                        }
                        for (id, hw) in to_bind {
                            self.synced_event(&id, "hwid_bind", serde_json::json!({ "hwid": hw }));
                        }
                    }
                    true
                } else {
                    false
                }
            }
            TaPayload::ClearOverlay { cmd_id, student_id, .. } => {
                if self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    for (id, rt) in s.iter_mut() {
                        if student_id.as_deref().map_or(true, |x| x == id) {
                            rt.flagged = false;
                        }
                    }
                    true
                } else {
                    false
                }
            }
            TaPayload::OfflineGrant { student_id, allow, .. } => {
                self.synced_event(&student_id, "offline_grant", serde_json::json!({ "allow": allow }));
                true
            }
            TaPayload::Exemption { cmd_id, student_id, category, item, allow, ts_ms } => {
                if self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    let key = format!("{student_id}|{category}|{item}");
                    if allow {
                        let sname = self
                            .roster
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .1
                            .iter()
                            .find(|r| r.id == student_id)
                            .map(|r| r.name.clone())
                            .unwrap_or_default();
                        self.exemptions.lock().unwrap_or_else(|e| e.into_inner()).insert(
                            key.clone(),
                            (
                                ExemptionItem {
                                    student_id: student_id.clone(),
                                    student_name: sname,
                                    category: category.clone(),
                                    item: item.clone(),
                                    ts_ms,
                                },
                                a.clone(),
                            ),
                        );
                        self.fp_reports.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                    } else {
                        self.exemptions.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                    }
                    self.synced_event(&student_id, "exemption", serde_json::json!({ "category": category, "item": item, "allow": allow }));
                    true
                } else {
                    false
                }
            }
            TaPayload::FpDismiss { cmd_id, student_id, category, item, .. } => {
                if self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    let key = format!("{student_id}|{category}|{item}");
                    self.fp_reports.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                    self.synced_event(&student_id, "fp_dismiss", serde_json::json!({ "category": category, "item": item }));
                    true
                } else {
                    false
                }
            }
            TaPayload::Signal { cmd_id, student_id, notify, blue_border, sound, .. } => {
                if self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    let is_all = student_id.is_empty() || student_id == "*";
                    if is_all {
                        {
                            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            for rt in s.values_mut() {
                                if let Some(b) = blue_border {
                                    rt.blue_border = b;
                                }
                                if let Some(snd) = sound {
                                    rt.sound = snd;
                                }
                            }
                        }
                        if let Some(msg) = notify {
                            if !msg.trim().is_empty() {
                                self.alert("", "ta_notify", format!("نوتیف همگانی ارسال شد: {msg}"), "info");
                            }
                        }
                    } else {
                        {
                            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            let rt = s.entry(student_id.clone()).or_default();
                            if let Some(b) = blue_border {
                                rt.blue_border = b;
                            }
                            if let Some(snd) = sound {
                                rt.sound = snd;
                            }
                        }
                        if let Some(msg) = notify {
                            if !msg.trim().is_empty() {
                                self.synced_event(&student_id, "ta_notify", serde_json::json!({ "detail": msg }));
                            }
                        }
                    }
                    true
                } else {
                    false
                }
            }
            TaPayload::Repo { version, files_visible, uploads_open, max_upload_mb, files } => {
                let mut cur = self.repo.lock().unwrap_or_else(|e| e.into_inner());
                if version > cur.version {
                    self.store.lock().unwrap_or_else(|e| e.into_inner()).kv_set("repo", &serde_json::to_string(a).unwrap());
                    *cur = files::RepoState { version, files_visible, uploads_open, max_upload_mb, files, auth: Some(a.clone()) };
                    true
                } else {
                    false
                }
            }
            TaPayload::Verdict { .. } => false,
        };
        if changed {
            let _ = self.auth_tx.send(a.clone());
            self.dirty();
        }
        changed
    }

    pub fn snapshot(&self) -> Snapshot {
        let Some(ex) = self.exam() else {
            return Snapshot {
                listen_port: self.port.load(Ordering::Relaxed),
                now_ms: now_ms(),
                ..Default::default()
            };
        };
        let now = now_ms();
        let (hb, warn, grace) = self.spec_params();
        let tol_ms = self.presence_tol_ms();
        let (name, allow, required_ssid, required_bssid) = self
            .spec
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(s, _)| (s.name.clone(), s.allowlist.clone(), s.required_ssid.clone(), s.required_bssid.clone()))
            .unwrap_or_default();
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let phase = st.phase.clone();
        let (start_ms, end_ms, paused_ms, pause_start_ms, resumed_ms) = (st.start_ms, st.end_ms, st.paused_ms, st.pause_start_ms, st.resumed_ms);
        drop(st);
        let total_paused_ms = paused_ms + if phase == Phase::Paused { pause_start_ms.map_or(0, |p| (now - p).max(0)) } else { 0 };
        let roster = self.roster.lock().unwrap_or_else(|e| e.into_inner()).1.clone();
        let sess = self.sessions.lock().unwrap_or_else(|e| e.into_inner()).clone();

        let mut ids: Vec<String> = roster.iter().map(|r| r.id.clone()).collect();
        for k in sess.keys() {
            if !ids.contains(k) {
                ids.push(k.clone());
            }
        }
        let names: HashMap<_, _> = roster.iter().map(|r| (r.id.clone(), r.name.clone())).collect();
        let students = ids
            .into_iter()
            .map(|id| {
                let rt = sess.get(&id).cloned().unwrap_or_default();
                let age = now - rt.last_seen_ms.max(resumed_ms);
                let seen = rt.last_seen_ms > 0;
                let status = if rt.finished {
                    "finished"
                } else if !seen {
                    if phase == Phase::Ended { "absent" } else if phase == Phase::Paused { "paused" } else { "waiting" }
                } else if phase == Phase::Pending {
                    if now - rt.last_seen_ms <= warn as i64 * 1000 { "online" } else { "waiting" }
                } else if phase == Phase::Paused {
                    "paused"
                } else if rt.offline_granted && age > warn as i64 * 1000 {
                    "offline"
                } else if rt.app_closing && age > 5_000 {
                    "closed" // the app was closed: out at once, red
                } else if phase == Phase::Running && age > grace as i64 * 1000 {
                    "suspect" // silent for longer than the tolerance
                } else if rt.flagged {
                    "violation"
                } else if phase == Phase::Running && !fw_ok(&rt) {
                    "nofw" // exam running and the firewall is not on: red, and counted absent
                } else if phase == Phase::Ended {
                    "left"
                } else if age <= warn as i64 * 1000 {
                    "online"
                } else {
                    "silent"
                };
                StudentRow {
                    in_roster: names.contains_key(&id),
                    firewall: match rt.firewall { Some(true) => "on", Some(false) => "off", None => "unknown" }.into(),
                    selftest: match rt.selftest { Some(true) => "ok", Some(false) => "failed", None => "unknown" }.into(),
                    present_pct: present_pct(&rt, start_ms, end_ms, now, tol_ms, total_paused_ms),
                    offline: rt.offline_granted,
                    offline_requested: rt.offline_requested,
                    has_offline_log: rt.offline_log,
                    blue_border: rt.blue_border,
                    sound: rt.sound,
                    name: names.get(&id).cloned().unwrap_or_default(),
                    status: status.into(),
                    host: rt.host,
                    last_seen_ms: rt.last_seen_ms,
                    violations: rt.violations,
                    last_violation: rt.last_violation,
                    gaps_long: rt.gaps_long,
                    gaps_short: rt.gaps_short,
                    duplicate: rt.duplicate,
                    restarts: rt.restarts,
                    id,
                }
            })
            .collect();

        let port = self.port.load(Ordering::Relaxed);
        let local_addrs = plcguard_student_engine::netwatch::local_ipv4_list()
            .into_iter()
            .map(|ip| format!("{ip}:{port}"))
            .collect();
        let repo = self.repo.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Snapshot {
            configured: true,
            is_central: ex.is_central,
            ta_id: ex.ta_id,
            ta_name: ex.ta_name,
            room_code: ex.room,
            exam_name: name,
            phase: match phase {
                Phase::Pending => "pending",
                Phase::Running => "running",
                Phase::Paused => "paused",
                Phase::Ended => "ended",
            }
            .into(),
            start_ms,
            end_ms,
            listen_port: port,
            local_addrs,
            allowlist: allow,
            grace_s: grace,
            presence_tolerance_s: (tol_ms / 1000) as u32,
            silence_warn_s: warn,
            heartbeat_s: hb,
            required_ssid,
            required_bssid,
            roster_count: roster.len(),
            students,
            alerts: self.alerts.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().take(200).cloned().collect(),
            peers: self.peers.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect(),
            pending: self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(id, p)| PendingRow { ta_id: id.clone(), name: p.name.clone() }).collect(),
            fp_reports: {
                let mut v: Vec<FalsePositiveRow> = self.fp_reports.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
                v.sort_by_key(|r| r.ts_ms);
                v
            },
            exemptions: {
                let mut v: Vec<ExemptionItem> = self.exemptions.lock().unwrap_or_else(|e| e.into_inner()).values().map(|(item, _)| item.clone()).collect();
                v.sort_by_key(|r| r.ts_ms);
                v
            },
            files_visible: repo.files_visible,
            uploads_open: repo.uploads_open,
            max_upload_mb: repo.max_upload_mb,
            shared_files: repo.files,
            uploaded_files: self.uploads.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            dl_queued: self.dl_queue.queued_count(),
            ul_queued: self.ul_queue.queued_count(),
            now_ms: now,
        }
    }

    fn silence_tick(&self) {
        let (_, _, grace) = self.spec_params();
        if self.phase() != Phase::Running {
            return;
        }
        let now = now_ms();
        let resumed = self.state.lock().unwrap_or_else(|e| e.into_inner()).resumed_ms;
        let mut fire = vec![];
        {
            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            for (id, rt) in s.iter_mut() {
                if rt.last_seen_ms > 0 && !rt.finished && !rt.app_closing && !rt.offline_granted && !rt.silence_alerted && now - rt.last_seen_ms.max(resumed) > grace as i64 * 1000 {
                    rt.silence_alerted = true;
                    fire.push(id.clone());
                }
            }
        }
        for id in fire {
            self.alert(&id, "silence", format!("بیش از {grace} ثانیه سکوت (مشکوک)"), "danger");
        }
    }

    fn persist_exam(&self, ex: &Exam) {
        let st = self.store.lock().unwrap_or_else(|e| e.into_inner());
        st.kv_set("exam_id", &ex.exam_id);
        st.kv_set("root", &ex.root.to_hex());
        st.kv_set("ta_id", &ex.ta_id);
        st.kv_set("ta_name", &ex.ta_name);
        match &ex.signer {
            Signer::Root(i) => {
                st.kv_set("role", "central");
                st.kv_set("identity", &i.to_hex());
            }
            Signer::Ta { id, cert } => {
                st.kv_set("role", "ta");
                st.kv_set("identity", &id.to_hex());
                st.kv_set("cert", &serde_json::to_string(cert).unwrap());
            }
        }
    }

    fn activate(self: &Arc<Self>, ex: Exam) {
        *self.exam.lock().unwrap_or_else(|e| e.into_inner()) = Some(ex.clone());
        net::start_mdns(self, &ex);
        net::start_udp_beacon(self, &ex);
        self.dirty();
    }
}

impl TaEngine {
    pub async fn open(cfg: TaConfig, sink: Sink) -> R<Self> {
        std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
        let store = Store::open(&cfg.data_dir.join("plcguard-ta.sqlite")).map_err(|e| e.to_string())?;
        let (auth_tx, _) = broadcast::channel(256);
        let (live_tx, _) = broadcast::channel(1024);
        let (lib_tx, _) = broadcast::channel(64);
        let inn = Arc::new(Inner {
            cfg: cfg.clone(),
            store: Mutex::new(store),
            sink,
            exam: Mutex::new(None),
            spec: Mutex::new(None),
            roster: Mutex::new((0, vec![], None)),
            state: Mutex::new(StateRec { version: 0, phase: Phase::Pending, start_ms: None, end_ms: None, paused_ms: 0, pause_start_ms: None, paused_intervals: vec![], resumed_ms: 0, auth: None }),
            repo: Mutex::new(files::RepoState::default()),
            uploads: Mutex::new(vec![]),
            dl_queue: files::TransferQueue::new(files::MAX_CONCURRENT_DOWNLOADS),
            ul_queue: files::TransferQueue::new(files::MAX_CONCURRENT_UPLOADS),
            hwid_by_student: Mutex::new(HashMap::new()),
            student_by_hwid: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            alerts: Mutex::new(VecDeque::new()),
            alert_id: AtomicU64::new(0),
            peers: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashSet::new()),
            pending: Mutex::new(HashMap::new()),
            fp_reports: Mutex::new(HashMap::new()),
            exemptions: Mutex::new(HashMap::new()),
            join_cancel: Mutex::new(None),
            auth_tx,
            live_tx,
            lib_tx,
            seen_cmds: Mutex::new(HashSet::new()),
            port: AtomicU16::new(0),
            dirty: AtomicBool::new(true),
            conn_ids: AtomicU64::new(0),
            mdns: Mutex::new(None),
            rt: tokio::runtime::Handle::current(),
            epoch: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        });
        net::start_listener(&inn, cfg.listen_port).await?;

        // Restore a previous exam, if any.
        let restored = {
            let st = inn.store.lock().unwrap_or_else(|e| e.into_inner());
            let kv = |k: &str| st.kv_get(k);
            match (kv("exam_id"), kv("root"), kv("identity"), kv("role"), kv("ta_id")) {
                (Some(exam_id), Some(root), Some(ident), Some(role), Some(ta_id)) => {
                    let root = serde_json::from_str::<PubKey>(&format!("\"{root}\"")).ok();
                    let ident = Identity::from_hex(&ident).ok();
                    match (root, ident) {
                        (Some(root), Some(ident)) => {
                            let signer = if role == "central" {
                                Some(Signer::Root(ident))
                            } else {
                                kv("cert").and_then(|c| serde_json::from_str::<Signed>(&c).ok()).map(|cert| Signer::Ta { id: ident, cert })
                            };
                            signer.map(|signer| Exam {
                                room: room_code(&root),
                                exam_id,
                                root,
                                signer,
                                is_central: role == "central",
                                ta_id,
                                ta_name: kv("ta_name").unwrap_or_default(),
                            })
                        }
                        _ => None,
                    }
                }
                _ => None,
            }
        };
        if let Some(ex) = restored {
            *inn.exam.lock().unwrap_or_else(|e| e.into_inner()) = Some(ex.clone());
            for key in ["spec", "roster", "state", "repo"] {
                let a = inn.store.lock().unwrap_or_else(|e| e.into_inner()).kv_get(key).and_then(|s| serde_json::from_str::<Authored>(&s).ok());
                if let Some(a) = a {
                    inn.accept_authored(&a);
                }
            }
            files::restore_uploads(&inn);
            let evs = inn.store.lock().unwrap_or_else(|e| e.into_inner()).all_events();
            for e in evs {
                inn.apply_effects(&e, false);
            }
            inn.activate(ex);
        }

        // UI notifier (throttled) and silence watchdog.
        let i2 = inn.clone();
        tokio::spawn(async move {
            let mut n = 0u32;
            while !i2.closed.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(400)).await;
                if i2.closed.load(Ordering::Relaxed) {
                    break;
                }
                n += 1;
                if n % 5 == 0 {
                    i2.presence_tick();
                    i2.silence_tick();
                    i2.dirty();
                }
                if i2.dirty.swap(false, Ordering::Relaxed) {
                    (i2.sink)(i2.snapshot());
                }
            }
        });
        Ok(TaEngine { inn })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.inn.snapshot()
    }

    pub fn port(&self) -> u16 {
        self.inn.port.load(Ordering::Relaxed)
    }

    fn central(&self) -> R<Exam> {
        match self.inn.exam() {
            Some(e) if e.is_central => Ok(e),
            Some(_) => Err("این کار فقط از TA مرکزی ممکن است".into()),
            None => Err("آزمونی تنظیم نشده".into()),
        }
    }

    fn publish(&self, ex: &Exam, p: TaPayload) {
        let a = ex.signer.author(&p);
        self.inn.accept_authored(&a);
    }

    /// Parses lines of `81XXXXXXX[,name]` (comma, tab, semicolon or space separated).
    fn parse_roster_lines(text: &str) -> R<Vec<RosterEntry>> {
        let mut v: Vec<RosterEntry> = vec![];
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (id, name) = match line.find(|c: char| c == ',' || c == '\t' || c == ' ' || c == ';') {
                Some(i) => (line[..i].trim(), line[i + 1..].trim()),
                None => (line, ""),
            };
            if !valid_student_id(id) {
                return Err(format!("خط {}: شماره دانشجویی نامعتبر ({id})", n + 1));
            }
            if !v.iter().any(|r| r.id == id) {
                v.push(RosterEntry { id: id.into(), name: name.into() });
            }
        }
        Ok(v)
    }

    /// Replaces the entire roster with lines of `81XXXXXXX[,name]`.
    pub fn set_roster(&self, text: &str) -> R<usize> {
        let ex = self.central()?;
        let v = Self::parse_roster_lines(text)?;
        let version = self.inn.roster.lock().unwrap_or_else(|e| e.into_inner()).0 + 1;
        let n = v.len();
        self.publish(&ex, TaPayload::Roster { version, students: v });
        Ok(n)
    }

    /// Appends lines of `81XXXXXXX[,name]` to the existing roster without removing current students.
    /// Returns `(added_count, total_count)`.
    pub fn append_roster(&self, text: &str) -> R<(usize, usize)> {
        let ex = self.central()?;
        let incoming = Self::parse_roster_lines(text)?;
        if incoming.is_empty() {
            return Err("حداقل یک شماره دانشجویی معتبر وارد کنید".into());
        }
        let (version, mut merged) = {
            let r = self.inn.roster.lock().unwrap_or_else(|e| e.into_inner());
            (r.0 + 1, r.1.clone())
        };
        let mut added = 0usize;
        for entry in incoming {
            if let Some(existing) = merged.iter_mut().find(|r| r.id == entry.id) {
                if existing.name.trim().is_empty() && !entry.name.trim().is_empty() {
                    existing.name = entry.name;
                }
            } else {
                merged.push(entry);
                added += 1;
            }
        }
        let total = merged.len();
        self.publish(&ex, TaPayload::Roster { version, students: merged });
        Ok((added, total))
    }

    pub fn start_exam(&self) -> R<()> {
        let ex = self.central()?;
        let (version, phase) = {
            let s = self.inn.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.version + 1, s.phase.clone())
        };
        if phase != Phase::Pending {
            return Err("آزمون قبلاً شروع شده".into());
        }
        if self.inn.roster.lock().unwrap_or_else(|e| e.into_inner()).1.is_empty() {
            return Err("ابتدا لیست دانشجوها را وارد کنید".into());
        }
        self.publish(&ex, TaPayload::State { version, phase: Phase::Running, start_ms: Some(now_ms()), end_ms: None, paused_ms: 0, pause_start_ms: None, paused_intervals: vec![] });
        let _ = self.signal_student("*", Some("آزمون شروع شد! موفق باشید.".into()), None, None);
        Ok(())
    }

    /// Central only: temporarily pauses a running exam (students' firewalls turn off and they may close the app without penalty).
    pub fn pause_exam(&self) -> R<()> {
        let ex = self.central()?;
        let (version, phase, start_ms, paused_ms, paused_intervals) = {
            let s = self.inn.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.version + 1, s.phase.clone(), s.start_ms, s.paused_ms, s.paused_intervals.clone())
        };
        if phase != Phase::Running {
            return Err("آزمون در حال برگزاری نیست".into());
        }
        self.publish(
            &ex,
            TaPayload::State { version, phase: Phase::Paused, start_ms, end_ms: None, paused_ms, pause_start_ms: Some(now_ms()), paused_intervals },
        );
        let _ = self.signal_student("*", Some("آزمون به‌صورت موقت متوقف شد.".into()), None, None);
        Ok(())
    }

    /// Central only: resumes a paused exam.
    pub fn resume_exam(&self) -> R<()> {
        let ex = self.central()?;
        let (version, phase, start_ms, paused_ms, pause_start_ms, mut paused_intervals) = {
            let s = self.inn.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.version + 1, s.phase.clone(), s.start_ms, s.paused_ms, s.pause_start_ms, s.paused_intervals.clone())
        };
        if phase != Phase::Paused {
            return Err("آزمون در حالت توقف موقت نیست".into());
        }
        let now = now_ms();
        let added = pause_start_ms.map_or(0, |p| (now - p).max(0));
        if let Some(p) = pause_start_ms {
            paused_intervals.push((p, now.max(p)));
        }
        self.publish(
            &ex,
            TaPayload::State { version, phase: Phase::Running, start_ms, end_ms: None, paused_ms: paused_ms + added, pause_start_ms: None, paused_intervals },
        );
        let _ = self.signal_student("*", Some("آزمون از سر گرفته شد.".into()), None, None);
        Ok(())
    }

    pub fn end_exam(&self) -> R<()> {
        let ex = self.central()?;
        let (version, phase, start, paused_ms, pause_start_ms, mut paused_intervals) = {
            let s = self.inn.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.version + 1, s.phase.clone(), s.start_ms, s.paused_ms, s.pause_start_ms, s.paused_intervals.clone())
        };
        let now = now_ms();
        let total_paused = paused_ms + if phase == Phase::Paused { pause_start_ms.map_or(0, |p| (now - p).max(0)) } else { 0 };
        if phase == Phase::Paused {
            if let Some(p) = pause_start_ms {
                paused_intervals.push((p, now.max(p)));
            }
        }
        self.publish(&ex, TaPayload::State { version, phase: Phase::Ended, start_ms: start, end_ms: Some(now), paused_ms: total_paused, pause_start_ms: None, paused_intervals });
        Ok(())
    }

    /// Any TA: remotely close the red overlay of one student (or everyone).
    pub fn clear_overlay(&self, student: Option<String>) -> R<()> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let p = TaPayload::ClearOverlay {
            cmd_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            student_id: student,
            ts_ms: now_ms(),
        };
        self.publish(&ex, p);
        Ok(())
    }

    pub fn decide_join(&self, ta_id: &str, approve: bool) {
        let tx = self.inn.pending.lock().unwrap_or_else(|e| e.into_inner()).get_mut(ta_id).and_then(|p| p.decide.take());
        if let Some(tx) = tx {
            let _ = tx.send(approve);
        }
    }

    /// Non-central TA: ask the central TA for a certificate. Resolves once approved.
    /// If `central_addr` is empty, automatically discovers the central TA on the local network
    /// via UDP beacon + mDNS using `room`. Cancellable via `cancel_join()`.
    pub async fn join_exam(&self, room: &str, central_addr: &str, ta_name: &str) -> R<()> {
        if self.inn.exam().is_some() {
            return Err("آزمون قبلاً تنظیم شده است".into());
        }
        let (tx, rx) = oneshot::channel();
        if let Some(prev) = self.inn.join_cancel.lock().unwrap_or_else(|e| e.into_inner()).replace(tx) {
            let _ = prev.send(());
        }
        let res = net::join(&self.inn, room, central_addr, ta_name, rx).await;
        self.inn.join_cancel.lock().unwrap_or_else(|e| e.into_inner()).take();
        let (ex, resolved_addr) = res?;
        self.inn.persist_exam(&ex);
        self.inn.activate(ex);
        net::dial(&self.inn, resolved_addr);
        Ok(())
    }

    /// Cancels an in-flight `join_exam` request (whether discovering or waiting for central TA approval).
    pub fn cancel_join(&self) {
        if let Some(tx) = self.inn.join_cancel.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
        }
    }

    /// Leave the current exam on this machine and wipe its local data
    /// (keys, roster, events). Export CSVs first if you need them.
    pub fn reset_exam(&self) {
        let i = &self.inn;
        i.epoch.fetch_add(1, Ordering::SeqCst);
        *i.exam.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *i.spec.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *i.roster.lock().unwrap_or_else(|e| e.into_inner()) = (0, vec![], None);
        *i.state.lock().unwrap_or_else(|e| e.into_inner()) = StateRec { version: 0, phase: Phase::Pending, start_ms: None, end_ms: None, paused_ms: 0, pause_start_ms: None, paused_intervals: vec![], resumed_ms: 0, auth: None };
        *i.repo.lock().unwrap_or_else(|e| e.into_inner()) = files::RepoState::default();
        i.hwid_by_student.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.student_by_hwid.lock().unwrap_or_else(|e| e.into_inner()).clear();
        files::wipe_files(i);
        i.sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.alerts.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.peers.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.dialing.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.fp_reports.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.exemptions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        i.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(d) = i.mdns.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = d.shutdown();
        }
        i.store.lock().unwrap_or_else(|e| e.into_inner()).kv_clear();
        i.dirty();
    }

    pub fn add_peer(&self, addr: &str) {
        net::dial(&self.inn, addr.to_string());
    }

    /// Actual TCP port this TA server is listening on (usually 47820).
    pub fn listen_port(&self) -> u16 {
        self.inn.port.load(Ordering::Relaxed)
    }

    /// kind = "summary" | "events"
    pub fn export_csv(&self, kind: &str) -> String {
        fn esc(s: &str) -> String {
            format!("\"{}\"", s.replace('"', "\"\""))
        }
        let mut out = String::from("\u{feff}");
        if kind == "events" {
            out.push_str("time,student_id,session,seq,kind,via,data\n");
            for e in self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).all_events() {
                out.push_str(&format!("{},{},{},{},{},{},{}\n", e.recv_ms, e.student_id, e.session, e.seq, e.kind, e.via, esc(&e.data.to_string())));
            }
        } else {
            out.push_str("student_id,name,status,violations,long_gaps,short_gaps,duplicate,restarts,last_violation\n");
            for s in self.snapshot().students {
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{}\n",
                    s.id, esc(&s.name), s.status, s.violations, s.gaps_long, s.gaps_short, s.duplicate, s.restarts, esc(&s.last_violation)
                ));
            }
        }
        out
    }
}



/// Share of the exam (so far) the student was present, in percent (excluding paused time).
fn present_pct(rt: &StudentRt, start: Option<i64>, end: Option<i64>, now: i64, tol_ms: i64, paused_ms: i64) -> u32 {
    let Some(from) = start else { return 0 };
    let to = end.unwrap_or(now);
    let active_ms = (to - from - paused_ms).max(0);
    if active_ms <= 0 {
        return 100;
    }
    let mut raw = rt.presence_iv.clone();
    if rt.chunk_start_ms > 0 {
        raw.push((rt.chunk_start_ms, rt.last_seen_ms.max(rt.chunk_start_ms)));
    }
    raw.sort();
    // gaps shorter than the tolerance do not count as absence
    let mut iv: Vec<(i64, i64)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        match iv.last_mut() {
            Some(l) if s - l.1 <= tol_ms => l.1 = l.1.max(e),
            _ => iv.push((s, e)),
        }
    }
    let (mut sum, mut cur_end) = (0i64, from);
    for (s, e) in iv {
        let (s, e) = (s.max(from).max(cur_end), e.min(to));
        if e > s {
            sum += e - s;
            cur_end = e;
        }
    }
    ((sum * 100) / active_ms).clamp(0, 100) as u32
}

/// During the exam a student counts as present only while the firewall confines the machine
/// (or while an approved offline mode replaces it).
fn fw_ok(rt: &StudentRt) -> bool {
    rt.firewall == Some(true) || rt.offline_granted
}
