mod guard;
pub mod devices;
pub mod files;
pub mod fw;
pub mod hwid;
pub mod monitor;
pub mod netwatch;
pub mod offline;
pub mod vm_guest;
pub mod vpn;

use plcguard_core::crypto::{normalise_room_code, room_matches, student_key, verify, HexBytes, Identity, Nonce16, PubKey};
use plcguard_core::now_ms;
use plcguard_core::protocol::*;
use plcguard_core::wire::{read_frame, write_frame};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

#[derive(Clone, Debug, Default)]
pub struct StudentConfig {
    pub room_code: String,
    pub student_id: String,
    /// Extra TA addresses ("ip:port") besides mDNS discovery.
    pub manual_addrs: Vec<String>,
    pub app_ver: String,
    /// Where offline-mode logs are kept.
    pub data_dir: std::path::PathBuf,
    /// Load testing only: no local monitors and no mDNS, just the TA connections and heartbeats.
    pub light: bool,
    /// Tests only (CI runners run inside VMs): skip the guest-VM refusal check.
    pub allow_vm: bool,
    /// Tests only: override the detected Wi-Fi SSID.
    pub ssid_override: Option<Option<String>>,
    /// Tests only: override the detected Wi-Fi AP BSSID.
    pub bssid_override: Option<Option<String>>,
    /// Tests only: override the hardware fingerprint.
    pub hwid_override: Option<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct TaLink {
    pub addr: String,
    pub name: String,
    pub connected: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct NotifyItem {
    pub id: String,
    pub ts_ms: i64,
    pub text: String,
    pub image: Option<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct UiState {
    pub student_id: String,
    pub phase: String, // "waiting" | "pending" | "running" | "ended"
    pub exam_name: String,
    pub tas: Vec<TaLink>,
    pub accepted: bool,
    pub reject_reason: Option<String>,
    pub violations: u64,
    /// Some(reason) while the red overlay must be shown.
    pub overlay: Option<String>,
    pub last_violation: Option<String>,
    pub offline_secs: u64,
    pub finished: bool,
    pub allowlist: Vec<String>,
    /// "off" | "on" | "error" – the system firewall that confines this machine.
    pub firewall: String,
    pub firewall_error: Option<String>,
    pub is_admin: bool,
    /// Virtual machines / emulators currently running (empty = none).
    pub vm: Vec<String>,
    /// Offline mode: asked for, approved by a TA, running, what is still switched on, and the saved log.
    pub offline_requested: bool,
    pub offline_allowed: bool,
    pub offline_active: bool,
    pub offline_checks: Vec<String>,
    pub offline_log_path: Option<String>,
    /// Check made after the firewall came on: "" | "running" | "ok" | "failed".
    pub selftest: String,
    pub selftest_detail: Option<String>,
    /// Signs of a VPN / proxy / tunnel currently active on this machine (empty = clean).
    pub vpn: Vec<String>,
    /// AI assistants / coding agents currently running (empty = none).
    pub ai: Vec<String>,
    /// Unauthorized local transfer devices/channels (Bluetooth ON, USB storage, phone cable MTP/ADB).
    pub devices: Vec<String>,
    /// Narrow per-item exemptions granted by a TA for THIS exam: `(category, exact_item)`.
    pub exemptions: Vec<(String, String)>,
    /// False-positive items already reported by the student and awaiting TA review.
    pub reported_items: Vec<(String, String)>,
    /// False-positive items recently rejected by a TA: `(category, item, rejected_ts_ms)`.
    pub rejected_items: Vec<(String, String, i64)>,
    /// File repository state (shared files only exposed when `files_visible` is true).
    pub files_visible: bool,
    pub uploads_open: bool,
    pub max_upload_mb: u32,
    pub shared_files: Vec<SharedFileMeta>,
    pub my_uploads: Vec<UploadedFileMeta>,
    pub dl_status: Option<files::TransferStatus>,
    pub ul_status: Option<files::TransferStatus>,
    /// Soft non-intrusive blue screen border toggled by a TA.
    pub blue_border: bool,
    /// Soft mellow continuous ambient melody toggled by a TA.
    pub sound: bool,
    /// Latest direct notification from a TA.
    pub last_notify_id: String,
    pub last_notify: Option<String>,
    pub last_notify_image: Option<String>,
    /// Chronological notification history (newest first) saved for the student UI.
    pub notifications: Vec<NotifyItem>,
}

type Sink = Arc<dyn Fn(UiState) + Send + Sync>;

struct Shared {
    cfg: StudentConfig,
    key: [u8; 32],
    sess: Identity,
    session: String,
    seq: AtomicU64,
    ui: Mutex<UiState>,
    sink: Sink,
    root: Mutex<Option<PubKey>>,
    exam_id: Mutex<Option<String>>,
    spec: Mutex<Option<ExamSpec>>,
    phase: Mutex<Phase>,
    repo: Mutex<files::StudentRepo>,
    hwid: String,
    outbox: Mutex<VecDeque<Envelope>>,
    tx: broadcast::Sender<Envelope>,
    tas: Mutex<HashMap<String, TaLink>>,
    ta_ips: Mutex<HashSet<IpAddr>>,
    seen_cmds: Mutex<HashSet<String>>,
    /// Per-exam narrow exemptions granted by a TA: `(category, exact_item)`.
    exemptions: Mutex<HashSet<(String, String)>>,
    overlay_since: Mutex<Option<Instant>>,
    offline_since: Mutex<Option<Instant>>,
    ever_accepted: AtomicBool,
    final_sent: AtomicBool,
    stopping: AtomicBool,
    fw: Mutex<Option<fw::Firewall>>,
    fw_wanted: AtomicBool,
    fw_before_pause: AtomicBool,
    fw_auto_reenable: AtomicBool,
    fw_rules: Mutex<fw::Rules>,
    fw_since: Mutex<Option<Instant>>,
    spec_notify: tokio::sync::Notify,
    stop_notify: tokio::sync::Notify,
    recheck_notify: tokio::sync::Notify,
    recheck_gen: AtomicU64,
    allowed: Arc<Mutex<monitor::AllowedIps>>,
    offline_active: AtomicBool,
    offline_log: Mutex<offline::Log>,
    offline_started: Mutex<i64>,
}

impl Shared {
    fn update_ui(&self, f: impl FnOnce(&mut UiState)) {
        let snap = {
            let mut u = self.ui.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut u);
            u.clone()
        };
        (self.sink)(snap);
    }

    fn refresh_links(&self) {
        let mut v: Vec<TaLink> = self.tas.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        v.sort_by(|a, b| a.addr.cmp(&b.addr));
        self.update_ui(|u| u.tas = v);
    }

    fn connected_count(&self) -> usize {
        self.tas.lock().unwrap_or_else(|e| e.into_inner()).values().filter(|t| t.connected).count()
    }

    fn send(&self, msg: StudentMsg, persist: bool) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let env = Envelope::build(&self.key, &self.sess, &self.cfg.student_id, &self.session, seq, now_ms(), &msg, false);
        if persist {
            let mut o = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
            o.push_back(env.clone());
            while o.len() > 20_000 {
                o.pop_front();
            }
        }
        let _ = self.tx.send(env);
    }

    fn set_overlay(&self, reason: Option<String>) {
        *self.overlay_since.lock().unwrap_or_else(|e| e.into_inner()) = reason.as_ref().map(|_| Instant::now());
        self.update_ui(|u| u.overlay = reason);
    }

    pub(crate) fn exempt_set(&self, category: &str) -> HashSet<String> {
        self.exemptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(c, _)| c == category)
            .map(|(_, item)| item.clone())
            .collect()
    }

    fn handle_auth(self: &Arc<Self>, a: Authored) {
        let (Some(root), Some(exam)) = (*self.root.lock().unwrap_or_else(|e| e.into_inner()), self.exam_id.lock().unwrap_or_else(|e| e.into_inner()).clone()) else { return };
        let Ok((_author, p)) = a.open(&root, Some(&exam)) else { return };
        match p {
            TaPayload::Spec(s) => {
                let mut cur = self.spec.lock().unwrap_or_else(|e| e.into_inner());
                if s.exam_id == exam && cur.as_ref().map_or(true, |c| s.version >= c.version) {
                    let (n, l) = (s.name.clone(), s.allowlist.clone());
                    *cur = Some(s);
                    drop(cur);
                    self.update_ui(|u| {
                        u.exam_name = n;
                        u.allowlist = l;
                    });
                    self.spec_notify.notify_one();
                }
            }
            TaPayload::State { phase, .. } => {
                let prev_phase = {
                    let mut p = self.phase.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::replace(&mut *p, phase.clone())
                };
                let name = match phase {
                    Phase::Pending => "pending",
                    Phase::Running => "running",
                    Phase::Paused => "paused",
                    Phase::Ended => "ended",
                };
                self.update_ui(|u| u.phase = name.into());
                if phase == Phase::Paused {
                    // Temporarily disable the firewall while paused; remember if it was on so resume restores it.
                    let was_on = self.fw_wanted.swap(false, Ordering::SeqCst);
                    if was_on {
                        self.fw_before_pause.store(true, Ordering::SeqCst);
                    }
                    *self.fw.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    devices::release_lockdown();
                    self.update_ui(|u| {
                        u.firewall = "off".into();
                        u.selftest = String::new();
                        u.selftest_detail = None;
                    });
                }
                if phase == Phase::Running {
                    // Always auto-enable firewall when exam starts, resumes, or student rejoins a running exam.
                    if prev_phase == Phase::Paused {
                        self.fw_before_pause.store(false, Ordering::SeqCst);
                    }
                    self.spec_notify.notify_one();
                }
                if phase == Phase::Ended {
                    // the exam is over: free the network and any temporarily blocked devices again
                    self.fw_wanted.store(false, Ordering::SeqCst);
                    self.fw_before_pause.store(false, Ordering::SeqCst);
                    self.fw_auto_reenable.store(false, Ordering::SeqCst);
                    *self.fw.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    devices::release_lockdown();
                    self.update_ui(|u| u.firewall = "off".into());
                }
                if phase == Phase::Ended && !self.final_sent.swap(true, Ordering::SeqCst) {
                    let violations = self.ui.lock().unwrap_or_else(|e| e.into_inner()).violations;
                    self.send(StudentMsg::FinalLog { total_conns: 0, violations, entries: vec![] }, true);
                    self.update_ui(|u| {
                        u.finished = true;
                        u.overlay = None;
                        u.blue_border = false;
                        u.sound = false;
                    });
                }
            }
            TaPayload::ClearOverlay { cmd_id, student_id, ts_ms } => {
                if (now_ms() - ts_ms).abs() > 48 * 3600 * 1000 {
                    return;
                }
                if student_id.as_deref().map_or(false, |s| s != self.cfg.student_id) {
                    return;
                }
                if self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    self.set_overlay(None);
                }
            }
            TaPayload::OfflineGrant { cmd_id, student_id, allow, ts_ms } => {
                if student_id == self.cfg.student_id && (now_ms() - ts_ms).abs() < 48 * 3600 * 1000 && self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id) {
                    self.update_ui(|u| u.offline_allowed = allow);
                }
            }
            TaPayload::Signal { cmd_id, student_id, notify, image, blue_border, sound, ts_ms } => {
                let for_me = student_id.is_empty() || student_id == "*" || student_id == self.cfg.student_id;
                if for_me && (now_ms() - ts_ms).abs() < 48 * 3600 * 1000 && self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id.clone()) {
                    self.update_ui(|u| {
                        if let Some(b) = blue_border {
                            u.blue_border = b;
                        }
                        if let Some(s) = sound {
                            u.sound = s;
                        }
                        let clean_msg = notify.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
                        let clean_img = image.filter(|s| s.starts_with("data:image/"));
                        if clean_msg.is_some() || clean_img.is_some() {
                            let text = clean_msg.clone().unwrap_or_else(|| "تصویر از طرف TA".into());
                            u.last_notify_id = cmd_id.clone();
                            u.last_notify = Some(text.clone());
                            u.last_notify_image = clean_img.clone();
                            u.notifications.insert(
                                0,
                                NotifyItem {
                                    id: cmd_id,
                                    ts_ms,
                                    text,
                                    image: clean_img,
                                },
                            );
                            if u.notifications.len() > 100 {
                                u.notifications.truncate(100);
                            }
                        }
                    });
                }
            }
            TaPayload::Verdict { student_id, session, accepted, reason } => {
                if student_id == self.cfg.student_id && session == self.session {
                    if accepted {
                        self.ever_accepted.store(true, Ordering::SeqCst);
                        self.spec_notify.notify_one();
                    } else if self.ever_accepted.load(Ordering::SeqCst)
                        && self.tas.lock().unwrap_or_else(|e| e.into_inner()).values().any(|t| t.connected)
                    {
                        // Ignore late/stale rejection from a restarted TA while another TA still holds our live session.
                        return;
                    }
                    self.update_ui(|u| {
                        u.accepted = accepted;
                        u.reject_reason = if accepted { None } else { Some(reason) };
                    });
                }
            }
            TaPayload::Repo { version, files_visible, uploads_open, max_upload_mb, files } => {
                let mut cur = self.repo.lock().unwrap_or_else(|e| e.into_inner());
                if version >= cur.version {
                    let visible_files = if files_visible { files.clone() } else { vec![] };
                    *cur = files::StudentRepo { version, files_visible, uploads_open, max_upload_mb, files };
                    drop(cur);
                    self.update_ui(|u| {
                        u.files_visible = files_visible;
                        u.uploads_open = uploads_open;
                        u.max_upload_mb = max_upload_mb;
                        u.shared_files = visible_files;
                    });
                }
            }
            TaPayload::Exemption { cmd_id, student_id, category, item, allow, ts_ms } => {
                if student_id == self.cfg.student_id
                    && (now_ms() - ts_ms).abs() < 24 * 3600 * 1000
                    && self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id)
                {
                    let list: Vec<(String, String)> = {
                        let mut ex = self.exemptions.lock().unwrap_or_else(|e| e.into_inner());
                        if allow {
                            ex.insert((category.clone(), item.clone()));
                        } else {
                            ex.remove(&(category.clone(), item.clone()));
                        }
                        let mut v: Vec<_> = ex.iter().cloned().collect();
                        v.sort();
                        v
                    };
                    self.update_ui(|u| {
                        u.exemptions = list;
                        if allow {
                            match category.as_str() {
                                "vpn" => u.vpn.retain(|x| x != &item),
                                "ai" => u.ai.retain(|x| x != &item),
                                "vm" => u.vm.retain(|x| x != &item),
                                "device" => u.devices.retain(|x| x != &item),
                                _ => {}
                            }
                            u.reported_items.retain(|(c, i)| !(c == &category && i == &item));
                            u.rejected_items.retain(|(c, i, _)| !(c == &category && i == &item));
                        }
                    });
                    if allow && category == "device" {
                        let it = item.clone();
                        tokio::task::spawn_blocking(move || devices::release_item(&it));
                    } else if !allow {
                        // Exemption revoked: force immediate re-check across all detectors (VPN, AI, VM, Device)
                        // so any still-active violation is caught and flagged right away.
                        self.recheck_gen.fetch_add(1, Ordering::SeqCst);
                        self.recheck_notify.notify_waiters();
                    }
                }
            }
            TaPayload::FpDismiss { cmd_id, student_id, category, item, ts_ms } => {
                if student_id == self.cfg.student_id
                    && (now_ms() - ts_ms).abs() < 24 * 3600 * 1000
                    && self.seen_cmds.lock().unwrap_or_else(|e| e.into_inner()).insert(cmd_id)
                {
                    let rej_ts = now_ms();
                    self.update_ui(|u| {
                        u.reported_items.retain(|(c, i)| !(c == &category && i == &item));
                        u.rejected_items.retain(|(c, i, _)| !(c == &category && i == &item));
                        u.rejected_items.push((category.clone(), item.clone(), rej_ts));
                    });
                    let sh_timer = Arc::clone(self);
                    let cat_c = category.clone();
                    let item_c = item.clone();
                    tokio::spawn(async move {
                        sleep(Duration::from_secs(8)).await;
                        sh_timer.update_ui(|u| {
                            u.rejected_items.retain(|(c, i, t)| !(c == &cat_c && i == &item_c && *t == rej_ts));
                        });
                    });
                }
            }
            TaPayload::Roster { .. } => {}
        }
    }
}

pub struct StudentEngine {
    sh: Arc<Shared>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for StudentEngine {
    fn drop(&mut self) {
        self.sh.stopping.store(true, Ordering::SeqCst);
        self.sh.stop_notify.notify_waiters();
        devices::release_lockdown();
        for h in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            h.abort();
        }
    }
}

impl StudentEngine {
    pub fn start(cfg: StudentConfig, sink: Sink) -> Result<Self, String> {
        if !valid_student_id(&cfg.student_id) {
            return Err("شماره دانشجویی باید به شکل 81XXXXXXX باشد".into());
        }
        if !cfg.light && !cfg.allow_vm {
            if let Some(vm) = vm_guest::detect() {
                return Err(format!("اجرا روی ماشین مجازی (VM) مجاز نیست ({vm}). لطفاً برنامه را روی سیستم اصلی اجرا کنید."));
            }
        }
        let key = student_key(&cfg.room_code, &cfg.student_id);
        let (tx, _) = broadcast::channel(1024);
        let hwid = cfg.hwid_override.clone().unwrap_or_else(|| if cfg.light { format!("light-{}", cfg.student_id) } else { hwid::machine_id() });
        let sh = Arc::new(Shared {
            key,
            sess: Identity::generate(),
            session: Nonce16::random().to_hex()[..16].to_string(),
            seq: AtomicU64::new(0),
            ui: Mutex::new(UiState { student_id: cfg.student_id.clone(), phase: "waiting".into(), ..Default::default() }),
            sink,
            root: Mutex::new(None),
            exam_id: Mutex::new(None),
            spec: Mutex::new(None),
            phase: Mutex::new(Phase::Pending),
            repo: Mutex::new(files::StudentRepo::default()),
            hwid,
            outbox: Mutex::new(VecDeque::new()),
            tx,
            tas: Mutex::new(HashMap::new()),
            ta_ips: Mutex::new(HashSet::new()),
            seen_cmds: Mutex::new(HashSet::new()),
            exemptions: Mutex::new(HashSet::new()),
            overlay_since: Mutex::new(None),
            offline_since: Mutex::new(None),
            ever_accepted: AtomicBool::new(false),
            final_sent: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            fw: Mutex::new(None),
            fw_wanted: AtomicBool::new(false),
            fw_before_pause: AtomicBool::new(false),
            fw_auto_reenable: AtomicBool::new(false),
            fw_rules: Mutex::new(fw::Rules::default()),
            fw_since: Mutex::new(None),
            spec_notify: tokio::sync::Notify::new(),
            stop_notify: tokio::sync::Notify::new(),
            recheck_notify: tokio::sync::Notify::new(),
            recheck_gen: AtomicU64::new(0),
            allowed: Arc::new(Mutex::new(monitor::AllowedIps::default())),
            offline_active: AtomicBool::new(false),
            offline_log: Mutex::new(offline::Log::default()),
            offline_started: Mutex::new(0),
            cfg,
        });
        let eng = StudentEngine { sh: sh.clone(), tasks: Mutex::new(vec![]) };
        let mut t = eng.tasks.lock().unwrap_or_else(|e| e.into_inner());
        sh.update_ui(|u| {
            u.is_admin = fw::is_admin();
            u.firewall = "off".into();
        });
        fw::cleanup_leftovers(); // anything a crashed earlier run left behind
        t.push(tokio::spawn(link_manager(sh.clone())));
        t.push(tokio::spawn(heartbeat_loop(sh.clone())));
        t.push(tokio::spawn(offline_watch(sh.clone())));
        if !sh.cfg.light {
        t.push(tokio::spawn(guard::fw_loop(sh.clone())));
        t.push(tokio::spawn(guard::fw_watch(sh.clone())));
        t.push(tokio::spawn(guard::net_loop(sh.clone())));
        t.push(tokio::spawn(guard::bypass_loop(sh.clone())));
        t.push(tokio::spawn(guard::vm_loop(sh.clone())));
        t.push(tokio::spawn(guard::resend_pending_logs(sh.clone())));
        t.push(tokio::spawn(vpn_loop(sh.clone())));
        t.push(tokio::spawn(ai_loop(sh.clone())));
        t.push(tokio::spawn(device_loop(sh.clone())));
        }
        drop(t);
        Ok(eng)
    }

    pub fn state(&self) -> UiState {
        self.sh.ui.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Automatically closes unauthorized apps for `kind` ("vpn" | "ai" | "vm" | "all")
    /// and immediately refreshes the corresponding UI findings.
    pub async fn close_unauthorized(&self, kind: &str) -> vpn::CloseResult {
        let sh = self.sh.clone();
        let (vpn_list, ai_list, vm_list) = {
            let sp = sh.spec.lock().unwrap_or_else(|e| e.into_inner());
            (
                sp.as_ref().map(|s| s.vpn_procs.iter().map(|p| p.to_lowercase()).collect()).unwrap_or_else(default_vpn),
                sp.as_ref().map(|s| s.ai_procs.iter().map(|p| p.to_lowercase()).collect()).unwrap_or_else(default_ai_procs),
                sp.as_ref().map(|s| s.vm_procs.iter().map(|p| p.to_lowercase()).collect()).unwrap_or_else(default_vm_procs),
            )
        };
        let k = kind.to_string();
        let sh2 = sh.clone();
        let (res, new_vpn, new_ai, new_vm, new_dev) = tokio::task::spawn_blocking(move || {
            let mut merged = vpn::CloseResult::default();
            let mut merge = |r: vpn::CloseResult| {
                for x in r.killed {
                    if !merged.killed.contains(&x) {
                        merged.killed.push(x);
                    }
                }
                for x in r.failed {
                    if !merged.failed.contains(&x) {
                        merged.failed.push(x);
                    }
                }
                merged.proxy_disabled |= r.proxy_disabled;
            };
            if k == "vpn" || k == "all" {
                merge(vpn::close_vpn(&vpn_list));
            }
            if k == "ai" || k == "all" {
                merge(vpn::close_procs(&ai_list));
            }
            if k == "vm" || k == "all" {
                merge(vpn::close_procs(&vm_list));
            }
            if k == "bluetooth" {
                let ex_dev = sh2.exempt_set("device");
                let closed = devices::disable_bluetooth_only(&ex_dev);
                for x in closed {
                    if !merged.killed.contains(&x) {
                        merged.killed.push(x);
                    }
                }
            } else if k == "device" || k == "all" {
                let ex_dev = sh2.exempt_set("device");
                let closed = devices::enforce_lockdown(&ex_dev);
                for x in closed {
                    if !merged.killed.contains(&x) {
                        merged.killed.push(x);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
            let nv = (k == "vpn" || k == "all").then(|| devices::filter_exempt(vpn::detect(&vpn_list), &sh2.exempt_set("vpn")));
            let na = (k == "ai" || k == "all").then(|| devices::filter_exempt(vpn::detect_ai(&ai_list), &sh2.exempt_set("ai")));
            let nvm = (k == "vm" || k == "all").then(|| devices::filter_exempt(vpn::detect_vm(&vm_list), &sh2.exempt_set("vm")));
            let ndev = (k == "bluetooth" || k == "device" || k == "all").then(|| devices::filter_exempt(devices::detect_devices(), &sh2.exempt_set("device")));
            (merged, nv, na, nvm, ndev)
        })
        .await
        .unwrap_or_default();

        sh.update_ui(|u| {
            if let Some(v) = new_vpn {
                u.vpn = v;
            }
            if let Some(a) = new_ai {
                u.ai = a;
            }
            if let Some(m) = new_vm {
                u.vm = m;
            }
            if let Some(d) = new_dev {
                u.devices = d;
            }
        });
        res
    }

    /// Student reports a suspected false-positive detection to the TA (both before and during exam).
    pub fn report_false_positive(&self, category: &str, item: &str, note: &str) {
        let cat = category.trim().to_string();
        let it = item.trim().to_string();
        if cat.is_empty() || it.is_empty() {
            return;
        }
        self.sh.send(
            StudentMsg::FalsePositiveReport {
                category: cat.clone(),
                item: it.clone(),
                note: note.trim().to_string(),
            },
            true,
        );
        self.sh.update_ui(|u| {
            u.rejected_items.retain(|(c, i, _)| !(c == &cat && i == &it));
            if !u.reported_items.iter().any(|(c, i)| c == &cat && i == &it) {
                u.reported_items.push((cat, it));
            }
        });
    }

    /// Self-test hook: behaves exactly as if the monitor had flagged a connection.
    #[doc(hidden)]
    pub fn inject_violation(&self, detail: &str) {
        let sh = &self.sh;
        sh.send(StudentMsg::Violation { ip: "203.0.113.9".into(), port: 443, process: "test".into(), pid: 0, detail: detail.into(), domain: String::new() }, true);
        sh.update_ui(|u| {
            u.violations += 1;
            u.last_violation = Some(detail.into());
            u.overlay = Some("site".into());
        });
    }

    /// Best-effort "closing" notice, then stop everything.
    pub async fn stop(&self) {
        self.sh.stopping.store(true, Ordering::SeqCst);
        self.sh.fw_wanted.store(false, Ordering::SeqCst);
        *self.sh.fw.lock().unwrap_or_else(|e| e.into_inner()) = None; // dropping removes the filters
        devices::release_lockdown();
        let paused = *self.sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Paused;
        if !paused {
            self.sh.send(StudentMsg::AppClosing, true);
            sleep(Duration::from_millis(400)).await;
        }
        self.sh.stop_notify.notify_waiters();
        for h in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            h.abort();
        }
    }
}

// ----------------------------------------------------------------- links

async fn link_manager(sh: Arc<Shared>) {
    let (addr_tx, mut addr_rx) = mpsc::unbounded_channel::<String>();
    for a in &sh.cfg.manual_addrs {
        let _ = addr_tx.send(a.clone());
    }
    if !sh.cfg.light {
        discovery(sh.clone(), addr_tx.clone());
        tokio::spawn(udp_discovery(sh.clone(), addr_tx.clone()));
        if sh.cfg.manual_addrs.is_empty() {
            tokio::spawn(subnet_scan(sh.clone(), addr_tx));
        }
    }
    let mut known: HashSet<String> = HashSet::new();
    while let Some(a) = addr_rx.recv().await {
        if known.insert(a.clone()) {
            // the TA must stay reachable once the firewall is on
            if let Ok(sa) = a.parse::<SocketAddr>() {
                sh.ta_ips.lock().unwrap_or_else(|e| e.into_inner()).insert(sa.ip());
            }
            tokio::spawn(link_loop(sh.clone(), a));
        }
    }
}

fn discovery(sh: Arc<Shared>, out: mpsc::UnboundedSender<String>) {
    use mdns_sd::{ServiceDaemon, ServiceEvent};
    let want = normalise_room_code(&sh.cfg.room_code).to_lowercase();
    std::thread::spawn(move || {
        let Ok(d) = ServiceDaemon::new() else { return };
        let Ok(rx) = d.browse(MDNS_SERVICE) else {
            let _ = d.shutdown();
            return;
        };
        while !sh.stopping.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_millis(400)) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    if info.get_property_val_str("rc").map(|s| s.to_lowercase()) != Some(want.clone()) {
                        continue;
                    }
                    for ip in info.get_addresses_v4() {
                        let _ = out.send(format!("{}:{}", ip, info.get_port()));
                    }
                }
                Ok(_) => {}
                Err(_) => {}
            }
        }
        let _ = d.shutdown();
    });
}

/// Layer 2 discovery: listens for TA UDP broadcast beacons on `DISCOVERY_UDP_PORT`.
async fn udp_discovery(sh: Arc<Shared>, out: mpsc::UnboundedSender<String>) {
    let want = normalise_room_code(&sh.cfg.room_code).to_lowercase();
    let Ok(sock) = tokio::net::UdpSocket::bind(("0.0.0.0", DISCOVERY_UDP_PORT)).await else { return };
    let mut buf = [0u8; 256];
    loop {
        if sh.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Ok(Ok((n, peer))) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await else {
            continue;
        };
        let Ok(txt) = std::str::from_utf8(&buf[..n]) else { continue };
        let mut parts = txt.trim().split('|');
        if parts.next() != Some("PLCGUARD") {
            continue;
        }
        let rc = parts.next().unwrap_or("");
        let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_PORT);
        if rc.eq_ignore_ascii_case(&want) {
            let _ = out.send(format!("{}:{port}", peer.ip()));
        }
    }
}

/// Layer 3 discovery: fast parallel TCP unicast scan of the student's local subnet on `DEFAULT_PORT`.
/// Runs only if not yet accepted by any TA (so mDNS/UDP/manual hits skip scanning completely).
async fn subnet_scan(sh: Arc<Shared>, out: mpsc::UnboundedSender<String>) {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    // Give mDNS / UDP broadcast / manual address 2 seconds to connect first.
    tokio::time::sleep(Duration::from_secs(2)).await;
    while !sh.stopping.load(Ordering::SeqCst) {
        let already_ok = sh.ui.lock().unwrap_or_else(|e| e.into_inner()).accepted;
        if !already_ok {
            let nets = netwatch::local_ipv4_networks();
            let mut candidates = Vec::new();
            let mut seen = HashSet::new();
            // Prefer real Wi-Fi/LAN adapters first; fall back to all private IPv4 if none.
            let real: Vec<_> = nets.iter().filter(|(n, _, _)| !netwatch::is_virtual_iface(n)).cloned().collect();
            let chosen = if real.is_empty() { nets } else { real };
            for (_, ip, prefix) in chosen.into_iter().take(2) {
                for h in netwatch::subnet_hosts(ip, prefix) {
                    if seen.insert(h) {
                        candidates.push(h);
                    }
                }
            }
            let mut handles = Vec::new();
            for ip in candidates {
                if sh.stopping.load(Ordering::SeqCst) || sh.ui.lock().unwrap_or_else(|e| e.into_inner()).accepted {
                    break;
                }
                let Ok(permit) = sem.clone().acquire_owned().await else { break };
                let out2 = out.clone();
                let sh2 = sh.clone();
                handles.push(tokio::spawn(async move {
                    let _p = permit;
                    if sh2.stopping.load(Ordering::SeqCst) || sh2.ui.lock().unwrap_or_else(|e| e.into_inner()).accepted {
                        return;
                    }
                    if let Ok(Ok(_stream)) = timeout(Duration::from_millis(350), TcpStream::connect((ip, DEFAULT_PORT))).await {
                        let _ = out2.send(format!("{ip}:{DEFAULT_PORT}"));
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }
        for _ in 0..15 {
            if sh.stopping.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

async fn link_loop(sh: Arc<Shared>, addr: String) {
    loop {
        if sh.stopping.load(Ordering::SeqCst) {
            return;
        }
        let r = connect_once(&sh, &addr).await;
        let err = r.err().map(|e| e.to_string());
        {
            let mut t = sh.tas.lock().unwrap_or_else(|e| e.into_inner());
            let l = t.entry(addr.clone()).or_insert_with(|| TaLink { addr: addr.clone(), ..Default::default() });
            l.connected = false;
            l.error = err;
        }
        sh.refresh_links();
        sleep(Duration::from_secs(4)).await;
    }
}

fn bail<T>(m: &str) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
    Err(m.into())
}

async fn connect_once(sh: &Arc<Shared>, addr: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
    let _ = stream.set_nodelay(true);
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        sh.ta_ips.lock().unwrap_or_else(|e| e.into_inner()).insert(sa.ip());
    }
    let (mut rd, mut wr) = stream.into_split();

    let cn = Nonce16::random();
    write_frame(&mut wr, &Frame::StudentHello { client_nonce: cn }).await?;
    let f: Frame = timeout(Duration::from_secs(5), read_frame(&mut rd)).await??;
    let Frame::ServerHello { root, exam_id, ta_cert, ta_nonce, proof, ta_key } = f else { return bail("پاسخ نامعتبر") };

    if !room_matches(&sh.cfg.room_code, &root) {
        return bail("کد اتاق با این TA نمی‌خواند");
    }
    let name = match ta_cert {
        Some(c) => {
            if c.signer != root {
                return bail("گواهی TA معتبر نیست");
            }
            let cert: Cert = c.open(CTX_CERT)?;
            if cert.pubkey != ta_key || cert.exam_id != exam_id {
                return bail("گواهی TA معتبر نیست");
            }
            cert.name
        }
        None => {
            if ta_key != root {
                return bail("TA مرکزی معتبر نیست");
            }
            "مرکز".to_string()
        }
    };
    verify(&ta_key, CTX_SRV, &proof_bytes(&cn, &ta_nonce), &proof)?;
    // Pin the first valid root: a later TA with a different key is refused, even if its
    // (short, 40-bit) fingerprint were somehow forged to match the room code.
    {
        let mut r = sh.root.lock().unwrap_or_else(|e| e.into_inner());
        match *r {
            Some(p) if p != root => return bail("کلید این TA با TAهای قبلی فرق دارد"),
            _ => *r = Some(root),
        }
    }
    *sh.exam_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(exam_id);

    // Subscribe before taking the outbox snapshot so nothing is lost.
    let mut live = sh.tx.subscribe();
    let (ssid, bssid) = match (&sh.cfg.ssid_override, &sh.cfg.bssid_override) {
        (Some(s), Some(b)) => (s.clone(), b.clone()),
        (Some(s), None) => (s.clone(), None),
        (None, Some(b)) => (None, b.clone()),
        (None, None) if sh.cfg.light => (None, None),
        (None, None) => tokio::task::spawn_blocking(|| (netwatch::current_ssid(), netwatch::current_bssid()))
            .await
            .unwrap_or((None, None)),
    };
    if sh.stopping.load(Ordering::SeqCst) {
        return bail("بسته شد");
    }
    let hello = Envelope::build(
        &sh.key,
        &sh.sess,
        &sh.cfg.student_id,
        &sh.session,
        0,
        now_ms(),
        &StudentMsg::Hello {
            ta_nonce,
            host: std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default(),
            os: std::env::consts::OS.into(),
            app_ver: sh.cfg.app_ver.clone(),
            privileged: fw::is_admin(),
            ssid,
            bssid,
            hwid: sh.hwid.clone(),
        },
        true,
    );
    write_frame(&mut wr, &Frame::Env(hello)).await?;
    let backlog: Vec<Envelope> = sh.outbox.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
    let mut max_sent = 0u64;
    for e in backlog {
        max_sent = max_sent.max(e.seq);
        write_frame(&mut wr, &Frame::Env(e)).await?;
    }

    {
        let mut t = sh.tas.lock().unwrap_or_else(|e| e.into_inner());
        t.insert(addr.to_string(), TaLink { addr: addr.into(), name, connected: true, error: None });
    }
    sh.refresh_links();

    let (ftx, mut frx) = mpsc::channel::<Frame>(64);
    let reader = tokio::spawn(async move {
        while let Ok(f) = read_frame::<_, Frame>(&mut rd).await {
            if ftx.send(f).await.is_err() {
                break;
            }
        }
    });

    let result = loop {
        tokio::select! {
            _ = sh.stop_notify.notified() => break bail("بسته شد"),
            f = frx.recv() => match f {
                None => break bail("اتصال قطع شد"),
                Some(Frame::Auth(a)) => sh.handle_auth(a),
                Some(Frame::Ack { session, upto }) if session == sh.session => {
                    let mut o = sh.outbox.lock().unwrap_or_else(|e| e.into_inner());
                    while o.front().map_or(false, |e| e.seq <= upto) { o.pop_front(); }
                }
                Some(Frame::Err { msg }) => break bail(&msg),
                Some(_) => {}
            },
            e = live.recv() => match e {
                Ok(env) => {
                    if env.seq > max_sent || env.seq == 0 {
                        max_sent = max_sent.max(env.seq);
                        if write_frame(&mut wr, &Frame::Env(env)).await.is_err() { break bail("نوشتن ناموفق"); }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => break bail("بسته شد"),
            },
        }
    };
    reader.abort();
    result
}

// ------------------------------------------------------------ background

async fn heartbeat_loop(sh: Arc<Shared>) {
    loop {
        let every = sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(10, |s| s.heartbeat_s.max(1));
        sleep(Duration::from_secs(every as u64)).await;
        if sh.ui.lock().unwrap_or_else(|e| e.into_inner()).accepted {
            let n = sh.connected_count() as u32;
            sh.send(StudentMsg::Heartbeat { connections: n }, false);
        }
    }
}

async fn offline_watch(sh: Arc<Shared>) {
    loop {
        sleep(Duration::from_secs(1)).await;
        if !sh.ever_accepted.load(Ordering::SeqCst) {
            continue;
        }
        let grace = sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(120, |s| s.grace_s) as u64;
        let secs = if sh.connected_count() == 0 {
            let mut o = sh.offline_since.lock().unwrap_or_else(|e| e.into_inner());
            o.get_or_insert_with(Instant::now).elapsed().as_secs()
        } else {
            *sh.offline_since.lock().unwrap_or_else(|e| e.into_inner()) = None;
            0
        };
        sh.update_ui(|u| u.offline_secs = secs);
        let running = *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running;
        if running && secs > grace && !sh.offline_active.load(Ordering::SeqCst) && sh.ui.lock().unwrap_or_else(|e| e.into_inner()).overlay.is_none() {
            sh.set_overlay(Some("offline".into()));
            sh.send(StudentMsg::OverlayShown { reason: "offline".into() }, true);
        }
    }
}


fn raise(sh: &Arc<Shared>, process: &str, ip: &str, port: u16, pid: u32, detail: String, domain: String) {
    if sh.offline_active.load(Ordering::SeqCst) {
        sh.offline_log.lock().unwrap_or_else(|e| e.into_inner()).push(now_ms(), "event", &detail, false);
    }
    sh.send(StudentMsg::Violation { ip: ip.into(), port, process: process.into(), pid, detail: detail.clone(), domain }, true);
    sh.update_ui(|u| {
        u.violations += 1;
        u.last_violation = Some(detail);
        u.overlay = Some("site".into());
    });
    *sh.overlay_since.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

/// A VPN / proxy / tunnel hides every destination. While one is active the student is told to
/// close it (see `UiState::vpn`); during the exam its appearance – or its re-appearance after
/// having been closed – is reported to the TAs as a violation.
async fn vpn_loop(sh: Arc<Shared>) {
    let mut reported: HashMap<String, Instant> = HashMap::new();
    let mut prev: HashSet<String> = HashSet::new();
    let mut had_vpn = false;
    let mut cleared_since = false;
    let mut last_gen = sh.recheck_gen.load(Ordering::SeqCst);
    loop {
        tokio::select! {
            _ = sleep(Duration::from_secs(4)) => {}
            _ = sh.recheck_notify.notified() => {}
        }
        let live = sh.ever_accepted.load(Ordering::SeqCst) && !sh.final_sent.load(Ordering::SeqCst);
        if !live {
            continue;
        }
        let g = sh.recheck_gen.load(Ordering::SeqCst);
        if g != last_gen {
            last_gen = g;
            prev.clear();
            reported.clear();
        }
        let list: Vec<String> =
            sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.vpn_procs.iter().map(|p| p.to_lowercase()).collect()).unwrap_or_else(|| default_vpn());
        let raw = tokio::task::spawn_blocking(move || vpn::detect(&list)).await.unwrap_or_default();
        let found = devices::filter_exempt(raw, &sh.exempt_set("vpn"));
        let now: HashSet<String> = found.iter().cloned().collect();
        if now != prev {
            let f = found.clone();
            sh.update_ui(|u| u.vpn = f);
        }
        if now.is_empty() {
            if had_vpn {
                cleared_since = true;
            }
            reported.clear();
            prev = now;
            continue;
        }
        had_vpn = true;
        if *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running {
            let mut reraised = false;
            for detail in &found {
                let newly = !prev.contains(detail);
                let due = reported.get(detail).map_or(true, |t| t.elapsed() > Duration::from_secs(60));
                if newly || due {
                    reported.insert(detail.clone(), Instant::now());
                    let text = if cleared_since && newly { format!("VPN/پروکسی دوباره روشن شد: {detail}") } else { detail.clone() };
                    raise(&sh, "vpn", "-", 0, 0, text, String::new());
                    reraised = true;
                }
            }
            if reraised {
                cleared_since = false;
            }
        }
        prev = now;
    }
}

/// Running AI assistants / coding agents (Claude Code, Cursor, Antigravity, Ollama …).
/// Shown to the student as "close it"; during the exam they are reported to the TAs.
async fn ai_loop(sh: Arc<Shared>) {
    let mut reported: HashMap<String, Instant> = HashMap::new();
    let mut prev: HashSet<String> = HashSet::new();
    let mut last_gen = sh.recheck_gen.load(Ordering::SeqCst);
    loop {
        tokio::select! {
            _ = sleep(Duration::from_secs(4)) => {}
            _ = sh.recheck_notify.notified() => {}
        }
        if !sh.ever_accepted.load(Ordering::SeqCst) || sh.final_sent.load(Ordering::SeqCst) {
            continue;
        }
        let g = sh.recheck_gen.load(Ordering::SeqCst);
        if g != last_gen {
            last_gen = g;
            prev.clear();
            reported.clear();
        }
        let list: Vec<String> = sh
            .spec
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.ai_procs.iter().map(|p| p.to_lowercase()).collect())
            .unwrap_or_else(default_ai_procs);
        let raw = tokio::task::spawn_blocking(move || vpn::detect_ai(&list)).await.unwrap_or_default();
        let found = devices::filter_exempt(raw, &sh.exempt_set("ai"));
        let now: HashSet<String> = found.iter().cloned().collect();
        if now != prev {
            let f = found.clone();
            sh.update_ui(|u| u.ai = f);
        }
        if now.is_empty() {
            reported.clear();
        } else if *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running {
            for detail in &found {
                let newly = !prev.contains(detail);
                if newly || reported.get(detail).map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                    reported.insert(detail.clone(), Instant::now());
                    raise(&sh, "ai", "-", 0, 0, detail.clone(), String::new());
                }
            }
        }
        prev = now;
    }
}

/// Monitors Bluetooth (must be OFF), USB flash drives, phone USB cables (MTP/PTP/ADB),
/// and local transfer apps.
/// - USB flash drives & phone cables are automatically blocked in the background without any manual button,
///   while their warning & violation remain active until the student physically unplugs them.
/// - Bluetooth is automatically turned OFF during Running exam (and also has a manual button).
async fn device_loop(sh: Arc<Shared>) {
    let mut reported: HashMap<String, Instant> = HashMap::new();
    let mut prev: HashSet<String> = HashSet::new();
    let mut last_gen = sh.recheck_gen.load(Ordering::SeqCst);
    loop {
        tokio::select! {
            _ = sleep(Duration::from_secs(4)) => {}
            _ = sh.recheck_notify.notified() => {}
        }
        if !sh.ever_accepted.load(Ordering::SeqCst) || sh.final_sent.load(Ordering::SeqCst) {
            continue;
        }
        let g = sh.recheck_gen.load(Ordering::SeqCst);
        if g != last_gen {
            last_gen = g;
            prev.clear();
            reported.clear();
        }
        let ex_dev = sh.exempt_set("device");
        let phase = sh.phase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let running = phase == Phase::Running;
        let pending = phase == Phase::Pending;
        let ex_for_block = ex_dev.clone();
        let raw = tokio::task::spawn_blocking(move || {
            let detected = devices::detect_devices();
            if running && !detected.is_empty() {
                // Actively block Bluetooth + USB storage + phone MTP/ADB + transfer apps during exam
                let _ = devices::enforce_lockdown(&ex_for_block);
            } else if pending && detected.iter().any(|d| !devices::is_bluetooth_label(d)) {
                // In waiting room too, auto-block USB/phone data transfer silently without a manual button
                let _ = devices::enforce_usb_phone_lockdown(&ex_for_block);
            }
            detected
        })
        .await
        .unwrap_or_default();
        let found = devices::filter_exempt(raw, &ex_dev);
        let now: HashSet<String> = found.iter().cloned().collect();
        if now != prev {
            let f = found.clone();
            sh.update_ui(|u| u.devices = f);
        }
        if now.is_empty() {
            reported.clear();
        } else if running {
            for detail in &found {
                let newly = !prev.contains(detail);
                if newly || reported.get(detail).map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                    reported.insert(detail.clone(), Instant::now());
                    raise(&sh, "device", "-", 0, 0, detail.clone(), String::new());
                }
            }
        }
        prev = now;
    }
}
