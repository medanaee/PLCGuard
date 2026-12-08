//! Exam creation / settings, the saved list of allowed sites, offline mode, and per-student details.

use super::*;
use plcguard_core::crypto::student_key;
use plcguard_student_engine::offline;

fn lib_now() -> i64 {
    now_ms().max(2) // never collide with the factory-default timestamp (1)
}

impl TaEngine {
    /// Central only: generates the exam root key and returns the room code.
    pub fn create_exam(&self, name: &str, ta_name: &str, allowlist: Vec<String>, room_prefix: &str) -> R<String> {
        if self.inn.exam().is_some() {
            return Err("آزمون قبلاً تنظیم شده است".into());
        }
        let allowlist = Lists { allowlist, ..Default::default() }.cleaned().allowlist;
        if allowlist.is_empty() {
            return Err("حداقل یک سایت مجاز لازم است".into());
        }
        let root = Identity::generate_with_room_prefix(room_prefix).map_err(|e| e.to_string())?;
        let ex = Exam {
            exam_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            root: root.pubkey(),
            room: room_code(&root.pubkey()),
            signer: Signer::Root(root),
            is_central: true,
            ta_id: "central".into(),
            ta_name: if ta_name.is_empty() { "مرکز".into() } else { ta_name.into() },
        };
        self.inn.persist_exam(&ex);
        *self.inn.exam.lock().unwrap_or_else(|e| e.into_inner()) = Some(ex.clone());
        let b = Lists::builtin();
        let dp = self.default_params();
        let spec = ExamSpec {
            exam_id: ex.exam_id.clone(),
            name: name.into(),
            allowlist,
            ignore_procs: vec![],
            heartbeat_s: dp.heartbeat_s,
            silence_warn_s: dp.silence_warn_s,
            grace_s: dp.grace_s,
            browser_procs: b.browsers,
            blocked_domains: vec![],
            vpn_procs: b.vpn,
            infra_domains: vec![],
            ai_procs: b.ai,
            vm_procs: default_vm_procs(),
            presence_tolerance_s: dp.presence_tolerance_s,
            required_ssid: plcguard_student_engine::netwatch::current_ssid(),
            required_bssid: None,
            version: 1,
        };
        self.publish(&ex, TaPayload::Spec(spec));
        self.publish(&ex, TaPayload::State { version: 1, phase: Phase::Pending, start_ms: None, end_ms: None, paused_ms: 0, pause_start_ms: None, paused_intervals: vec![] });
        self.publish(
            &ex,
            TaPayload::Repo {
                version: 1,
                files_visible: false,
                uploads_open: false,
                max_upload_mb: dp.max_upload_mb,
                files: vec![],
            },
        );
        let room = ex.room.clone();
        self.inn.activate(ex);
        Ok(room)
    }

    /// Central only: the allowed sites and the outage tolerance, for everyone.
    pub fn update_spec(&self, allowlist: Vec<String>, grace_s: u32, tolerance_s: u32, warn_s: u32) -> R<()> {
        let ex = self.central()?;
        let allowlist = Lists { allowlist, ..Default::default() }.cleaned().allowlist;
        if allowlist.is_empty() {
            return Err("حداقل یک سایت مجاز لازم است".into());
        }
        let mut s = self.inn.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(s, _)| s.clone()).ok_or("spec")?;
        s.allowlist = allowlist;
        s.silence_warn_s = warn_s.clamp(5, 600);
        s.grace_s = grace_s.max(s.silence_warn_s + 5);
        s.presence_tolerance_s = tolerance_s.min(600);
        s.version += 1;
        self.publish(&ex, TaPayload::Spec(s));
        Ok(())
    }

    /// Central only: set (or clear) the required Wi-Fi SSID (e.g. "UT-WiFi") that all students must share.
    pub fn set_required_ssid(&self, ssid: Option<String>) -> R<Option<String>> {
        let ex = self.central()?;
        let clean = ssid.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let mut s = self.inn.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(s, _)| s.clone()).ok_or("spec")?;
        s.required_ssid = clean.clone();
        s.version += 1;
        self.publish(&ex, TaPayload::Spec(s));
        Ok(clean)
    }

    /// Central only: re-detect the central TA's current Wi-Fi SSID and enforce it for all students.
    pub fn refresh_required_ssid(&self) -> R<Option<String>> {
        let detected = plcguard_student_engine::netwatch::current_ssid()
            .ok_or("وای‌فای فعال روی سیستم TA مرکزی شناسایی نشد")?;
        self.set_required_ssid(Some(detected))
    }

    /// Central only: set (or clear) an optional strict Wi-Fi Access Point BSSID lock.
    pub fn set_required_bssid(&self, bssid: Option<String>) -> R<Option<String>> {
        let ex = self.central()?;
        let norm = match bssid {
            Some(ref raw) if !raw.trim().is_empty() => {
                Some(plcguard_student_engine::netwatch::normalize_bssid(raw).ok_or("فرمت BSSID نامعتبر است (مثال: aa:bb:cc:dd:ee:ff)")?)
            }
            _ => None,
        };
        let mut s = self.inn.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(s, _)| s.clone()).ok_or("spec")?;
        s.required_bssid = norm.clone();
        s.version += 1;
        self.publish(&ex, TaPayload::Spec(s));
        Ok(norm)
    }

    /// Central only: re-detect the central TA's current Wi-Fi Access Point BSSID and enforce it for all students.
    pub fn refresh_required_bssid(&self) -> R<Option<String>> {
        let detected = plcguard_student_engine::netwatch::current_bssid()
            .ok_or("وای‌فای فعال روی سیستم TA مرکزی شناسایی نشد")?;
        self.set_required_bssid(Some(detected))
    }

    // ---- saved default list of allowed sites (survives exams; merged between TAs)

    pub fn default_allowlist(&self) -> Vec<String> {
        let st = self.inn.store.lock().unwrap_or_else(|e| e.into_inner());
        st.lib_seed(&Lists::builtin());
        st.lib_lists().allowlist
    }

    /// Saved default timing & upload limits for new exams (survives `reset_exam`).
    pub fn default_params(&self) -> DefaultParams {
        let st = self.inn.store.lock().unwrap_or_else(|e| e.into_inner());
        st.pref_get("default_params")
            .and_then(|s| serde_json::from_str::<DefaultParams>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_default_params(&self, p: DefaultParams) -> DefaultParams {
        let warn = p.silence_warn_s.clamp(5, 600);
        let clean = DefaultParams {
            heartbeat_s: p.heartbeat_s.clamp(1, 60),
            silence_warn_s: warn,
            grace_s: p.grace_s.max(warn + 5).min(1200),
            presence_tolerance_s: p.presence_tolerance_s.min(600),
            max_upload_mb: p.max_upload_mb.clamp(1, 500),
        };
        if let Ok(json) = serde_json::to_string(&clean) {
            self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).pref_set("default_params", &json);
        }
        clean
    }

    /// Saved named student roster presets (global, survives `reset_exam`).
    pub fn saved_rosters(&self) -> Vec<SavedRoster> {
        let st = self.inn.store.lock().unwrap_or_else(|e| e.into_inner());
        st.pref_get("saved_rosters")
            .and_then(|s| serde_json::from_str::<Vec<SavedRoster>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_roster_preset(&self, id: Option<String>, name: String, text: String) -> R<Vec<SavedRoster>> {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err("نام لیست نمی‌تواند خالی باشد".into());
        }
        let mut seen = std::collections::HashSet::new();
        let mut clean_lines = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (sid, sname) = match line.find(|c: char| c == ',' || c == '\t' || c == ' ' || c == ';') {
                Some(i) => (line[..i].trim(), line[i + 1..].trim()),
                None => (line, ""),
            };
            if !valid_student_id(sid) {
                return Err(format!("خط {}: شماره دانشجویی نامعتبر ({sid})", n + 1));
            }
            if seen.insert(sid.to_string()) {
                if sname.is_empty() {
                    clean_lines.push(sid.to_string());
                } else {
                    clean_lines.push(format!("{sid},{sname}"));
                }
            }
        }
        if clean_lines.is_empty() {
            return Err("حداقل یک دانشجو وارد کنید".into());
        }
        let clean_text = clean_lines.join("\n");
        let count = clean_lines.len();
        let mut list = self.saved_rosters();
        if let Some(edit_id) = id.filter(|s| !s.trim().is_empty()) {
            if let Some(item) = list.iter_mut().find(|r| r.id == edit_id) {
                item.name = name;
                item.text = clean_text;
                item.count = count;
            } else {
                list.push(SavedRoster { id: edit_id, name, text: clean_text, count });
            }
        } else {
            let new_id = plcguard_core::crypto::Nonce12::random().to_hex();
            list.push(SavedRoster { id: new_id, name, text: clean_text, count });
        }
        if let Ok(json) = serde_json::to_string(&list) {
            self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).pref_set("saved_rosters", &json);
        }
        Ok(list)
    }

    pub fn delete_roster_preset(&self, id: String) -> Vec<SavedRoster> {
        let mut list = self.saved_rosters();
        list.retain(|r| r.id != id);
        if let Ok(json) = serde_json::to_string(&list) {
            self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).pref_set("saved_rosters", &json);
        }
        list
    }

    /// Saves `list` as the default allowed sites: additions and removals are shared with the other TAs.
    /// Returns how many entries changed.
    pub fn save_default_allowlist(&self, list: Vec<String>) -> usize {
        let want = Lists { allowlist: list, ..Default::default() }.cleaned().allowlist;
        let now = lib_now();
        let mut changed = vec![];
        {
            let st = self.inn.store.lock().unwrap_or_else(|e| e.into_inner());
            st.lib_seed(&Lists::builtin());
            let have = st.lib_lists().allowlist;
            for v in want.iter().filter(|v| !have.contains(v)) {
                changed.push(LibEntry { list: "allowlist".into(), value: v.clone(), present: true, ts: now });
            }
            for v in have.iter().filter(|v| !want.contains(v)) {
                changed.push(LibEntry { list: "allowlist".into(), value: v.clone(), present: false, ts: now });
            }
            for e in &changed {
                st.lib_apply(e);
            }
        }
        let n = changed.len();
        if n > 0 {
            let _ = self.inn.lib_tx.send(changed);
        }
        n
    }

    // ---- offline mode

    /// Any TA: sends a notification and/or toggles blue border or mellow sound on one student's screen.
    pub fn signal_student(&self, student: &str, notify: Option<String>, blue_border: Option<bool>, sound: Option<bool>) -> R<()> {
        self.signal_student_full(student, notify, None, blue_border, sound)
    }

    /// Any TA: sends a notification (optionally with an attached image data URL) and/or toggles blue border or sound.
    pub fn signal_student_full(
        &self,
        student: &str,
        notify: Option<String>,
        image: Option<String>,
        blue_border: Option<bool>,
        sound: Option<bool>,
    ) -> R<()> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let clean_img = image
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("data:image/") && s.len() <= 2 * 1024 * 1024);
        let p = TaPayload::Signal {
            cmd_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            student_id: student.into(),
            notify: notify.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            image: clean_img,
            blue_border,
            sound,
            ts_ms: now_ms(),
        };
        self.publish(&ex, p);
        Ok(())
    }

    /// Any TA: lets one student take the exam offline (or withdraws it).
    pub fn grant_offline(&self, student: &str, allow: bool) -> R<()> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let p = TaPayload::OfflineGrant {
            cmd_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            student_id: student.into(),
            allow,
            ts_ms: now_ms(),
        };
        self.publish(&ex, p);
        Ok(())
    }

    /// Any TA: grants or revokes a narrow per-student, per-item exemption for THIS exam only.
    /// When `allow == true`, also clears any active red overlay on that student.
    pub fn set_exemption(&self, student: &str, category: &str, item: &str, allow: bool) -> R<()> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let p = TaPayload::Exemption {
            cmd_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            student_id: student.into(),
            category: category.into(),
            item: item.into(),
            allow,
            ts_ms: now_ms(),
        };
        self.publish(&ex, p);
        if allow {
            let _ = self.clear_overlay(Some(student.into()));
        }
        Ok(())
    }

    /// Any TA: dismisses a student's false-positive report without granting an exemption,
    /// notifying the student so their UI shows "رد شد" and unlocks re-reporting after a short cooldown.
    pub fn dismiss_fp_report(&self, student: &str, category: &str, item: &str) -> R<()> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let p = TaPayload::FpDismiss {
            cmd_id: plcguard_core::crypto::Nonce12::random().to_hex(),
            student_id: student.into(),
            category: category.into(),
            item: item.into(),
            ts_ms: now_ms(),
        };
        self.publish(&ex, p);
        Ok(())
    }

    /// Decrypts the student's latest offline log and returns it as CSV (with the result of the chain check).
    pub fn offline_log_csv(&self, student: &str) -> R<String> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let evs = self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).student_events(student);
        let rec = evs.iter().rev().find(|e| e.kind == "offline_log").ok_or("لاگ آفلاینی از این دانشجو نرسیده است")?;
        let hex = rec.data.get("blob").and_then(|v| v.as_str()).ok_or("لاگ خراب است")?;
        let blob = data_encoding::HEXLOWER.decode(hex.as_bytes()).map_err(|e| e.to_string())?;
        let key = student_key(&ex.room, student);
        let log = offline::open_log(&key, &blob).ok_or("رمزگشایی ناموفق (کلید یا فایل نامعتبر)")?;
        let ok = offline::verify_chain(&log.entries);
        let mut out = String::from("\u{feff}");
        out.push_str(&format!("student,{},session,{},started,{},ended,{},chain_ok,{}\n", log.student_id, log.session, log.started_ms, log.ended_ms, ok));
        out.push_str("time_ms,kind,network_on,detail\n");
        for e in &log.entries {
            out.push_str(&format!("{},{},{},\"{}\"\n", e.ts_ms, e.kind, e.online, e.detail.replace('"', "\"\"")));
        }
        Ok(out)
    }

    /// Everything the student page needs.
    pub fn student_detail(&self, student: &str) -> StudentDetail {
        let evs = self.inn.store.lock().unwrap_or_else(|e| e.into_inner()).student_events(student);
        let now = now_ms();
        let (start_ms, end_ms, total_paused_ms, mut paused_iv) = {
            let s = self.inn.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut iv = s.paused_intervals.clone();
            let tp = s.paused_ms + if s.phase == Phase::Paused { s.pause_start_ms.map_or(0, |p| (now - p).max(0)) } else { 0 };
            if s.phase == Phase::Paused {
                if let Some(p) = s.pause_start_ms {
                    iv.push((p, now.max(p)));
                }
            }
            (s.start_ms, s.end_ms, tp, iv)
        };
        let tol_ms = self.inn.presence_tol_ms();
        let from = start_ms.unwrap_or(now);
        let to = end_ms.unwrap_or(now);
        paused_iv.retain_mut(|(s, e)| {
            *s = (*s).max(from);
            *e = (*e).min(to);
            *e > *s
        });

        // presence = union of the stretches reported by all TAs (+ the one in progress)
        let mut iv: Vec<(i64, i64)> = evs
            .iter()
            .filter(|e| e.kind == "presence")
            .filter_map(|e| Some((e.data.get("s")?.as_i64()?, e.data.get("e")?.as_i64()?)))
            .collect();
        let (granted, requested, fw, selftest, blue_border, sound) = {
            let g = self.inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match g.get(student) {
                Some(rt) => {
                    if rt.chunk_start_ms > 0 {
                        iv.push((rt.chunk_start_ms, rt.last_seen_ms.max(rt.chunk_start_ms)));
                    }
                    (rt.offline_granted, rt.offline_requested, rt.firewall, rt.selftest, rt.blue_border, rt.sound)
                }
                None => (false, false, None, None, false, false),
            }
        };
        iv.sort();
        let mut present: Vec<(i64, i64)> = vec![];
        for (s, e) in iv {
            let s = s.max(from);
            let e = e.min(to).max(s);
            match present.last_mut() {
                Some(last) if s - last.1 <= tol_ms => last.1 = last.1.max(e),
                _ => present.push((s, e)),
            }
        }
        let present_ms: i64 = present.iter().map(|(s, e)| e - s).sum();
        let total_ms = (to - from - total_paused_ms).max(1);

        let events = evs
            .iter()
            .filter(|e| {
                matches!(
                    e.kind.as_str(),
                    "violation" | "overlay" | "app_closing" | "gap_long" | "gap_short" | "hello" | "final_log" | "firewall" | "offline_request" | "offline_log" | "netchange"
                )
            })
            .map(|e| EventView {
                ts_ms: e.ts_ms,
                kind: e.kind.clone(),
                process: e.data.get("process").and_then(|v| v.as_str()).unwrap_or("").into(),
                detail: e.data.get("detail").and_then(|v| v.as_str()).or_else(|| e.data.get("reason").and_then(|v| v.as_str())).unwrap_or("").into(),
                ms: e.data.get("ms").and_then(|v| v.as_i64()).unwrap_or(0),
                ok: e.data.get("active").and_then(|v| v.as_bool()).or_else(|| e.data.get("passed").and_then(|v| v.as_bool())),
            })
            .collect();
        let name = self
            .inn
            .roster
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .iter()
            .find(|r| r.id == student)
            .map(|r| r.name.clone())
            .unwrap_or_default();
        StudentDetail {
            id: student.into(),
            name,
            from_ms: from,
            to_ms: to,
            running: end_ms.is_none() && start_ms.is_some(),
            present,
            paused: paused_iv,
            present_pct: (present_ms as f64 / total_ms as f64 * 100.0).round().min(100.0),
            tolerance_s: (tol_ms / 1000) as u32,
            events,
            selftest: match selftest { Some(true) => "ok", Some(false) => "failed", None => "unknown" }.into(),
            offline_granted: granted,
            offline_requested: requested,
            has_offline_log: evs.iter().any(|e| e.kind == "offline_log"),
            blue_border,
            sound,
            firewall: match fw {
                Some(true) => "on",
                Some(false) => "off",
                None => "unknown",
            }
            .into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct SavedRoster {
    pub id: String,
    pub name: String,
    pub text: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct DefaultParams {
    pub heartbeat_s: u32,
    pub silence_warn_s: u32,
    pub grace_s: u32,
    pub presence_tolerance_s: u32,
    pub max_upload_mb: u32,
}

impl Default for DefaultParams {
    fn default() -> Self {
        DefaultParams {
            heartbeat_s: 3,
            silence_warn_s: 10,
            grace_s: 15,
            presence_tolerance_s: default_presence_tolerance(),
            max_upload_mb: crate::files::DEFAULT_MAX_UPLOAD_MB,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct EventView {
    pub ts_ms: i64,
    pub kind: String,
    pub process: String,
    pub detail: String,
    pub ms: i64,
    /// firewall events: switched on (true) / off (false); self-test: passed or not
    pub ok: Option<bool>,
}

#[derive(Clone, Serialize)]
pub struct StudentDetail {
    pub id: String,
    pub name: String,
    pub from_ms: i64,
    pub to_ms: i64,
    pub running: bool,
    /// Stretches (start, end) during which the student was present.
    pub present: Vec<(i64, i64)>,
    /// Stretches (start, end) during which the exam was paused (not counted as absence).
    pub paused: Vec<(i64, i64)>,
    pub present_pct: f64,
    pub tolerance_s: u32,
    pub events: Vec<EventView>,
    pub offline_granted: bool,
    pub offline_requested: bool,
    pub has_offline_log: bool,
    pub blue_border: bool,
    pub sound: bool,
    pub firewall: String,
    pub selftest: String,
}
