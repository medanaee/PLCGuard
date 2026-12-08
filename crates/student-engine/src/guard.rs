//! The active parts of the student app: switching the system firewall on and keeping it right,
//! catching browsers that get around it, virtual machines, and the offline mode.

use super::*;
use crate::fw::{Net, Rules};

fn net_contains(n: &Net, ip: &IpAddr) -> bool {
    fn bits(ip: &IpAddr) -> u128 {
        match ip {
            IpAddr::V4(v) => u32::from(*v) as u128,
            IpAddr::V6(v) => u128::from(*v),
        }
    }
    if n.ip.is_ipv4() != ip.is_ipv4() {
        return false;
    }
    let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let shift = width - n.prefix as u32;
    shift >= 128 || (bits(&n.ip) >> shift) == (bits(ip) >> shift)
}

/// What the firewall must let through right now.
async fn build_rules(sh: &Arc<Shared>) -> Result<Rules, String> {
    let allow: Vec<String> = sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.allowlist.clone()).unwrap_or_default();
    if allow.is_empty() {
        return Err("هنوز لیست سایت‌های مجاز از TA نرسیده است".into());
    }
    let mut nets: Vec<Net> = vec![];
    let mut domains: Vec<String> = vec![];
    for a in &allow {
        match Net::parse(a) {
            Some(n) => nets.push(n),
            None => domains.push(a.clone()),
        }
    }
    let d2 = domains.clone();
    // resolving can take a while: keep it off the async threads
    let found = tokio::task::spawn_blocking(move || monitor::resolve(&d2)).await.unwrap_or_default();
    let ips = {
        let mut al = sh.allowed.lock().unwrap_or_else(|e| e.into_inner());
        al.retain_domains(&domains);
        al.merge(found); // remembers addresses for a while, CDNs rotate them
        al.snapshot()
    };
    nets.extend(ips.into_iter().map(Net::host));
    // the TAs
    for ip in sh.ta_ips.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        nets.push(Net::host(*ip));
    }
    nets.sort_by_key(|n| (n.ip.is_ipv6(), n.ip, n.prefix));
    nets.dedup();
    let dns = tokio::task::spawn_blocking(fw::system_dns).await.unwrap_or_default();
    Ok(Rules { allow: nets, dns })
}

async fn enable_fw_inner(sh: &Arc<Shared>) -> Result<(), String> {
    if !fw::is_admin() {
        let e = "برنامه باید با دسترسی مدیر (Administrator/root) اجرا شود".to_string();
        sh.update_ui(|u| {
            u.firewall = "error".into();
            u.firewall_error = Some(e.clone());
        });
        return Err(e);
    }
    if sh.fw_wanted.load(Ordering::SeqCst) && sh.fw.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        return Ok(());
    }
    let rules = build_rules(sh).await.inspect_err(|e| {
        let e = e.clone();
        sh.update_ui(|u| {
            u.firewall = "error".into();
            u.firewall_error = Some(e);
        })
    })?;
    let r2 = rules.clone();
    let res = tokio::task::spawn_blocking(move || fw::Firewall::enable(&r2)).await.map_err(|e| e.to_string())?;
    match res {
        Ok(f) => {
            *sh.fw.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
            *sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()) = rules;
            *sh.fw_since.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            sh.fw_wanted.store(true, Ordering::SeqCst);
            sh.update_ui(|u| {
                u.firewall = "on".into();
                u.firewall_error = None;
            });
            sh.send(StudentMsg::Firewall { active: true, detail: "فایروال فعال شد".into() }, true);
            tokio::spawn(selftest(sh.clone()));
            Ok(())
        }
        Err(e) => {
            sh.update_ui(|u| {
                u.firewall = "error".into();
                u.firewall_error = Some(e.clone());
            });
            Err(e)
        }
    }
}

impl StudentEngine {
    /// Needs administrator / root. Everything is blocked except the TAs and the allowed sites.
    pub async fn enable_firewall(&self) -> Result<(), String> {
        enable_fw_inner(&self.sh).await
    }

    // ---------------------------------------------------------------- offline mode

    /// "My firewall does not work – let me take the exam offline."
    pub fn request_offline(&self, reason: &str) {
        self.sh.send(StudentMsg::OfflineRequest { reason: reason.into() }, true);
        self.sh.update_ui(|u| u.offline_requested = true);
    }

    /// Only after a TA has approved. The firewall is released – the network has to be off instead.
    pub fn start_offline(&self) -> Result<(), String> {
        let sh = self.sh.clone();
        if !sh.ui.lock().unwrap_or_else(|e| e.into_inner()).offline_allowed {
            return Err("TA هنوز حالت آفلاین را تأیید نکرده است".into());
        }
        if sh.offline_active.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        sh.fw_wanted.store(false, Ordering::SeqCst);
        *sh.fw.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let now = now_ms();
        *sh.offline_started.lock().unwrap_or_else(|e| e.into_inner()) = now;
        sh.offline_log.lock().unwrap_or_else(|e| e.into_inner()).push(now, "start", "", false);
        sh.update_ui(|u| {
            u.offline_active = true;
            u.firewall = "off".into();
        });
        let h = tokio::spawn(offline_loop(sh));
        self.tasks.lock().unwrap_or_else(|e| e.into_inner()).push(h);
        Ok(())
    }

    /// End of the exam (offline): seals and saves the log; it is sent as soon as the machine is online.
    pub fn finish_offline(&self) -> Result<String, String> {
        let sh = self.sh.clone();
        if !sh.offline_active.swap(false, Ordering::SeqCst) {
            return Err("حالت آفلاین فعال نیست".into());
        }
        let now = now_ms();
        let (entries, started) = {
            let mut l = sh.offline_log.lock().unwrap_or_else(|e| e.into_inner());
            l.push(now, "end", "", false);
            (l.entries.clone(), *sh.offline_started.lock().unwrap_or_else(|e| e.into_inner()))
        };
        let n = entries.len() as u32;
        let file = offline::LogFile { student_id: sh.cfg.student_id.clone(), session: sh.session.clone(), started_ms: started, ended_ms: now, entries };
        let blob = offline::seal_log(&sh.key, &file);
        let _ = std::fs::create_dir_all(&sh.cfg.data_dir);
        let path = sh.cfg.data_dir.join(format!("offline-{}-{}.plclog", sh.cfg.student_id, now));
        std::fs::write(&path, &blob).map_err(|e| format!("ذخیره‌ی لاگ ممکن نشد: {e}"))?;
        let p = path.to_string_lossy().into_owned();
        sh.update_ui(|u| {
            u.offline_active = false;
            u.offline_log_path = Some(p.clone());
        });
        // queued: goes out the moment a TA connection exists again
        sh.send(StudentMsg::OfflineLog { blob: HexBytes(blob), entries: n }, true);
        let _ = std::fs::write(path.with_extension("sent"), b"");
        Ok(p)
    }
}

async fn offline_loop(sh: Arc<Shared>) {
    let mut last: Vec<String> = vec![];
    while sh.offline_active.load(Ordering::SeqCst) {
        let found = tokio::task::spawn_blocking(offline::network_on).await.unwrap_or_default();
        {
            let mut l = sh.offline_log.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_ms();
            if found != last {
                l.push(now, "event", &found.join("؛ "), !found.is_empty());
            }
            l.push(now, "check", "", !found.is_empty());
        }
        last = found.clone();
        sh.update_ui(|u| u.offline_checks = found);
        sleep(Duration::from_secs(8)).await;
    }
}

/// Logs saved earlier (an earlier run of the app) that never reached the TAs.
pub async fn resend_pending_logs(sh: Arc<Shared>) {
    loop {
        sleep(Duration::from_secs(3)).await;
        if !sh.ever_accepted.load(Ordering::SeqCst) || sh.connected_count() == 0 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&sh.cfg.data_dir) else { return };
        let prefix = format!("offline-{}-", sh.cfg.student_id);
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            if name.starts_with(&prefix) && name.ends_with(".plclog") && !p.with_extension("sent").exists() {
                if let Ok(blob) = std::fs::read(&p) {
                    sh.send(StudentMsg::OfflineLog { blob: HexBytes(blob), entries: 0 }, true);
                    let _ = std::fs::write(p.with_extension("sent"), b"");
                }
            }
        }
        return;
    }
}

// ----------------------------------------------------------------------- loops

/// Keeps the firewall right: refreshes the addresses of the allowed sites, notices if the rules were
/// removed and puts them back.
pub async fn fw_loop(sh: Arc<Shared>) {
    let mut reported_off = false;
    loop {
        tokio::select! {
            _ = sleep(Duration::from_secs(10)) => {}
            _ = sh.spec_notify.notified() => {}
        }
        if sh.stopping.load(Ordering::SeqCst) {
            return;
        }
        let phase = sh.phase.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let accepted = sh.ever_accepted.load(Ordering::SeqCst);
        let offline = sh.offline_active.load(Ordering::SeqCst);
        let finished = sh.final_sent.load(Ordering::SeqCst);
        let ui_on = sh.ui.lock().unwrap_or_else(|e| e.into_inner()).firewall == "on";

        // Automatically enable the firewall whenever the exam is running and this student is in the room.
        if phase == Phase::Running && accepted && !offline && !finished && !sh.fw_wanted.load(Ordering::SeqCst) && !ui_on {
            sh.fw_auto_reenable.store(false, Ordering::SeqCst);
            let _ = enable_fw_inner(&sh).await;
            continue;
        }
        if sh.fw_auto_reenable.swap(false, Ordering::SeqCst) && phase == Phase::Running && !offline && !finished {
            let _ = enable_fw_inner(&sh).await;
            continue;
        }
        if !sh.fw_wanted.load(Ordering::SeqCst) {
            reported_off = false;
            continue;
        }
        let present = {
            let mut ok = sh.fw.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(false, |f| f.active());
            if !ok {
                // Re-check once after a brief pause to avoid false transient red flashes.
                sleep(Duration::from_millis(350)).await;
                ok = sh.fw.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(false, |f| f.active());
            }
            ok
        };
        if !present {
            // someone removed our rules (or the engine broke): say so and try to restore
            if !reported_off {
                reported_off = true;
                sh.send(StudentMsg::Firewall { active: false, detail: "قوانین فایروال حذف شد".into() }, true);
                if *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running {
                    firewall_overlay(&sh, "قوانین فایروال حذف شد");
                }
                sh.update_ui(|u| u.firewall = "error".into());
            }
            *sh.fw.lock().unwrap_or_else(|e| e.into_inner()) = None;
            if let Ok(rules) = build_rules(&sh).await {
                let r2 = rules.clone();
                if let Ok(Ok(f)) = tokio::task::spawn_blocking(move || fw::Firewall::enable(&r2)).await {
                    *sh.fw.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
                    *sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()) = rules;
                    *sh.fw_since.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                    reported_off = false;
                    sh.update_ui(|u| u.firewall = "on".into());
                    sh.send(StudentMsg::Firewall { active: true, detail: "فایروال دوباره برقرار شد".into() }, true);
                }
            }
            continue;
        }
        if let Ok(rules) = build_rules(&sh).await {
            let changed = *sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()) != rules;
            if changed {
                let ok = sh.fw.lock().unwrap_or_else(|e| e.into_inner()).as_mut().map_or(false, |f| f.update(&rules).is_ok());
                if ok {
                    *sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()) = rules;
                }
            }
        }
    }
}

/// With the firewall on, a browser that nevertheless holds a *new* connection to somewhere that is not
/// allowed has found another way out.
pub async fn bypass_loop(sh: Arc<Shared>) {
    let scanner = Arc::new(Mutex::new(monitor::Scanner::new()));
    let mut baseline: HashSet<(u32, IpAddr, u16)> = HashSet::new();
    let mut reported: HashMap<String, Instant> = HashMap::new();
    let mut was_on = false;
    loop {
        sleep(Duration::from_secs(3)).await;
        let on = sh.fw_wanted.load(Ordering::SeqCst) && sh.fw.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        if !on {
            was_on = false;
            continue;
        }
        let sc = scanner.clone();
        let conns = tokio::task::spawn_blocking(move || sc.lock().unwrap_or_else(|e| e.into_inner()).scan()).await.unwrap_or_default();
        // connections that existed when the firewall came on may linger in the table: not a bypass
        let settling = !was_on || sh.fw_since.lock().unwrap_or_else(|e| e.into_inner()).map_or(true, |t| t.elapsed() < Duration::from_secs(10));
        was_on = true;
        let running = *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running;
        let browsers: Vec<String> =
            sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.browser_procs.iter().map(|p| p.to_lowercase()).collect()).unwrap_or_else(|| default_browsers());
        let rules = sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for c in conns {
            let key = (c.pid, c.ip, c.port);
            if settling {
                baseline.insert(key);
                continue;
            }
            if baseline.contains(&key) || !running {
                continue;
            }
            if rules.allow.iter().any(|n| net_contains(n, &c.ip)) || rules.dns.contains(&c.ip) || sh.ta_ips.lock().unwrap_or_else(|e| e.into_inner()).contains(&c.ip) {
                continue;
            }
            if !monitor::is_browser(&c.process, &browsers) {
                continue;
            }
            let k = format!("{}|{}", c.process, c.ip);
            if reported.get(&k).map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                reported.insert(k, Instant::now());
                raise(&sh, "bypass", &c.ip.to_string(), c.port, c.pid, format!("مرورگر از فیلتر عبور کرد: {} → {}:{}", c.process, c.ip, c.port), String::new());
            }
        }
    }
}

/// Virtual machines / emulators: their traffic would leave through NAT.
pub async fn vm_loop(sh: Arc<Shared>) {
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
            .map(|s| s.vm_procs.iter().map(|p| p.to_lowercase()).collect())
            .unwrap_or_else(default_vm_procs);
        let raw = tokio::task::spawn_blocking(move || vpn::detect_vm(&list)).await.unwrap_or_default();
        let found = crate::devices::filter_exempt(raw, &sh.exempt_set("vm"));
        let now: HashSet<String> = found.iter().cloned().collect();
        if now != prev {
            let f = found.clone();
            sh.update_ui(|u| u.vm = f);
        }
        if now.is_empty() {
            reported.clear();
        } else if *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running {
            for detail in &found {
                if !prev.contains(detail) || reported.get(detail).map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                    reported.insert(detail.clone(), Instant::now());
                    raise(&sh, "vm", "-", 0, 0, detail.clone(), String::new());
                }
            }
        }
        prev = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_containment() {
        let n = Net::parse("10.20.0.0/16").unwrap();
        assert!(net_contains(&n, &"10.20.5.7".parse().unwrap()));
        assert!(!net_contains(&n, &"10.21.0.1".parse().unwrap()));
        assert!(!net_contains(&n, &"::1".parse().unwrap()));
        let h = Net::parse("1.2.3.4").unwrap();
        assert!(net_contains(&h, &"1.2.3.4".parse().unwrap()));
        assert!(!net_contains(&h, &"1.2.3.5".parse().unwrap()));
        let v6 = Net::parse("2001:db8::/32").unwrap();
        assert!(net_contains(&v6, &"2001:db8:1::5".parse().unwrap()));
    }
}

// ------------------------------------------------------------- self-test & red state

/// Red frame (cleared only by a TA) because the firewall is, or went, off during the exam.
fn firewall_overlay(sh: &Arc<Shared>, why: &str) {
    if sh.ui.lock().unwrap_or_else(|e| e.into_inner()).overlay.is_some() {
        return;
    }
    sh.set_overlay(Some("firewall".into()));
    sh.send(StudentMsg::OverlayShown { reason: "firewall".into() }, true);
    sh.update_ui(|u| u.last_violation = Some(why.into()));
}

/// While the exam runs, the firewall has to be on. If it is not (never switched on, removed,
/// broken) for 30 seconds the red frame comes and only a TA takes it away. Asking for offline mode
/// (because the firewall does not work) excuses it.
pub async fn fw_watch(sh: Arc<Shared>) {
    let mut told_off = false;
    let mut off_since: Option<Instant> = None;
    loop {
        sleep(Duration::from_secs(5)).await;
        let running = *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running;
        let live = sh.ever_accepted.load(Ordering::SeqCst) && !sh.final_sent.load(Ordering::SeqCst);
        let (on, excused) = {
            let u = sh.ui.lock().unwrap_or_else(|e| e.into_inner());
            (u.firewall == "on", u.offline_requested || u.offline_allowed || u.offline_active)
        };
        if !(running && live) || on || excused {
            off_since = None;
            if on || !running {
                told_off = false;
            }
            continue;
        }
        if !told_off {
            // say it at once: this session runs without the firewall
            told_off = true;
            sh.send(StudentMsg::Firewall { active: false, detail: "فایروال روشن نیست".into() }, true);
        }
        let t = *off_since.get_or_insert_with(Instant::now);
        if t.elapsed() > Duration::from_secs(30) {
            firewall_overlay(&sh, "فایروال روشن نیست");
        }
    }
}

fn can_connect(a: SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&a, Duration::from_millis(2500)).is_ok()
}

/// Verdict of the self-test. `leaks`: forbidden targets that opened; `closed`: allowed ones that did not.
pub(crate) fn judge(leaks: &[String], closed: &[String]) -> (bool, String) {
    let mut parts = vec![];
    if !leaks.is_empty() {
        parts.push(format!("بسته نشد: {}", leaks.join("، ")));
    }
    if !closed.is_empty() {
        parts.push(format!("سایت مجاز باز نشد: {}", closed.join("، ")));
    }
    if parts.is_empty() {
        (true, "گوگل، GPT و آدرس‌های دیگر بسته‌اند و سایت مجاز باز است".into())
    } else {
        (false, parts.join(" | "))
    }
}

/// Google, ChatGPT and one more address must NOT open; every allowed site must.
fn probe(allow: &[String], rules: &Rules) -> (bool, String) {
    use std::net::ToSocketAddrs;
    let mut forbidden: Vec<(String, SocketAddr)> = vec![];
    for h in ["google.com", "chatgpt.com"] {
        if let Some(a) = (h, 443).to_socket_addrs().ok().and_then(|mut it| it.find(|a| !monitor::is_local(&a.ip()))) {
            forbidden.push((h.into(), a));
        }
    }
    forbidden.push(("1.1.1.1".into(), "1.1.1.1:443".parse().expect("literal")));
    // not a leak when the teacher allowed it
    forbidden.retain(|(_, a)| !rules.allow.iter().any(|n| net_contains(n, &a.ip())));

    let mut must_open: Vec<(String, Vec<SocketAddr>)> = vec![];
    for e in allow {
        let ips: Vec<IpAddr> = match Net::parse(e) {
            Some(n) if n.is_host() => vec![n.ip],
            Some(_) => vec![], // a whole network: nothing specific to try
            None => (e.as_str(), 443).to_socket_addrs().map(|it| it.map(|a| a.ip()).collect()).unwrap_or_default(),
        };
        let addrs: Vec<SocketAddr> = ips.iter().take(3).flat_map(|ip| [443u16, 80].map(|p| SocketAddr::new(*ip, p))).collect();
        if !addrs.is_empty() {
            must_open.push((e.clone(), addrs));
        }
    }
    let (leaks, closed) = std::thread::scope(|s| {
        let lh: Vec<_> = forbidden.iter().map(|(n, a)| s.spawn(move || can_connect(*a).then(|| n.clone()))).collect();
        let oh: Vec<_> = must_open.iter().map(|(n, addrs)| s.spawn(move || (!addrs.iter().any(|a| can_connect(*a))).then(|| n.clone()))).collect();
        let leaks: Vec<String> = lh.into_iter().filter_map(|h| h.join().ok().flatten()).collect();
        let closed: Vec<String> = oh.into_iter().filter_map(|h| h.join().ok().flatten()).collect();
        (leaks, closed)
    });
    judge(&leaks, &closed)
}

/// Runs the check, shows the result to the student and tells the TAs.
pub(crate) async fn selftest(sh: Arc<Shared>) {
    sh.update_ui(|u| {
        u.selftest = "running".into();
        u.selftest_detail = None;
    });
    sleep(Duration::from_millis(1500)).await; // let the filters settle
    let allow: Vec<String> = sh.spec.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.allowlist.clone()).unwrap_or_default();
    let rules = sh.fw_rules.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (passed, detail) = tokio::task::spawn_blocking(move || probe(&allow, &rules)).await.unwrap_or((false, "اجرای تست ناموفق بود".into()));
    let d = detail.clone();
    sh.update_ui(|u| {
        u.selftest = if passed { "ok" } else { "failed" }.into();
        u.selftest_detail = Some(d);
    });
    sh.send(StudentMsg::SelfTest { passed, detail }, true);
}

impl StudentEngine {
    /// Runs the self-test again (e.g. after the student fixed something).
    pub async fn run_selftest(&self) -> Result<(), String> {
        if self.sh.fw.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            return Err("ابتدا محافظت شبکه را فعال کنید".into());
        }
        selftest(self.sh.clone()).await;
        Ok(())
    }
}

#[cfg(test)]
mod selftest_tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert!(judge(&[], &[]).0);
        let (ok, why) = judge(&["google.com".into(), "1.1.1.1".into()], &[]);
        assert!(!ok && why.contains("google.com"));
        let (ok, why) = judge(&[], &["elearn.ut.ac.ir".into()]);
        assert!(!ok && why.contains("elearn.ut.ac.ir"));
    }
}

impl StudentEngine {
    /// Self-test hook: reports a self-test result as if the check had run.
    #[doc(hidden)]
    pub fn inject_selftest(&self, passed: bool, detail: &str) {
        let d = detail.to_string();
        self.sh.update_ui(|u| {
            u.selftest = if passed { "ok" } else { "failed" }.into();
            u.selftest_detail = Some(d);
        });
        self.sh.send(StudentMsg::SelfTest { passed, detail: detail.into() }, true);
    }

    /// Self-test hook: the red frame for a switched-off firewall.
    #[doc(hidden)]
    pub fn inject_firewall_overlay(&self) {
        firewall_overlay(&self.sh, "test");
    }
}

impl StudentEngine {
    /// Self-test hook: reports the firewall as switched on/off.
    #[doc(hidden)]
    pub fn inject_firewall_state(&self, active: bool) {
        self.sh.send(StudentMsg::Firewall { active, detail: "test".into() }, true);
        self.sh.update_ui(|u| u.firewall = if active { "on" } else { "off" }.into());
    }
}

impl StudentEngine {
    /// Self-test hook: reports a network change as if it had been seen.
    #[doc(hidden)]
    pub fn inject_netchange(&self, detail: &str) {
        self.sh.send(StudentMsg::NetChange { detail: detail.into() }, true);
    }
}

impl StudentEngine {
    /// Self-test hook: stops everything WITHOUT telling the TAs (like a killed process or a dead network).
    #[doc(hidden)]
    pub fn kill(&self) {
        for h in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            h.abort();
        }
    }
}

/// Red frame (cleared only by a TA) because the network of this machine is not the one the exam started on.
pub(crate) fn network_overlay(sh: &Arc<Shared>, why: &str) {
    if sh.ui.lock().unwrap_or_else(|e| e.into_inner()).overlay.is_some() {
        return;
    }
    sh.set_overlay(Some("network".into()));
    sh.send(StudentMsg::OverlayShown { reason: "network".into() }, true);
    sh.update_ui(|u| u.last_violation = Some(why.into()));
}

/// Watches the network of this machine.
/// * Every change is queued as a message with the real time of the change, so after an outage the
///   reason (Wi-Fi off, other Wi-Fi …) reaches the TAs.
/// * The *reference* is the network the student was on when a TA accepted them. During the exam,
///   anything else – the reference lost, another network, another adapter coming up – turns the screen
///   red at once (it does not need the TA to be reachable).
pub async fn net_loop(sh: Arc<Shared>) {
    let mut last: Option<netwatch::NetSnap> = None;
    let mut reference: Option<netwatch::NetSnap> = None;
    let mut deviating = false;
    loop {
        sleep(Duration::from_secs(2)).await;
        if !sh.ever_accepted.load(Ordering::SeqCst) || sh.final_sent.load(Ordering::SeqCst) {
            continue;
        }
        let snap = tokio::task::spawn_blocking(netwatch::snapshot).await.unwrap_or_default();
        if reference.is_none() && sh.connected_count() > 0 {
            reference = Some(snap.clone()); // the network that just worked with a TA
        }
        let mut changes = vec![];
        if let Some(prev) = &last {
            changes = netwatch::diff(prev, &snap);
            for detail in &changes {
                if sh.offline_active.load(Ordering::SeqCst) {
                    sh.offline_log.lock().unwrap_or_else(|e| e.into_inner()).push(now_ms(), "event", detail, true);
                }
                sh.send(StudentMsg::NetChange { detail: detail.clone() }, true);
            }
        }
        last = Some(snap.clone());

        let running = *sh.phase.lock().unwrap_or_else(|e| e.into_inner()) == Phase::Running;
        if let (Some(r), true) = (&reference, running && !sh.offline_active.load(Ordering::SeqCst)) {
            let diff = netwatch::diff(r, &snap);
            if diff.is_empty() {
                deviating = false;
            } else if !deviating {
                deviating = true;
                let why = if changes.is_empty() { diff.join("؛ ") } else { changes.join("؛ ") };
                network_overlay(&sh, &why);
            }
        }
    }
}

impl StudentEngine {
    /// Self-test hook: the network left the reference one (red frame).
    #[doc(hidden)]
    pub fn inject_network_deviation(&self) {
        network_overlay(&self.sh, "test");
    }
}
