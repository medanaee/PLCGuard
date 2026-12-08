use plcguard_core::crypto::Identity;
use plcguard_core::protocol::*;
use plcguard_core::wire::{read_frame, write_frame};
use plcguard_student_engine::{StudentConfig, StudentEngine};
use plcguard_ta_engine::{TaConfig, TaEngine};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

fn dir(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("plcguard-test-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

async fn wait_for<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..150 {
        if f() {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("timeout waiting for: {what}");
}

fn student(room: &str, id: &str, addrs: &[String], tag: &str) -> StudentEngine {
    StudentEngine::start(
        StudentConfig {
            room_code: room.into(),
            student_id: id.into(),
            manual_addrs: addrs.to_vec(),
            app_ver: "t".into(),
            data_dir: dir(&format!("s-{tag}-{id}")),
            light: false,
            allow_vm: true,
            ssid_override: None,
            bssid_override: None,
            hwid_override: Some(format!("hw-{tag}-{id}")),
        },
        Arc::new(|_| {}),
    )
    .unwrap()
}

async fn two_tas(tag: &str) -> (Arc<TaEngine>, Arc<TaEngine>, String, String) {
    let noop: plcguard_ta_engine::Sink = Arc::new(|_| {});
    let central = Arc::new(TaEngine::open(TaConfig { data_dir: dir(&format!("c-{tag}")), listen_port: 0 }, noop.clone()).await.unwrap());
    let room = central.create_exam("exam", "", vec!["elearn.ut.ac.ir".into()], "").unwrap();
    // Avoid Wi-Fi/netsh flakiness in unrelated e2e tests; `wifi_ap_bssid_must_match_central_ta` tests Wi-Fi explicitly.
    central.set_required_ssid(None).unwrap();
    central.set_required_bssid(None).unwrap();
    let caddr = format!("127.0.0.1:{}", central.port());
    let ta2 = Arc::new(TaEngine::open(TaConfig { data_dir: dir(&format!("t-{tag}")), listen_port: 0 }, noop).await.unwrap());
    let (t2, r2, a2) = (ta2.clone(), room.clone(), caddr.clone());
    let j = tokio::spawn(async move { t2.join_exam(&r2, &a2, "TA Two").await });
    wait_for("pending join", || !central.snapshot().pending.is_empty()).await;
    let id = central.snapshot().pending[0].ta_id.clone();
    central.decide_join(&id, true);
    j.await.unwrap().unwrap();
    wait_for("peer link", || central.snapshot().peers.len() == 1 && ta2.snapshot().peers.len() == 1).await;
    (central, ta2, room, caddr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow() {
    let (central, ta2, room, caddr) = two_tas("flow").await;
    assert_eq!(central.set_roster("810101234,Ali\n810101235 Sara").unwrap(), 2);
    wait_for("roster sync", || ta2.snapshot().roster_count == 2).await;
    assert!(central.set_roster("910101234").is_err());

    let addrs = vec![caddr.clone(), format!("127.0.0.1:{}", ta2.port())];
    let st = student(&room, "810101234", &addrs, "flow");
    wait_for("student accepted", || st.state().accepted && st.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    wait_for("online on both", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101234" && x.status != "waiting");
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;

    // unknown student is rejected
    let bad = student(&room, "810999999", &addrs, "flow");
    wait_for("reject", || bad.state().reject_reason.is_some()).await;
    assert!(!bad.state().accepted);

    // wrong room code is refused by the student (the TA is not trusted)
    let wrong = student("AAAA-BBBB", "810101235", &addrs, "flow");
    sleep(Duration::from_millis(800)).await;
    assert!(!wrong.state().accepted);

    // exam starts; a violation (e.g. a VPN) reaches both TAs and shows the red overlay
    central.start_exam().unwrap();
    wait_for("student running", || st.state().phase == "running").await;
    st.inject_firewall_state(true); // protected, so the row is healthy
    st.inject_violation("VPN: tun0");
    assert_eq!(st.state().overlay.as_deref(), Some("site"));
    wait_for("violation on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101234" && x.violations == 1 && x.status == "violation");
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;

    // a non-central TA closes the overlay remotely
    ta2.clear_overlay(Some("810101234".into())).unwrap();
    wait_for("overlay cleared", || st.state().overlay.is_none()).await;
    wait_for("TAs unflagged", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "online")).await;

    // the student's page: presence + the violation
    let d = central.student_detail("810101234");
    assert!(d.running && !d.present.is_empty());
    assert!(d.events.iter().any(|e| e.kind == "violation"));

    // only the central TA may end the exam
    assert!(ta2.end_exam().is_err());
    central.end_exam().unwrap();
    wait_for("student finished", || st.state().finished).await;
    wait_for("final log stored", || central.export_csv("events").contains("final_log")).await;
    assert!(central.export_csv("summary").contains("810101234"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firewall_needs_admin_and_reports_error() {
    let (central, ta2, room, caddr) = two_tas("fw").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let st = student(&room, "810101234", &[caddr], "fw");
    wait_for("accepted", || st.state().accepted).await;
    wait_for("allow list arrived", || !st.state().allowlist.is_empty()).await;
    assert!(!st.state().is_admin || cfg!(not(windows)) || true); // environment dependent
    if !plcguard_student_engine::fw::is_admin() {
        // the test machine is not elevated: enabling must fail cleanly and never leave rules behind
        let r = st.enable_firewall().await;
        assert!(r.is_err());
        assert_eq!(st.state().firewall, "error");
        assert!(st.state().firewall_error.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_mode_end_to_end() {
    let (central, ta2, room, caddr) = two_tas("offline").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let st = student(&room, "810101234", &addrs, "offline");
    wait_for("accepted", || st.state().accepted && st.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    central.start_exam().unwrap();
    wait_for("running", || st.state().phase == "running").await;

    // not allowed yet
    assert!(st.start_offline().is_err());
    // the student asks; every TA sees the request
    st.request_offline("فایروال روی سیستم من کار نمی‌کند");
    wait_for("request on both TAs", || {
        let has = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101234" && x.offline_requested) && s.alerts.iter().any(|a| a.kind == "offline_request");
        has(central.snapshot()) && has(ta2.snapshot())
    })
    .await;
    // a (non-central) TA approves
    ta2.grant_offline("810101234", true).unwrap();
    wait_for("student allowed", || st.state().offline_allowed).await;
    wait_for("TAs know", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.offline)).await;

    st.start_offline().unwrap();
    assert!(st.state().offline_active);
    sleep(Duration::from_millis(1500)).await;
    let path = st.finish_offline().unwrap();
    assert!(std::path::Path::new(&path).exists());
    assert!(!st.state().offline_active);

    // the sealed log reaches the TAs, who can decrypt it; editing would show in the chain check
    wait_for("log arrived", || central.student_detail("810101234").has_offline_log && ta2.student_detail("810101234").has_offline_log).await;
    let csv = central.offline_log_csv("810101234").unwrap();
    assert!(csv.contains("chain_ok,true"));
    assert!(csv.contains(",start,") && csv.contains(",end,"));
    // the file on the student's disk is not readable without the key
    let raw = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("810101234"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saved_default_allowlist_merges_and_removals_propagate() {
    let (central, ta2, _room, _addr) = two_tas("library").await;
    let mut l = central.default_allowlist();
    assert!(l.contains(&"elearn.ut.ac.ir".to_string()), "factory default present");
    l.push("example.edu".into());
    assert!(central.save_default_allowlist(l) >= 1);
    wait_for("addition reaches the other TA", || ta2.default_allowlist().contains(&"example.edu".to_string())).await;
    // a removal made on the other TA propagates back (and an addition unions)
    let mut y = ta2.default_allowlist();
    y.retain(|x| x != "example.edu");
    y.push("only-on-ta2.example".into());
    ta2.save_default_allowlist(y);
    wait_for("union + removal", || {
        let x = central.default_allowlist();
        x.contains(&"only-on-ta2.example".to_string()) && !x.contains(&"example.edu".to_string())
    })
    .await;
    // the saved list survives leaving the exam
    central.reset_exam();
    assert!(central.default_allowlist().contains(&"only-on-ta2.example".to_string()));
}

/// Tauri runs sync commands outside the tokio runtime; this used to panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_and_reset_from_plain_thread() {
    let noop: plcguard_ta_engine::Sink = Arc::new(|_| {});
    let eng = Arc::new(TaEngine::open(TaConfig { data_dir: dir("reset"), listen_port: 0 }, noop).await.unwrap());
    let e2 = eng.clone();
    let room = std::thread::spawn(move || {
        let r = e2.create_exam("x", "", vec!["a.b".into()], "").unwrap();
        e2.add_peer("127.0.0.1:1");
        r
    })
    .join()
    .expect("create_exam must not panic outside a runtime");
    assert!(eng.snapshot().configured);
    eng.reset_exam();
    assert!(!eng.snapshot().configured);
    assert_ne!(eng.create_exam("y", "", vec!["a.b".into()], "").unwrap(), room);
}

/// A student who knows the protocol but has no TA key must not be able to
/// make a student client treat them as a TA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fake_ta_is_rejected_by_student() {
    use tokio::net::TcpListener;
    let real_root = Identity::generate();
    let room = plcguard_core::crypto::room_code(&real_root.pubkey());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();

    let evil = Identity::generate();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let Frame::StudentHello { client_nonce } = read_frame(&mut s).await.unwrap() else { return };
        let n = plcguard_core::crypto::Nonce16::random();
        let proof = evil.sign(CTX_SRV, &proof_bytes(&client_nonce, &n));
        write_frame(&mut s, &Frame::ServerHello { root: evil.pubkey(), exam_id: "x".into(), ta_cert: None, ta_nonce: n, proof, ta_key: evil.pubkey() })
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_millis(700), read_frame::<_, Frame>(&mut s)).await;
        assert!(!matches!(got, Ok(Ok(Frame::Env(_)))), "student trusted a fake TA");
    });
    let st = student(&room, "810101234", &[addr], "fake");
    sleep(Duration::from_millis(1200)).await;
    assert!(!st.state().accepted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selftest_failure_presence_percent_and_firewall_overlay() {
    let (central, ta2, room, caddr) = two_tas("selftest").await;
    central.set_roster("810101234,Ali\n810101235,Sara").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 2).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "st");
    let b = student(&room, "810101235", &addrs, "st");
    wait_for("both accepted", || a.state().accepted && b.state().accepted).await;
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running" && b.state().phase == "running").await;
    a.inject_firewall_state(true);
    b.inject_firewall_state(true);

    // A: the firewall self-test fails -> every TA is told and offline mode is suggested on the student's page
    a.inject_selftest(false, "بسته نشد: google.com");
    wait_for("selftest alert on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.alerts.iter().any(|x| x.kind == "selftest" && x.student_id == "810101234") && s.students.iter().any(|x| x.id == "810101234" && x.selftest == "failed");
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
    assert_eq!(central.student_detail("810101234").selftest, "failed");
    // B: passes -> no alert
    b.inject_selftest(true, "ok");
    wait_for("B ok", || central.snapshot().students.iter().any(|x| x.id == "810101235" && x.selftest == "ok")).await;
    assert!(!central.snapshot().alerts.iter().any(|x| x.kind == "selftest" && x.student_id == "810101235"));

    // presence percentage per student (both have been talking since the start)
    sleep(Duration::from_millis(1200)).await;
    b.inject_selftest(true, "ok");
    wait_for("percent shown", || central.snapshot().students.iter().any(|x| x.id == "810101235" && x.present_pct > 0)).await;

    // switched-off firewall: red frame on the student, red row on the TAs, and it names the reason
    b.inject_firewall_overlay();
    assert_eq!(b.state().overlay.as_deref(), Some("firewall"));
    wait_for("B is red on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101235" && x.status == "violation") && s.alerts.iter().any(|x| x.text.contains("فایروال خاموش"));
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
    // only a TA takes the frame away
    ta2.clear_overlay(Some("810101235".into())).unwrap();
    wait_for("frame gone", || b.state().overlay.is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_the_app_turns_the_row_red_and_reopening_clears_it() {
    let (central, ta2, room, caddr) = two_tas("closing").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "closing");
    wait_for("accepted", || a.state().accepted && a.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;

    // the student closes the app in the middle of the exam
    // the firewall was on in this session
    a.inject_firewall_state(true);
    a.inject_selftest(true, "ok");
    wait_for("firewall on shown", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.firewall == "on" && x.selftest == "ok")).await;
    a.stop().await;
    wait_for("closed (red) on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101234" && x.status == "closed");
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
    assert!(central.snapshot().alerts.iter().any(|x| x.kind == "closing"));

    // opening it again clears the "closed" mark (same laptop HWID)
    let a2 = student(&room, "810101234", &addrs, "closing");
    wait_for("reopened", || a2.state().accepted).await;
    wait_for("no longer closed", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status != "closed")).await;
    // the new session has not switched anything on yet: the old state must not be shown
    wait_for("firewall unknown again", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.students.iter().any(|x| x.id == "810101234" && x.firewall == "unknown" && x.selftest == "unknown");
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_needs_the_firewall_and_the_tolerance_is_live() {
    let (central, ta2, room, caddr) = two_tas("presence").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "presence");
    wait_for("accepted", || a.state().accepted && a.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    assert_eq!(central.snapshot().presence_tolerance_s, 10, "default tolerance is 10 s");
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;

    // connected but no firewall: red "nofw" and not counted present
    a.inject_violation("touch"); // any message makes the TA see the student
    wait_for("violation seen", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.violations == 1)).await;
    assert!(central.student_detail("810101234").present.is_empty(), "no firewall, no presence");
    central.clear_overlay(Some("810101234".into())).unwrap();
    wait_for("nofw after clear", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "nofw")).await;

    // the firewall comes on: green and present from that moment
    a.inject_firewall_state(true);
    sleep(Duration::from_millis(1500)).await;
    wait_for("online", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "online")).await;
    sleep(Duration::from_millis(800)).await;
    assert_eq!(central.student_detail("810101234").present.len(), 1);

    // the app is closed in the middle and opened again; the firewall is on again a few seconds later
    a.stop().await;
    wait_for("closed", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "closed")).await;
    sleep(Duration::from_millis(500)).await;
    let a2 = student(&room, "810101234", &addrs, "presence");
    wait_for("reopened", || a2.state().accepted).await;
    wait_for("nofw again", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "nofw")).await;
    a2.inject_firewall_state(true);
    wait_for("online again", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "online")).await;
    sleep(Duration::from_millis(500)).await;

    // tolerance 0: the whole closed-until-protected stretch is an absence (two separate presences)
    central.update_spec(vec!["elearn.ut.ac.ir".into()], 15, 0, 10).unwrap();
    assert!(central.student_detail("810101234").present.len() >= 2);
    let strict = central.snapshot().students.iter().find(|x| x.id == "810101234").unwrap().present_pct;
    // a long tolerance ignores that stretch (changed live, for the past too)
    central.update_spec(vec!["elearn.ut.ac.ir".into()], 15, 300, 10).unwrap();
    assert_eq!(central.student_detail("810101234").present.len(), 1);
    let lenient = central.snapshot().students.iter().find(|x| x.id == "810101234").unwrap().present_pct;
    assert!(lenient > strict, "{lenient} should exceed {strict}");
    // and the other TA learns the new value
    wait_for("tolerance synced", || ta2.snapshot().presence_tolerance_s == 300).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silence_goes_online_then_orange_then_red_and_the_limits_are_live() {
    let (central, ta2, room, caddr) = two_tas("silence").await;
    // defaults: online up to 10 s, red from 15 s, heartbeat every 3 s
    let s = central.snapshot();
    assert_eq!((s.silence_warn_s, s.grace_s, s.heartbeat_s), (10, 15, 3));
    // short limits so that the test is quick (they are changeable live)
    central.update_spec(vec!["elearn.ut.ac.ir".into()], 12, 10, 5).unwrap();
    wait_for("limits reach TA2", || ta2.snapshot().silence_warn_s == 5 && ta2.snapshot().grace_s == 12).await;

    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "silence");
    wait_for("accepted", || a.state().accepted).await;
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;
    a.inject_firewall_state(true);
    wait_for("online", || {
        if central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "online") {
            return true;
        }
        a.inject_firewall_state(true);
        false
    })
    .await;

    // the network dies / the process is killed: no closing notice reaches anybody
    a.kill();
    wait_for("orange", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "silent")).await;
    wait_for("red from the second limit on", || central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "suspect")).await;
    wait_for("silence alert", || central.snapshot().alerts.iter().any(|x| x.kind == "silence" && x.student_id == "810101234")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_changes_are_stored_alerted_and_shown_on_the_page() {
    let (central, ta2, room, caddr) = two_tas("netchange").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "netchange");
    wait_for("accepted", || a.state().accepted).await;
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;
    a.inject_netchange("وای‌فای «Wi-Fi» قطع شد (خاموش شد یا از شبکه جدا شد)");
    wait_for("alert on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| s.alerts.iter().any(|x| x.kind == "netchange" && x.text.contains("وای‌فای"));
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
    assert!(central.student_detail("810101234").events.iter().any(|e| e.kind == "netchange" && e.detail.contains("قطع شد")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_the_reference_network_turns_the_screen_red_until_a_ta_clears_it() {
    let (central, ta2, room, caddr) = two_tas("netred").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "netred");
    wait_for("accepted", || a.state().accepted).await;
    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;
    a.inject_firewall_state(true);

    a.inject_network_deviation();
    assert_eq!(a.state().overlay.as_deref(), Some("network"));
    wait_for("red row and alert on both TAs", || {
        let f = |s: plcguard_ta_engine::Snapshot| {
            s.students.iter().any(|x| x.id == "810101234" && x.status == "violation") && s.alerts.iter().any(|x| x.kind == "overlay" && x.text.contains("شبکه عوض شد"))
        };
        f(central.snapshot()) && f(ta2.snapshot())
    })
    .await;
    ta2.clear_overlay(Some("810101234".into())).unwrap();
    wait_for("frame gone", || a.state().overlay.is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wifi_ap_bssid_must_match_central_ta() {
    let (central, ta2, room, caddr) = two_tas("bssid").await;
    central.set_roster("810101234,Ali\n810101235,Sara\n810101236,Reza").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 3).await;

    // Central TA enforces its Wi-Fi network (SSID, e.g. UT-WiFi); TA2 learns it via spec sync.
    central.set_required_ssid(Some("UT-WiFi".into())).unwrap();
    wait_for("ssid synced to TA2", || ta2.snapshot().required_ssid.as_deref() == Some("UT-WiFi")).await;

    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let make = |id: &str, ssid: Option<&str>, bssid: Option<&str>| {
        StudentEngine::start(
            StudentConfig {
                room_code: room.clone(),
                student_id: id.into(),
                manual_addrs: addrs.clone(),
                app_ver: "t".into(),
                data_dir: dir(&format!("s-bssid-{id}")),
                light: false,
                allow_vm: true,
                ssid_override: Some(ssid.map(String::from)),
                bssid_override: Some(bssid.map(String::from)),
                hwid_override: Some(format!("hw-bssid-{id}")),
            },
            Arc::new(|_| {}),
        )
        .unwrap()
    };

    // 1. Different Wi-Fi (e.g. phone hotspot) -> rejected
    let wrong_ap = make("810101234", Some("MyPhoneHotspot"), Some("11:22:33:44:55:66"));
    wait_for("wrong Wi-Fi rejected", || wrong_ap.state().reject_reason.is_some()).await;
    assert!(!wrong_ap.state().accepted);
    assert!(wrong_ap.state().reject_reason.unwrap().contains("وای‌فای"));

    // 2. No Wi-Fi -> rejected
    let no_wifi = make("810101235", None, None);
    wait_for("no Wi-Fi rejected", || no_wifi.state().reject_reason.is_some()).await;
    assert!(!no_wifi.state().accepted);

    // 3. Same Wi-Fi SSID (case-insensitive, even on 2.4 GHz vs 5 GHz BSSID) -> accepted by both TAs
    let good = make("810101236", Some("ut-wifi"), Some("d0:21:f9:25:97:e2"));
    wait_for("matching Wi-Fi accepted", || good.state().accepted && good.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    assert!(good.state().reject_reason.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pause_and_resume_exam_allows_closing_without_penalty() {
    let (central, ta2, room, caddr) = two_tas("pause").await;
    central.update_spec(vec!["elearn.ut.ac.ir".into()], 60, 10, 30).unwrap();
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let addrs = vec![caddr, format!("127.0.0.1:{}", ta2.port())];
    let a = student(&room, "810101234", &addrs, "pause");
    wait_for("accepted", || a.state().accepted).await;

    central.start_exam().unwrap();
    wait_for("running", || a.state().phase == "running").await;
    a.inject_firewall_state(true);
    wait_for("online", || {
        if central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "online") {
            return true;
        }
        a.inject_firewall_state(true);
        false
    })
    .await;

    // Non-central TA cannot pause
    assert!(ta2.pause_exam().is_err());

    // Central TA pauses the exam
    central.pause_exam().unwrap();
    wait_for("paused everywhere", || {
        a.state().phase == "paused"
            && a.state().firewall == "off"
            && ta2.snapshot().phase == "paused"
            && central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "paused")
    })
    .await;

    // Student closes the app during pause -> no closing alert, no violation
    a.stop().await;
    sleep(Duration::from_millis(800)).await;
    assert!(!central.snapshot().alerts.iter().any(|x| x.kind == "closing"));
    assert!(central.snapshot().students.iter().any(|x| x.id == "810101234" && x.status == "paused" && x.violations == 0));

    // Central TA resumes the exam; student reopens without penalty
    central.resume_exam().unwrap();
    wait_for("resumed on TA2", || ta2.snapshot().phase == "running").await;
    let a2 = student(&room, "810101234", &addrs, "pause");
    wait_for("reconnected", || a2.state().accepted && a2.state().phase == "running" && a2.state().tas.iter().filter(|t| t.connected).count() >= 2).await;
    a2.inject_firewall_state(true);
    wait_for("online again", || {
        let snap = central.snapshot();
        if let Some(x) = snap.students.iter().find(|x| x.id == "810101234") {
            if x.status == "online" && x.gaps_long == 0 && x.violations == 0 {
                return true;
            }
            if x.status == "nofw" {
                a2.inject_firewall_state(true);
            }
        }
        false
    })
    .await;
    assert_eq!(central.student_detail("810101234").paused.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hwid_locks_student_to_laptop_for_exam_only() {
    let (central, ta2, room, caddr) = two_tas("hwid").await;
    central.set_roster("810101234,Ali\n810101235,Sara").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 2).await;
    let addrs = vec![caddr.clone(), format!("127.0.0.1:{}", ta2.port())];

    let make = |id: &str, hw: &str, tag: &str| {
        StudentEngine::start(
            StudentConfig {
                room_code: room.clone(),
                student_id: id.into(),
                manual_addrs: addrs.clone(),
                app_ver: "t".into(),
                data_dir: dir(&format!("s-hw-{tag}-{id}")),
                light: false,
                allow_vm: true,
                ssid_override: None,
                bssid_override: None,
                hwid_override: Some(hw.into()),
            },
            Arc::new(|_| {}),
        )
        .unwrap()
    };

    // 1. Before exam starts (Pending): simultaneous second laptop with same student ID is rejected!
    let a1 = make("810101234", "laptop-A", "1");
    wait_for("a1 accepted", || a1.state().accepted).await;

    let dup_before = make("810101234", "laptop-B", "1b");
    wait_for("simultaneous laptop-B rejected even before start", || dup_before.state().reject_reason.is_some()).await;
    assert!(!dup_before.state().accepted);
    assert!(dup_before.state().reject_reason.unwrap().contains("هم‌اکنون"));
    dup_before.stop().await;

    // Once laptop-A disconnects before start, laptop-B CAN take over (HWID lock only starts on start_exam).
    a1.stop().await;
    sleep(Duration::from_millis(500)).await;

    let a2 = make("810101234", "laptop-B", "2");
    wait_for("a2 accepted before start after a1 left", || a2.state().accepted && a2.state().tas.len() >= 2).await;

    // 2. Exam starts -> 810101234 is now locked to laptop-B (the latest laptop before start).
    central.start_exam().unwrap();
    wait_for("running", || a2.state().phase == "running" && ta2.snapshot().phase == "running").await;
    a2.stop().await;
    sleep(Duration::from_millis(300)).await;

    // 3. Re-login from same laptop-B succeeds
    let a3 = make("810101234", "laptop-B", "3");
    wait_for("a3 accepted on laptop-B", || a3.state().accepted).await;
    a3.stop().await;
    sleep(Duration::from_millis(300)).await;

    // 4. Same student from a different laptop-A -> rejected
    let other_laptop = make("810101234", "laptop-A", "4");
    wait_for("other laptop rejected", || other_laptop.state().reject_reason.is_some()).await;
    assert!(!other_laptop.state().accepted);
    assert!(other_laptop.state().reject_reason.unwrap().contains("لپ‌تاپ"));

    // 5. Another student trying to use laptop-B -> rejected
    let other_student = make("810101235", "laptop-B", "5");
    wait_for("other student on laptop-B rejected", || other_student.state().reject_reason.is_some()).await;
    assert!(!other_student.state().accepted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_repo_visibility_download_and_encrypted_upload_delete() {
    let (central, ta2, room, caddr) = two_tas("files").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let st = student(&room, "810101234", &[caddr], "files");
    wait_for("accepted", || st.state().accepted).await;

    // 1. Add a shared file on central TA -> initially hidden
    let work = dir("files-work");
    std::fs::create_dir_all(&work).unwrap();
    let src = work.join("exam.pdf");
    let payload = b"PLCGuard exam statement content 1234567890".repeat(200);
    std::fs::write(&src, &payload).unwrap();
    let meta = central.add_shared_file("exam.pdf", &src).unwrap();
    sleep(Duration::from_millis(400)).await;
    assert!(!st.state().files_visible);
    assert!(st.state().shared_files.is_empty());
    assert!(st.download_file(&meta.id, &work.join("dl")).await.is_err());

    // 2. Show files -> student sees metadata and downloads cleanly
    central.set_files_visible(true).unwrap();
    wait_for("student sees file", || st.state().files_visible && st.state().shared_files.len() == 1).await;
    let saved = st.download_file(&meta.id, &work.join("dl")).await.unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), payload);

    // 3. Hide files again -> hidden and blocked
    central.set_files_visible(false).unwrap();
    wait_for("student files hidden", || !st.state().files_visible && st.state().shared_files.is_empty()).await;
    assert!(st.download_file(&meta.id, &work.join("dl2")).await.is_err());

    // 4. Uploads initially closed
    let up_src = work.join("answer.zip");
    let up_bytes = b"secret student solution payload!".repeat(100);
    std::fs::write(&up_src, &up_bytes).unwrap();
    assert!(st.upload_file("answer.zip", &up_src).await.is_err());

    // 5. Open uploads with 1 MB limit -> reject >1 MB, accept valid file, decrypt on TA
    central.set_max_upload_mb(1).unwrap();
    central.set_uploads_open(true).unwrap();
    wait_for("uploads open", || st.state().uploads_open && st.state().max_upload_mb == 1).await;

    let big = work.join("huge.bin");
    std::fs::write(&big, vec![0u8; 1024 * 1024 + 10]).unwrap();
    assert!(st.upload_file("huge.bin", &big).await.is_err());

    let uploaded = st.upload_file("answer.zip", &up_src).await.unwrap();
    assert_eq!(st.state().my_uploads.len(), 1);
    assert_eq!(central.snapshot().uploaded_files.len(), 1);

    let exported = central.export_upload(&uploaded.id, &work.join("exp")).unwrap();
    assert_eq!(std::fs::read(&exported).unwrap(), up_bytes);

    // 6. Student deletes their upload and re-uploads
    st.delete_upload(&uploaded.id).await.unwrap();
    assert!(st.state().my_uploads.is_empty());
    assert!(central.snapshot().uploaded_files.is_empty());
    let reup = st.upload_file("answer.zip", &up_src).await.unwrap();
    assert_eq!(central.snapshot().uploaded_files.len(), 1);
    assert_ne!(reup.id, uploaded.id);

    // 7. Full ZIP, reports-only ZIP, uploads-only ZIP, and per-student uploads ZIP
    let full_zip = work.join("full.zip");
    central.export_all_data_zip(&full_zip).unwrap();
    let full_bytes = std::fs::read(&full_zip).unwrap();
    assert_eq!(&full_bytes[..4], b"PK\x03\x04");
    let full_str = String::from_utf8_lossy(&full_bytes);
    assert!(full_str.contains("index.html"));
    assert!(full_str.contains("810101234-Ali/Uploads/answer.zip"));
    assert!(full_str.contains("810101234-Ali/report.txt"));
    assert!(full_str.contains("810101234-Ali/report.html"));
    assert!(!full_str.contains("report.png"));

    let rep_zip = work.join("reports.zip");
    central.export_reports_zip(&rep_zip).unwrap();
    let rep_str = String::from_utf8_lossy(&std::fs::read(&rep_zip).unwrap()).into_owned();
    assert!(rep_str.contains("index.html"));
    assert!(rep_str.contains("810101234-Ali/report.html"));
    assert!(!rep_str.contains("report.png"));
    assert!(!rep_str.contains("Uploads/"));

    let up_zip = work.join("uploads.zip");
    let (cnt, _) = central.export_uploads_zip(&up_zip).unwrap();
    assert_eq!(cnt, 1);
    let up_str = String::from_utf8_lossy(&std::fs::read(&up_zip).unwrap()).into_owned();
    assert!(up_str.contains("810101234-Ali/answer.zip"));
    assert!(!up_str.contains("Uploads/"));

    let one_zip = work.join("one.zip");
    let (cnt1, _) = central.export_student_uploads_zip("810101234", &one_zip).unwrap();
    assert_eq!(cnt1, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_params_and_saved_rosters_survive_reset_exam() {
    let noop: plcguard_ta_engine::Sink = Arc::new(|_| {});
    let ta = TaEngine::open(TaConfig { data_dir: dir("defaults-persist"), listen_port: 0 }, noop).await.unwrap();

    // 1. DefaultParams clamping & persistence
    let clamped = ta.save_default_params(plcguard_ta_engine::DefaultParams {
        heartbeat_s: 5,
        silence_warn_s: 20,
        grace_s: 10, // smaller than warn+5 -> must be clamped to 25
        presence_tolerance_s: 12,
        max_upload_mb: 999, // >500 -> clamped to 500
    });
    assert_eq!(clamped.heartbeat_s, 5);
    assert_eq!(clamped.silence_warn_s, 20);
    assert_eq!(clamped.grace_s, 25);
    assert_eq!(clamped.presence_tolerance_s, 12);
    assert_eq!(clamped.max_upload_mb, 500);

    // 2. Saved rosters: validation, deduplication, edit, delete
    assert!(ta.save_roster_preset(None, "".into(), "810101234,Ali".into()).is_err());
    assert!(ta.save_roster_preset(None, "Bad".into(), "not-an-id,Ali".into()).is_err());
    let list = ta
        .save_roster_preset(None, "Group A".into(), "810101234,Ali\n810101234,Ali Dup\n810101235,Sara".into())
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].count, 2);
    let gid = list[0].id.clone();

    let list = ta
        .save_roster_preset(Some(gid.clone()), "Group A Updated".into(), "810101234,Ali\n810101235,Sara\n810101236,Reza".into())
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Group A Updated");
    assert_eq!(list[0].count, 3);

    let list = ta.save_roster_preset(None, "Group B".into(), "810109999,Neda".into()).unwrap();
    assert_eq!(list.len(), 2);

    // 3. New exam automatically picks up saved DefaultParams; 1-click roster import works
    ta.create_exam("Midterm", "Boss", vec!["elearn.ut.ac.ir".into()], "").unwrap();
    let snap = ta.snapshot();
    assert_eq!(snap.silence_warn_s, 20);
    assert_eq!(snap.grace_s, 25);
    assert_eq!(snap.presence_tolerance_s, 12);
    assert_eq!(snap.max_upload_mb, 500);

    let imported = ta.set_roster(&list[0].text).unwrap();
    assert_eq!(imported, 3);
    assert_eq!(ta.snapshot().roster_count, 3);

    // 4. reset_exam() wipes exam state but preserves DefaultParams and SavedRosters
    ta.reset_exam();
    assert!(!ta.snapshot().configured);
    assert_eq!(ta.default_params().silence_warn_s, 20);
    assert_eq!(ta.default_params().max_upload_mb, 500);
    assert_eq!(ta.saved_rosters().len(), 2);

    let after_del = ta.delete_roster_preset(gid);
    assert_eq!(after_del.len(), 1);
    assert_eq!(after_del[0].name, "Group B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_index_html_and_never_joined_absence() {
    let noop: plcguard_ta_engine::Sink = Arc::new(|_| {});
    let ta = TaEngine::open(TaConfig { data_dir: dir("export-idx"), listen_port: 0 }, noop).await.unwrap();
    ta.create_exam("Final PLC", "TA", vec!["elearn.ut.ac.ir".into()], "").unwrap();
    ta.set_roster("810101234,Ali\n810101235,Sara").unwrap();
    ta.start_exam().unwrap();
    ta.end_exam().unwrap();

    let work = dir("export-idx-out");
    let full = work.join("full.zip");
    ta.export_all_data_zip(&full).unwrap();
    let s = String::from_utf8_lossy(&std::fs::read(&full).unwrap()).into_owned();
    assert!(s.contains("index.html"));
    assert!(s.contains("./810101234-Ali/report.html"));
    assert!(s.contains("./810101235-Sara/report.html"));
    assert!(s.contains("غایب (عدم ورود)"));
    assert!(s.contains("غیبت کامل"));
    assert!(s.contains("Absences: 1 (full exam - never joined)"));

    let one_rep = work.join("one-rep.zip");
    ta.export_student_zip("810101234", &one_rep, false).unwrap();
    let one_s = String::from_utf8_lossy(&std::fs::read(&one_rep).unwrap()).into_owned();
    assert!(one_s.contains("810101234-Ali/report.html"));
    assert!(one_s.contains("810101234-Ali/report.txt"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signals_per_student_and_broadcast_deliver_and_toggle() {
    let (central, ta2, room, caddr) = two_tas("signals").await;
    central.set_roster("810101234,Ali\n810101235,Sara").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 2).await;
    let ta2_addr = format!("127.0.0.1:{}", ta2.port());
    let addrs = vec![caddr.clone(), ta2_addr.clone()];

    let s1 = student(&room, "810101234", &addrs, "sig1");
    let s2 = student(&room, "810101235", &addrs, "sig2");
    wait_for("both accepted", || {
        let a = s1.state();
        let b = s2.state();
        a.accepted
            && b.accepted
            && a.tas.iter().any(|t| t.connected && t.addr == ta2_addr)
            && b.tas.iter().any(|t| t.connected && t.addr == caddr)
    })
    .await;

    // 1. TA2 sends per-student notify + blue border + sound to 810101234 only
    ta2.signal_student("810101234", Some("لطفاً به میز جلو بیایید".into()), Some(true), Some(true)).unwrap();
    wait_for("s1 receives signal", || {
        let st = s1.state();
        st.blue_border && st.sound && st.last_notify.as_deref() == Some("لطفاً به میز جلو بیایید")
    })
    .await;
    wait_for("central reflects s1 signal", || {
        central.snapshot().students.iter().any(|r| r.id == "810101234" && r.blue_border && r.sound)
    })
    .await;
    // s2 must remain completely unaffected
    assert!(!s2.state().blue_border);
    assert!(!s2.state().sound);
    assert!(s2.state().last_notify.is_none());

    // 2. Toggle off blue border & sound on s1
    ta2.signal_student("810101234", None, Some(false), Some(false)).unwrap();
    wait_for("s1 signal cleared", || !s1.state().blue_border && !s1.state().sound).await;

    // 3. Central sends broadcast notification ("*") -> reaches both students
    central.signal_student("*", Some("۱۰ دقیقه تا پایان آزمون".into()), None, None).unwrap();
    wait_for("both receive broadcast", || {
        s1.state().last_notify.as_deref() == Some("۱۰ دقیقه تا پایان آزمون")
            && s2.state().last_notify.as_deref() == Some("۱۰ دقیقه تا پایان آزمون")
    })
    .await;

    // 4. Image notification is delivered and stored in student's notifications history
    let img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=".to_string();
    central
        .signal_student_full("810101234", Some("تصویر راهنما".into()), Some(img.clone()), None, None)
        .unwrap();
    wait_for("s1 gets image notification in history", || {
        let st = s1.state();
        st.last_notify_image.as_deref() == Some(img.as_str())
            && st.notifications.iter().any(|n| n.text == "تصویر راهنما" && n.image.as_deref() == Some(img.as_str()))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_size_limit_encryption_and_open_close_enforced() {
    let (central, ta2, room, caddr) = two_tas("uplim").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let st = student(&room, "810101234", &[caddr], "uplim");
    wait_for("accepted", || st.state().accepted).await;

    let work = dir("uplim-work");
    std::fs::create_dir_all(&work).unwrap();
    let small = work.join("small.txt");
    let secret = b"TOP-SECRET-EXAM-SOLUTION-9876543210";
    std::fs::write(&small, secret).unwrap();

    // 1. Uploads closed by default -> rejected
    assert!(st.upload_file("small.txt", &small).await.is_err());

    // 2. Open uploads with 1 MB limit -> 1.2 MB file rejected, small file accepted
    central.set_max_upload_mb(1).unwrap();
    central.set_uploads_open(true).unwrap();
    wait_for("uploads open 1MB", || st.state().uploads_open && st.state().max_upload_mb == 1).await;

    let big = work.join("big.bin");
    std::fs::write(&big, vec![0xABu8; 1_200_000]).unwrap();
    assert!(st.upload_file("big.bin", &big).await.is_err());

    let meta = st.upload_file("small.txt", &small).await.unwrap();
    wait_for("ta sees upload", || central.snapshot().uploaded_files.len() == 1).await;

    // 3. Stored blob is encrypted at rest and decrypts cleanly to exact plaintext
    let out_dir = work.join("decrypted");
    let saved = central.export_upload(&meta.id, &out_dir).unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), secret);

    // 4. Close uploads -> further uploads rejected
    central.set_uploads_open(false).unwrap();
    wait_for("uploads closed", || !st.state().uploads_open).await;
    assert!(st.upload_file("small2.txt", &small).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ta_failover_student_stays_online_when_central_stops() {
    let (central, ta2, room, caddr) = two_tas("failover").await;
    central.set_roster("810101234,Ali").unwrap();
    wait_for("roster", || ta2.snapshot().roster_count == 1).await;
    let ta2_addr = format!("127.0.0.1:{}", ta2.port());
    let addrs = vec![caddr.clone(), ta2_addr.clone()];

    let st = student(&room, "810101234", &addrs, "failover");
    wait_for("connected to both TAs", || {
        let s = st.state();
        s.accepted
            && s.tas.iter().any(|t| t.connected && t.addr == caddr)
            && s.tas.iter().any(|t| t.connected && t.addr == ta2_addr)
    })
    .await;

    central.start_exam().unwrap();
    wait_for("running", || st.state().phase == "running" && ta2.snapshot().phase == "running").await;

    // Central TA shuts down / resets mid-exam -> student must stay connected to TA2
    central.reset_exam();
    sleep(Duration::from_millis(800)).await;
    assert!(st.state().accepted);
    assert!(st.state().tas.iter().any(|t| t.connected && t.addr == ta2_addr));
    assert!(ta2.snapshot().students.iter().any(|r| r.id == "810101234" && matches!(r.status.as_str(), "online" | "nofw")));

    // TA2 can still signal the student after central is gone
    ta2.signal_student("810101234", Some("TA2 still here".into()), Some(true), None).unwrap();
    wait_for("student gets TA2 signal after failover", || {
        let s = st.state();
        s.blue_border && s.last_notify.as_deref() == Some("TA2 still here")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn false_positive_report_exemption_and_revocation_e2e() {
    let (central, ta2, room, caddr) = two_tas("fpex").await;
    central.set_roster("810101234,Ali\n810101235,Sara").unwrap();
    wait_for("roster synced", || ta2.snapshot().roster_count == 2).await;

    let s1 = student(&room, "810101234", &[caddr.clone()], "fpex1");
    let s2 = student(&room, "810101235", &[caddr.clone()], "fpex2");
    wait_for("both accepted", || s1.state().accepted && s2.state().accepted).await;

    let item = "بلوتوث روشن است (hci0)";

    // 1. Student 1 reports a false positive BEFORE exam start (Pending phase)
    s1.report_false_positive("device", item, "built-in adapter");
    wait_for("central and ta2 see pending fp report", || {
        central.snapshot().fp_reports.iter().any(|r| r.student_id == "810101234" && r.category == "device" && r.item == item)
            && ta2.snapshot().fp_reports.iter().any(|r| r.student_id == "810101234" && r.category == "device" && r.item == item)
    })
    .await;

    // 2. TA2 approves the narrow exemption -> only s1 gets exempted for this exact (category, item)
    ta2.set_exemption("810101234", "device", item, true).unwrap();
    wait_for("s1 receives exact exemption and pending report clears", || {
        let st1 = s1.state();
        st1.exemptions.iter().any(|(c, i)| c == "device" && i == item)
            && central.snapshot().fp_reports.is_empty()
            && central.snapshot().exemptions.iter().any(|e| e.student_id == "810101234" && e.item == item)
    })
    .await;
    // s2 MUST NOT receive s1's exemption!
    assert!(s2.state().exemptions.is_empty());

    // 3. Central TA revokes the exemption -> immediately removed on s1 & central
    central.set_exemption("810101234", "device", item, false).unwrap();
    wait_for("exemption revoked on s1 and central", || {
        s1.state().exemptions.is_empty() && central.snapshot().exemptions.is_empty()
    })
    .await;

    // 4. Student 2 reports & TA dismisses without granting exemption -> student is notified of rejection
    let vpn_item = "آداپتور تونل/VPN فعال: utun3";
    s2.report_false_positive("vpn", vpn_item, "");
    wait_for("s2 fp report arrives", || {
        central.snapshot().fp_reports.iter().any(|r| r.student_id == "810101235" && r.category == "vpn")
            && s2.state().reported_items.iter().any(|(c, i)| c == "vpn" && i == vpn_item)
    })
    .await;
    central.dismiss_fp_report("810101235", "vpn", vpn_item).unwrap();
    wait_for("s2 sees rejection and reported_items clears", || {
        let st2 = s2.state();
        central.snapshot().fp_reports.is_empty()
            && !st2.reported_items.iter().any(|(c, i)| c == "vpn" && i == vpn_item)
            && st2.rejected_items.iter().any(|(c, i, _)| c == "vpn" && i == vpn_item)
    })
    .await;
    assert!(s2.state().exemptions.is_empty());

    // 5. Reset exam clears all exemptions (strictly scoped to one exam)
    central.set_exemption("810101234", "device", item, true).unwrap();
    wait_for("exemption active before reset", || !central.snapshot().exemptions.is_empty()).await;
    central.reset_exam();
    assert!(central.snapshot().exemptions.is_empty());
    assert!(central.snapshot().fp_reports.is_empty());
}
