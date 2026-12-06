use crate::{Exam, Inner, PeerRow, PendingJoin, Signer};
use plcguard_core::crypto::{normalise_room_code, room_matches, student_key, verify, Identity, Nonce16, PubKey, Signed};
use plcguard_core::now_ms;
use plcguard_core::protocol::*;
use plcguard_core::wire::{read_frame, write_frame};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

type E = Box<dyn std::error::Error + Send + Sync>;
fn bail<T>(m: &str) -> Result<T, E> {
    Err(m.into())
}

// --------------------------------------------------------------- listener

pub async fn start_listener(inn: &Arc<Inner>, want: u16) -> Result<(), String> {
    let port = if want == 0 { DEFAULT_PORT } else { want };
    // Retry binding the fixed default port briefly (up to ~2.4s) so an elevated relaunch
    // cleanly reclaims port 47820 as soon as the previous non-elevated instance exits,
    // instead of falling back to a random ephemeral port (e.g. 34075).
    let mut bound = None;
    let attempts = if want == 0 { 12 } else { 1 };
    for i in 0..attempts {
        match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(_) if i + 1 < attempts => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(_) => break,
        }
    }
    let l = match bound {
        Some(l) => l,
        None => TcpListener::bind(("0.0.0.0", 0)).await.map_err(|e| e.to_string())?,
    };
    inn.port.store(l.local_addr().map_err(|e| e.to_string())?.port(), Ordering::Relaxed);
    let inn = inn.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, peer)) = l.accept().await else { continue };
            let inn = inn.clone();
            tokio::spawn(async move {
                let _ = handle_incoming(inn, s, peer).await;
            });
        }
    });
    Ok(())
}

async fn handle_incoming(inn: Arc<Inner>, mut s: TcpStream, peer: SocketAddr) -> Result<(), E> {
    let _ = s.set_nodelay(true);
    let first: Frame = timeout(Duration::from_secs(10), read_frame(&mut s)).await??;
    match first {
        Frame::StudentHello { client_nonce } => student_conn(inn, s, client_nonce, peer).await,
        f @ Frame::PeerHello { .. } => peer_conn(inn, s, Some(f), peer.to_string()).await,
        Frame::JoinRequest { ta_id, name, pubkey } => join_handler(inn, s, ta_id, name, pubkey).await,
        Frame::FileDownloadReq { student_id, file_id, auth_tag } => crate::files::handle_download(inn, s, student_id, file_id, auth_tag).await,
        Frame::FileUploadReq { student_id, name, size, upload_nonce, auth_tag } => {
            crate::files::handle_upload(inn, s, student_id, name, size, upload_nonce, auth_tag).await
        }
        Frame::FileDeleteReq { student_id, file_id, auth_tag } => crate::files::handle_delete_upload(inn, s, student_id, file_id, auth_tag).await,
        Frame::MyUploadsReq { student_id, auth_tag } => crate::files::handle_my_uploads(inn, s, student_id, auth_tag).await,
        _ => Ok(()),
    }
}

// ----------------------------------------------------------------- mDNS

pub fn start_mdns(inn: &Arc<Inner>, ex: &Exam) {
    use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
    use std::collections::HashMap;
    let Ok(d) = ServiceDaemon::new() else { return };
    let rc = normalise_room_code(&ex.room).to_lowercase();
    let mut props = HashMap::new();
    props.insert("rc".to_string(), rc.clone());
    props.insert("id".to_string(), ex.ta_id.clone());
    let port = inn.port.load(Ordering::Relaxed);
    if let Ok(info) = ServiceInfo::new(MDNS_SERVICE, &ex.ta_id, &format!("{}.local.", ex.ta_id), "", port, props) {
        let _ = d.register(info.enable_addr_auto());
    }
    if let Ok(rx) = d.browse(MDNS_SERVICE) {
        let (inn2, me, rt) = (inn.clone(), ex.ta_id.clone(), inn.rt.clone());
        std::thread::spawn(move || {
            while let Ok(ev) = rx.recv() {
                if let ServiceEvent::ServiceResolved(info) = ev {
                    let same = info.get_property_val_str("rc").map(|s| s.to_lowercase()) == Some(rc.clone());
                    let other = info.get_property_val_str("id").unwrap_or("").to_string();
                    // The lexically smaller id dials, so each pair has one initiator.
                    if same && !other.is_empty() && me < other {
                        for ip in info.get_addresses_v4() {
                            let _guard = rt.enter();
                            dial(&inn2, format!("{}:{}", ip, info.get_port()));
                        }
                    }
                }
            }
        });
    }
    *inn.mdns.lock().unwrap_or_else(|e| e.into_inner()) = Some(d);
}

/// Periodic UDP broadcast beacon on `DISCOVERY_UDP_PORT` (global + per-subnet directed broadcast)
/// so students find the TA even on networks where mDNS multicast (224.0.0.251:5353) is filtered.
pub fn start_udp_beacon(inn: &Arc<Inner>, ex: &Exam) {
    let inn = inn.clone();
    let ep = inn.epoch.load(Ordering::Relaxed);
    let rc = normalise_room_code(&ex.room).to_lowercase();
    let ta_id = ex.ta_id.clone();
    let rt = inn.rt.clone();
    rt.spawn(async move {
        let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else { return };
        let _ = sock.set_broadcast(true);
        let mut tick = tokio::time::interval(Duration::from_millis(1500));
        while inn.epoch.load(Ordering::Relaxed) == ep {
            tick.tick().await;
            let port = inn.port.load(Ordering::Relaxed);
            if port == 0 {
                continue;
            }
            let payload = format!("PLCGUARD|{rc}|{port}|{ta_id}");
            let bytes = payload.as_bytes();
            let _ = sock.send_to(bytes, ("255.255.255.255", DISCOVERY_UDP_PORT)).await;
            let mut sent = std::collections::HashSet::new();
            for (_, ip, prefix) in plcguard_student_engine::netwatch::local_ipv4_networks() {
                if let Some(bcast) = plcguard_student_engine::netwatch::directed_broadcast(ip, prefix) {
                    if sent.insert(bcast) {
                        let _ = sock.send_to(bytes, (bcast, DISCOVERY_UDP_PORT)).await;
                    }
                }
            }
        }
    });
}

// ------------------------------------------------------------ student side

async fn student_conn(inn: Arc<Inner>, s: TcpStream, cn: Nonce16, peer: SocketAddr) -> Result<(), E> {
    let ep = inn.epoch.load(Ordering::Relaxed);
    let Some(ex) = inn.exam() else { return bail("no exam") };
    let (mut rd, mut wr) = s.into_split();
    let ta_nonce = Nonce16::random();
    let proof = ex.signer.sign(CTX_SRV, &proof_bytes(&cn, &ta_nonce));
    write_frame(
        &mut wr,
        &Frame::ServerHello { root: ex.root, exam_id: ex.exam_id.clone(), ta_cert: ex.signer.cert(), ta_nonce, proof, ta_key: ex.signer.pubkey() },
    )
    .await?;

    // First envelope must be a valid Hello for this connection.
    let Frame::Env(hello) = timeout(Duration::from_secs(10), read_frame::<_, Frame>(&mut rd)).await?? else { return bail("expected hello") };
    let sid = hello.student_id.clone();
    if !valid_student_id(&sid) || hello.seq != 0 {
        return bail("bad hello");
    }
    let key = student_key(&ex.room, &sid);
    let msg = hello.decrypt(&key)?;
    let (host, os, nonce_ok, precise, student_ssid, student_bssid, student_hwid) = match msg {
        StudentMsg::Hello { ta_nonce: n, host, os, privileged, ssid, bssid, hwid, .. } => (host, os, n == ta_nonce, privileged, ssid, bssid, hwid),
        _ => return bail("expected hello"),
    };
    let Some(spub) = hello.session_pub else { return bail("no session key") };
    hello.check_sig(&spub)?;
    if !nonce_ok {
        return bail("replayed hello");
    }

    if inn.epoch.load(Ordering::Relaxed) != ep {
        return Ok(());
    }
    let in_roster = inn.roster.lock().unwrap_or_else(|e| e.into_inner()).1.iter().any(|r| r.id == sid);
    let roster_empty = inn.roster.lock().unwrap_or_else(|e| e.into_inner()).1.is_empty();
    let verdict = |ok: bool, reason: &str| {
        Frame::Auth(ex.signer.author(&TaPayload::Verdict { student_id: sid.clone(), session: hello.session.clone(), accepted: ok, reason: reason.into() }))
    };
    if !in_roster {
        let why = if roster_empty { "لیست دانشجوها هنوز بارگذاری نشده" } else { "شماره دانشجویی در لیست نیست" };
        write_frame(&mut wr, &verdict(false, why)).await?;
        inn.alert(&sid, "unknown", format!("تلاش با شماره‌ای که در لیست نیست ({})", peer.ip()), "warn");
        return Ok(());
    }

    // Enforce shared Wi-Fi network (SSID, e.g. UT-WiFi) with the central TA.
    let (required_ssid, required_bssid) = {
        let sp = inn.spec.lock().unwrap_or_else(|e| e.into_inner());
        (
            sp.as_ref().and_then(|(s, _)| s.required_ssid.clone()).filter(|x| !x.trim().is_empty()),
            sp.as_ref().and_then(|(s, _)| s.required_bssid.as_deref()).and_then(plcguard_student_engine::netwatch::normalize_bssid),
        )
    };
    if let Some(req_ssid) = required_ssid {
        let got = student_ssid.as_deref().map(str::trim).filter(|s| !s.is_empty());
        if got.map_or(true, |g| !g.eq_ignore_ascii_case(&req_ssid)) {
            let why = match got {
                None => format!("باید به وای‌فای «{req_ssid}» متصل باشید؛ وای‌فای شناسایی نشد"),
                Some(g) => format!("وای‌فای شما («{g}») با وای‌فای TA مرکزی («{req_ssid}») یکسان نیست"),
            };
            write_frame(&mut wr, &verdict(false, &why)).await?;
            inn.alert(
                &sid,
                "wrong_ap",
                format!("تلاش اتصال از وای‌فای متفاوت: {} (موردنیاز: {req_ssid})", got.unwrap_or("بدون وای‌فای")),
                "warn",
            );
            return Ok(());
        }
    }
    if let Some(req) = required_bssid {
        let got = student_bssid.as_deref().and_then(plcguard_student_engine::netwatch::normalize_bssid);
        if got.as_deref() != Some(req.as_str()) {
            let why = match &got {
                None => format!("باید به همان اکسس پوینت وای‌فای TA مرکزی ({req}) متصل باشید؛ وای‌فای شناسایی نشد"),
                Some(g) => format!("اکسس پوینت وای‌فای شما با TA مرکزی یکسان نیست (شما: {g}، موردنیاز: {req})"),
            };
            write_frame(&mut wr, &verdict(false, &why)).await?;
            inn.alert(
                &sid,
                "wrong_ap",
                format!("تلاش اتصال از اکسس پوینت متفاوت: {} (موردنیاز: {req})", got.as_deref().unwrap_or("بدون وای‌فای")),
                "warn",
            );
            return Ok(());
        }
    }

    // Enforce per-exam 1-to-1 lock between student_id and hardware ID (hwid) once the exam has started.
    // Before start (Pending), students may freely switch/fix their student ID; on start_exam, their latest laptop locks in.
    if !student_hwid.is_empty() && inn.phase() != Phase::Pending {
        let mut need_bind = false;
        let conflict: Option<String> = {
            let hs = inn.hwid_by_student.lock().unwrap_or_else(|e| e.into_inner());
            let sh = inn.student_by_hwid.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(bound_hw) = hs.get(&sid) {
                if bound_hw != &student_hwid {
                    Some("این شماره دانشجویی در این آزمون روی لپ‌تاپ دیگری قفل شده است".into())
                } else {
                    None
                }
            } else if let Some(other_sid) = sh.get(&student_hwid) {
                if other_sid != &sid {
                    Some(format!("این لپ‌تاپ در این آزمون به شماره دانشجویی دیگری ({other_sid}) قفل شده است"))
                } else {
                    None
                }
            } else {
                need_bind = true;
                None
            }
        };
        if let Some(why) = conflict {
            write_frame(&mut wr, &verdict(false, &why)).await?;
            inn.alert(&sid, "hwid_mismatch", format!("{why} ({host})"), "danger");
            return Ok(());
        }
        if need_bind {
            inn.synced_event(&sid, "hwid_bind", serde_json::json!({ "hwid": student_hwid }));
        }
    }

    // Reject simultaneous login with the same student ID from another device at ANY time (before or after exam start).
    let already_active = {
        let m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&sid).map_or(false, |rt| {
            let different_device = (!student_hwid.is_empty() && !rt.hwid.is_empty() && rt.hwid != student_hwid)
                || (rt.hwid.is_empty() && !rt.host.is_empty() && rt.host != host);
            rt.conns > 0 && !rt.session.is_empty() && rt.session != hello.session && different_device
        })
    };
    if already_active {
        let why = "این شماره دانشجویی هم‌اکنون روی دستگاه دیگری متصل است";
        write_frame(&mut wr, &verdict(false, why)).await?;
        inn.alert(&sid, "duplicate", format!("تلاش ورود هم‌زمان از دستگاه دوم رد شد ({host})"), "danger");
        return Ok(());
    }

    // Register the session; detect duplicates / restarts.
    let conn_id = inn.conn_ids.fetch_add(1, Ordering::Relaxed) + 1;
    let _ = conn_id;
    {
        let mut m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rt = m.entry(sid.clone()).or_default();
        if !rt.session.is_empty() && rt.session != hello.session {
            let recent = now_ms() - rt.last_seen_ms < 45_000;
            if recent && rt.conns > 0 && rt.host != host {
                rt.duplicate = true;
                drop(m);
                inn.alert(&sid, "duplicate", format!("دو دستگاه هم‌زمان با این شماره ({host})"), "danger");
            } else if inn.phase() != Phase::Paused {
                rt.restarts += 1;
                drop(m);
                inn.alert(&sid, "restart", "برنامه دانشجو دوباره اجرا شد".into(), "warn");
            } else {
                drop(m);
            }
            let mut m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let rt = m.entry(sid.clone()).or_default();
            rt.session = hello.session.clone();
        } else {
            rt.session = hello.session.clone();
        }
    }
    let warn_basic = {
        let mut m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rt = m.entry(sid.clone()).or_default();
        rt.host = host.clone();
        rt.os = os.clone();
        if !student_hwid.is_empty() {
            rt.hwid = student_hwid.clone();
        }
        rt.precise = precise;
        rt.app_closing = false; // a new session: the app is open again
        rt.conns += 1;
        let w = !precise && !rt.basic_alerted;
        if w {
            rt.basic_alerted = true;
        }
        w
    };
    if warn_basic {
        inn.alert(&sid, "basic", "حالت پایه: بدون دسترسی مدیر/Npcap، تشخیص دقیق نیست (VPN و پروکسی همچنان بررسی می‌شود)".into(), "warn");
    }
    inn.touch(&sid);
    inn.record_event(
        EventRecord {
            student_id: sid.clone(),
            session: hello.session.clone(),
            seq: 0,
            ts_ms: hello.ts_ms,
            recv_ms: now_ms(),
            via: ex.ta_id.clone(),
            kind: "hello".into(),
            data: serde_json::json!({ "host": host, "os": os, "ip": peer.ip().to_string(), "hwid": student_hwid }),
        },
        true,
    );

    write_frame(&mut wr, &verdict(true, "")).await?;
    let spec_a = inn.spec.lock().unwrap_or_else(|e| e.into_inner()).clone().map(|(_, a)| a);
    let state_a = inn.state.lock().unwrap_or_else(|e| e.into_inner()).auth.clone();
    let repo_a = inn.repo.lock().unwrap_or_else(|e| e.into_inner()).auth.clone();
    let ex_a: Vec<Authored> = inn
        .exemptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|(item, _)| item.student_id == sid)
        .map(|(_, a)| a.clone())
        .collect();
    for a in spec_a.into_iter().chain(state_a).chain(repo_a).chain(ex_a) {
        write_frame(&mut wr, &Frame::Auth(a)).await?;
    }

    let mut auth_rx = inn.auth_tx.subscribe();
    let (ftx, mut frx) = mpsc::channel::<Frame>(64);
    let reader = tokio::spawn(async move {
        while let Ok(f) = read_frame::<_, Frame>(&mut rd).await {
            if ftx.send(f).await.is_err() {
                break;
            }
        }
    });

    let ep = inn.epoch.load(Ordering::Relaxed);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let res: Result<(), E> = async {
        loop {
            tokio::select! {
                _ = tick.tick() => { if inn.epoch.load(Ordering::Relaxed) != ep { return Ok(()); } }
                f = frx.recv() => {
                    let Some(Frame::Env(env)) = f else { return Ok(()) };
                    if env.student_id != sid || env.session != hello.session { return bail("identity mismatch"); }
                    env.check_sig(&spub)?;
                    let msg = env.decrypt(&key)?;
                    inn.touch(&sid);
                    let persist = |kind: &str, data: serde_json::Value| {
                        inn.record_event(EventRecord {
                            student_id: sid.clone(), session: env.session.clone(), seq: env.seq, ts_ms: env.ts_ms,
                            recv_ms: now_ms(), via: ex.ta_id.clone(), kind: kind.into(), data }, true);
                    };
                    match msg {
                        StudentMsg::Heartbeat { .. } => {
                            let mut m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            let rt = m.entry(sid.clone()).or_default();
                            if env.seq <= rt.last_hb_seq && rt.session == env.session { continue; }
                            rt.last_hb_seq = env.seq;
                        }
                        StudentMsg::Violation { ip, port, process, pid, detail, domain } => {
                            persist("violation", serde_json::json!({ "ip": ip, "port": port, "process": process, "pid": pid, "detail": detail, "domain": domain }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::OverlayShown { reason } => {
                            persist("overlay", serde_json::json!({ "reason": reason }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::AppClosing => {
                            persist("app_closing", serde_json::json!({}));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::Firewall { active, detail } => {
                            persist("firewall", serde_json::json!({ "active": active, "detail": detail }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::SelfTest { passed, detail } => {
                            persist("selftest", serde_json::json!({ "passed": passed, "detail": detail }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::NetChange { detail } => {
                            persist("netchange", serde_json::json!({ "detail": detail }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::OfflineRequest { reason } => {
                            persist("offline_request", serde_json::json!({ "reason": reason }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::FalsePositiveReport { category, item, note } => {
                            persist("fp_report", serde_json::json!({ "category": category, "item": item, "note": note }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::OfflineLog { blob, entries } => {
                            persist("offline_log", serde_json::json!({ "blob": data_encoding::HEXLOWER.encode(&blob.0), "entries": entries }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::FinalLog { total_conns, violations, entries } => {
                            persist("final_log", serde_json::json!({ "total_conns": total_conns, "violations": violations, "entries": entries }));
                            write_frame(&mut wr, &Frame::Ack { session: env.session.clone(), upto: env.seq }).await?;
                        }
                        StudentMsg::Hello { .. } => {}
                    }
                }
                a = auth_rx.recv() => {
                    if let Ok(a) = a {
                        // Students never need the roster.
                        let skip = a.body.payload.contains("\"t\":\"roster\"");
                        if !skip { write_frame(&mut wr, &Frame::Auth(a)).await?; }
                    }
                }
            }
        }
    }
    .await;
    reader.abort();
    {
        let mut m = inn.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rt) = m.get_mut(&sid) {
            rt.conns = rt.conns.saturating_sub(1);
        }
    }
    inn.dirty();
    res
}

// --------------------------------------------------------------- TA ↔ TA

pub fn dial(inn: &Arc<Inner>, addr: String) {
    if !inn.dialing.lock().unwrap_or_else(|e| e.into_inner()).insert(addr.clone()) {
        return;
    }
    let inn = inn.clone();
    let ep = inn.epoch.load(Ordering::Relaxed);
    let rt = inn.rt.clone();
    rt.spawn(async move {
        while inn.epoch.load(Ordering::Relaxed) == ep {
            if let Ok(Ok(s)) = timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
                let _ = s.set_nodelay(true);
                let _ = peer_conn(inn.clone(), s, None, addr.clone()).await;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

fn check_ta(root: &PubKey, exam_id: &str, cert: &Option<Signed>, key: &PubKey) -> Result<(String, String), E> {
    match cert {
        None => {
            if key != root {
                return bail("untrusted key");
            }
            Ok(("central".into(), "مرکز".into()))
        }
        Some(c) => {
            if c.signer != *root {
                return bail("cert not from root");
            }
            let cert: Cert = c.open(CTX_CERT)?;
            if cert.pubkey != *key || cert.exam_id != exam_id {
                return bail("cert mismatch");
            }
            Ok((cert.ta_id, cert.name))
        }
    }
}

async fn peer_conn(inn: Arc<Inner>, mut s: TcpStream, first: Option<Frame>, addr: String) -> Result<(), E> {
    let Some(ex) = inn.exam() else { return bail("no exam") };
    // ---- mutual authentication
    let (peer_id, peer_name) = if let Some(Frame::PeerHello { cert, ta_key, nonce: n1 }) = first {
        let who = check_ta(&ex.root, &ex.exam_id, &cert, &ta_key)?;
        let n2 = Nonce16::random();
        let proof = ex.signer.sign(CTX_PEER, &proof_bytes(&n1, &n2));
        write_frame(&mut s, &Frame::PeerReply { cert: ex.signer.cert(), ta_key: ex.signer.pubkey(), nonce: n2, proof }).await?;
        let Frame::PeerProof { proof } = timeout(Duration::from_secs(10), read_frame::<_, Frame>(&mut s)).await?? else { return bail("no proof") };
        verify(&ta_key, CTX_PEER, &proof_bytes(&n2, &n1), &proof)?;
        who
    } else {
        let n1 = Nonce16::random();
        write_frame(&mut s, &Frame::PeerHello { cert: ex.signer.cert(), ta_key: ex.signer.pubkey(), nonce: n1 }).await?;
        let Frame::PeerReply { cert, ta_key, nonce: n2, proof } = timeout(Duration::from_secs(10), read_frame::<_, Frame>(&mut s)).await?? else {
            return bail("no reply")
        };
        let who = check_ta(&ex.root, &ex.exam_id, &cert, &ta_key)?;
        verify(&ta_key, CTX_PEER, &proof_bytes(&n1, &n2), &proof)?;
        write_frame(&mut s, &Frame::PeerProof { proof: ex.signer.sign(CTX_PEER, &proof_bytes(&n2, &n1)) }).await?;
        who
    };
    if peer_id == ex.ta_id {
        return bail("self");
    }
    {
        let mut p = inn.peers.lock().unwrap_or_else(|e| e.into_inner());
        if p.contains_key(&peer_id) {
            return bail("already linked");
        }
        p.insert(peer_id.clone(), PeerRow { ta_id: peer_id.clone(), name: peer_name, addr });
    }
    inn.dirty();

    let (mut rd, mut wr) = s.into_split();
    let mut live = inn.live_tx.subscribe();
    let mut auth = inn.auth_tx.subscribe();
    let mut libs = inn.lib_tx.subscribe();
    let (ftx, mut frx) = mpsc::channel::<Frame>(256);
    let reader = tokio::spawn(async move {
        while let Ok(f) = read_frame::<_, Frame>(&mut rd).await {
            if ftx.send(f).await.is_err() {
                break;
            }
        }
    });

    let res: Result<(), E> = async {
        // initial state exchange
        let have0 = inn.store.lock().unwrap_or_else(|e| e.into_inner()).have();
        write_frame(&mut wr, &Frame::Sync { have: have0 }).await?;
        let mut stored: Vec<Authored> = vec![];
        let sa = inn.spec.lock().unwrap_or_else(|e| e.into_inner()).clone().map(|(_, a)| a);
        stored.extend(sa);
        let ra = inn.roster.lock().unwrap_or_else(|e| e.into_inner()).2.clone();
        stored.extend(ra);
        let ta = inn.state.lock().unwrap_or_else(|e| e.into_inner()).auth.clone();
        stored.extend(ta);
        let rep = inn.repo.lock().unwrap_or_else(|e| e.into_inner()).auth.clone();
        stored.extend(rep);
        for a in stored {
            write_frame(&mut wr, &Frame::Auth(a)).await?;
        }
        let all_lib = inn.store.lock().unwrap_or_else(|e| e.into_inner()).lib_all();
        write_frame(&mut wr, &Frame::Library { entries: all_lib }).await?;
        let ep = inn.epoch.load(Ordering::Relaxed);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = tick.tick() => { if inn.epoch.load(Ordering::Relaxed) != ep { return Ok(()); } }
                f = frx.recv() => match f {
                    None => return Ok(()),
                    Some(Frame::Sync { have }) => {
                        let mine = inn.store.lock().unwrap_or_else(|e| e.into_inner()).have();
                        for m in mine {
                            let same = have.iter().any(|h| h.student_id == m.student_id && h.session == m.session && h.count == m.count);
                            if !same {
                                let evs = inn.store.lock().unwrap_or_else(|e| e.into_inner()).session_events(&m.student_id, &m.session);
                                for chunk in evs.chunks(400) {
                                    write_frame(&mut wr, &Frame::Events(chunk.to_vec())).await?;
                                }
                            }
                        }
                    }
                    Some(Frame::Events(v)) => { for e in v { inn.record_event(e, true); } }
                    Some(Frame::Live(e)) => { inn.record_event(e, true); }
                    Some(Frame::Auth(a)) => { inn.accept_authored(&a); }
                    Some(Frame::Library { entries }) => {
                        let changed: Vec<LibEntry> = {
                            let st = inn.store.lock().unwrap_or_else(|e| e.into_inner());
                            entries.into_iter().filter(|e| st.lib_apply(e)).collect()
                        };
                        if !changed.is_empty() { let _ = inn.lib_tx.send(changed); }
                    }
                    Some(_) => {}
                },
                e = live.recv() => if let Ok(e) = e {
                    if e.via != peer_id { write_frame(&mut wr, &Frame::Live(e)).await?; }
                },
                a = auth.recv() => if let Ok(a) = a { write_frame(&mut wr, &Frame::Auth(a)).await?; },
                l = libs.recv() => if let Ok(l) = l { write_frame(&mut wr, &Frame::Library { entries: l }).await?; },
            }
        }
    }
    .await;
    reader.abort();
    inn.peers.lock().unwrap_or_else(|e| e.into_inner()).remove(&peer_id);
    inn.dirty();
    res
}

// ----------------------------------------------------------- TA enrolment

async fn join_handler(inn: Arc<Inner>, mut s: TcpStream, ta_id: String, name: String, pubkey: PubKey) -> Result<(), E> {
    use tokio::io::AsyncReadExt;
    let Some(ex) = inn.exam() else { return bail("no exam") };
    let Signer::Root(root) = &ex.signer else {
        write_frame(&mut s, &Frame::JoinDenied).await?;
        return Ok(());
    };
    let (tx, rx) = oneshot::channel();
    inn.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(ta_id.clone(), PendingJoin { name: name.clone(), pubkey, decide: Some(tx) });
    inn.dirty();
    write_frame(&mut s, &Frame::JoinPending).await?;
    let mut eof_buf = [0u8; 8];
    let decision = tokio::select! {
        r = timeout(Duration::from_secs(15 * 60), rx) => match r {
            Ok(Ok(true)) => Some(true),
            _ => Some(false),
        },
        // If the joining TA cancels and drops the TCP connection, immediately clear the pending entry.
        _ = s.read(&mut eof_buf) => None,
    };
    inn.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&ta_id);
    inn.dirty();
    match decision {
        Some(true) => {
            let cert = Signed::new(root, CTX_CERT, &Cert { ta_id, name, pubkey, exam_id: ex.exam_id.clone() });
            write_frame(&mut s, &Frame::JoinGranted { root: ex.root, exam_id: ex.exam_id.clone(), cert }).await?;
        }
        Some(false) => {
            let _ = write_frame(&mut s, &Frame::JoinDenied).await;
        }
        None => {}
    }
    Ok(())
}

/// Auto-discovers and connects to the central TA for `room` using both UDP broadcast beacons
/// (`DISCOVERY_UDP_PORT`) and mDNS (`MDNS_SERVICE`), trying EVERY discovered non-loopback IPv4
/// candidate (so Docker/libvirt IPs on Linux never prevent connecting to the real Wi-Fi/LAN IP).
async fn discover_and_connect_central(
    room: &str,
    cancel: &mut oneshot::Receiver<()>,
) -> Result<(TcpStream, String), E> {
    let want_rc = normalise_room_code(room).to_lowercase();
    if want_rc.is_empty() {
        return bail("کد اتاق نامعتبر است");
    }

    let (cand_tx, mut cand_rx) = mpsc::channel::<String>(32);

    // 1. UDP beacon listener — `from.ip()` is always the real routable LAN IP that reached us!
    let udp_tx = cand_tx.clone();
    let udp_rc = want_rc.clone();
    let udp_task = tokio::spawn(async move {
        let Ok(sock) = tokio::net::UdpSocket::bind(("0.0.0.0", DISCOVERY_UDP_PORT)).await else { return };
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let Ok(text) = std::str::from_utf8(&buf[..n]) else { continue };
            let parts: Vec<&str> = text.trim().split('|').collect();
            if parts.len() >= 4 && parts[0] == "PLCGUARD" {
                let rc = normalise_room_code(parts[1]).to_lowercase();
                let port: u16 = parts[2].parse().unwrap_or(DEFAULT_PORT);
                let ta_id = parts[3];
                if rc == udp_rc && ta_id == "central" {
                    let _ = udp_tx.send(format!("{}:{}", from.ip(), port)).await;
                }
            }
        }
    });

    // 2. mDNS listener — sends ALL non-loopback/non-link-local IPv4 addresses (not just `.next()`!)
    let mdns_tx = cand_tx.clone();
    let mdns_rc = want_rc.clone();
    let mdns_daemon = mdns_sd::ServiceDaemon::new().ok();
    if let Some(ref d) = mdns_daemon {
        if let Ok(rx) = d.browse(MDNS_SERVICE) {
            std::thread::spawn(move || {
                while let Ok(ev) = rx.recv() {
                    if let mdns_sd::ServiceEvent::ServiceResolved(info) = ev {
                        let same = info.get_property_val_str("rc").map(|s| s.to_lowercase()) == Some(mdns_rc.clone());
                        let id = info.get_property_val_str("id").unwrap_or("");
                        if same && id == "central" {
                            for ip in info.get_addresses_v4() {
                                if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
                                    continue;
                                }
                                let _ = mdns_tx.blocking_send(format!("{}:{}", ip, info.get_port()));
                            }
                        }
                    }
                }
            });
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(14);
    let mut tried = std::collections::HashSet::<String>::new();
    let mut last_err: Option<String> = None;

    let res: Result<(TcpStream, String), E> = loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break match last_err {
                Some(e) => bail(&format!("اتصال به TA مرکزی ناموفق بود ({e})؛ آدرس IP را دستی بررسی کنید")),
                None => bail("TA مرکزی در شبکه محلی پیدا نشد؛ در صورت متفاوت بودن شبکه، آدرس IP را دستی وارد کنید"),
            };
        }
        let rem = deadline - now;
        let next_cand = tokio::select! {
            _ = &mut *cancel => break bail("درخواست عضویت لغو شد"),
            c = timeout(rem, cand_rx.recv()) => match c {
                Ok(Some(addr)) => addr,
                _ => break bail("TA مرکزی در شبکه محلی پیدا نشد؛ در صورت متفاوت بودن شبکه، آدرس IP را دستی وارد کنید"),
            },
        };
        if !tried.insert(next_cand.clone()) {
            continue;
        }
        let conn = tokio::select! {
            _ = &mut *cancel => break bail("درخواست عضویت لغو شد"),
            c = timeout(Duration::from_secs(3), TcpStream::connect(&next_cand)) => c,
        };
        match conn {
            Ok(Ok(stream)) => break Ok((stream, next_cand)),
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some(format!("timeout connecting to {next_cand}")),
        }
    };

    udp_task.abort();
    if let Some(d) = mdns_daemon {
        let _ = d.shutdown();
    }
    res
}

pub async fn join(inn: &Arc<Inner>, room: &str, addr: &str, name: &str, mut cancel: oneshot::Receiver<()>) -> Result<(Exam, String), String> {
    let _ = inn;
    let r: Result<(Exam, String), E> = async {
        let (mut s, resolved_addr) = if addr.trim().is_empty() {
            discover_and_connect_central(room, &mut cancel).await?
        } else {
            let target = addr.trim().to_string();
            let stream = tokio::select! {
                _ = &mut cancel => return bail("درخواست عضویت لغو شد"),
                c = timeout(Duration::from_secs(5), TcpStream::connect(&target)) => c??,
            };
            (stream, target)
        };
        let id = Identity::generate();
        let ta_id = format!("ta-{}", &Nonce16::random().to_hex()[..6]);
        write_frame(&mut s, &Frame::JoinRequest { ta_id: ta_id.clone(), name: name.into(), pubkey: id.pubkey() }).await?;
        loop {
            let frame = tokio::select! {
                _ = &mut cancel => return bail("درخواست عضویت لغو شد"),
                f = timeout(Duration::from_secs(16 * 60), read_frame::<_, Frame>(&mut s)) => f??,
            };
            match frame {
                Frame::JoinPending => continue,
                Frame::JoinDenied => return bail("مرکز درخواست را رد کرد"),
                Frame::JoinGranted { root, exam_id, cert } => {
                    if !room_matches(room, &root) {
                        return bail("کد اتاق با مرکز نمی‌خواند");
                    }
                    let c: Cert = cert.open(CTX_CERT)?;
                    if cert.signer != root || c.pubkey != id.pubkey() || c.exam_id != exam_id {
                        return bail("گواهی نامعتبر");
                    }
                    return Ok((
                        Exam {
                            room: plcguard_core::crypto::room_code(&root),
                            exam_id,
                            root,
                            signer: Signer::Ta { id, cert },
                            is_central: false,
                            ta_id,
                            ta_name: name.into(),
                        },
                        resolved_addr,
                    ));
                }
                _ => return bail("پاسخ نامعتبر"),
            }
        }
    }
    .await;
    r.map_err(|e| e.to_string())
}
