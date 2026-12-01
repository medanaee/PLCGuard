//! Load test: N students (default 100) against a central TA and a second TA, all in this process,
//! over real TCP connections on localhost. Run in release mode:
//!
//!     cargo run --release -p plcguard-ta-engine --example loadtest -- 100
//!
//! Every student is the real engine (handshake, encryption, signatures, heartbeats) with the local
//! monitors switched off (`light`), so the numbers show what the TAs have to carry.

use plcguard_student_engine::{StudentConfig, StudentEngine};
use plcguard_ta_engine::{Snapshot, TaConfig, TaEngine};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};

fn dir(n: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("plcguard-load-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

async fn until<F: Fn() -> bool>(timeout: Duration, f: F) -> Option<Duration> {
    let t = Instant::now();
    while t.elapsed() < timeout {
        if f() {
            return Some(t.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

fn fmt(d: Option<Duration>) -> String {
    d.map_or("TIMEOUT".into(), |d| format!("{:.2}s", d.as_secs_f64()))
}

struct Meter {
    sys: System,
    pid: Pid,
}
impl Meter {
    fn new() -> Self {
        let mut sys = System::new();
        let pid = Pid::from_u32(std::process::id());
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        Meter { sys, pid }
    }
    /// (cpu % of one core since the last call, resident MB)
    fn read(&mut self) -> (f32, u64) {
        self.sys.refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        self.sys.process(self.pid).map_or((0.0, 0), |p| (p.cpu_usage(), p.memory() / 1_048_576))
    }
}

fn online(s: &Snapshot, n: usize) -> bool {
    s.students.iter().filter(|x| x.last_seen_ms > 0).count() >= n
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
    let n: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(100);
    let noop: plcguard_ta_engine::Sink = Arc::new(|_| {});
    println!("== load test: {n} students, 2 TAs (central + one more), localhost ==");

    let central = Arc::new(TaEngine::open(TaConfig { data_dir: dir("c"), listen_port: 0 }, noop.clone()).await.unwrap());
    let room = central.create_exam("load", "", vec!["elearn.ut.ac.ir".into()], "").unwrap();
    let caddr = format!("127.0.0.1:{}", central.port());
    let ta2 = Arc::new(TaEngine::open(TaConfig { data_dir: dir("t"), listen_port: 0 }, noop).await.unwrap());
    let (t2, r2, a2) = (ta2.clone(), room.clone(), caddr.clone());
    let j = tokio::spawn(async move { t2.join_exam(&r2, &a2, "TA Two").await });
    until(Duration::from_secs(10), || !central.snapshot().pending.is_empty()).await.expect("join request");
    let id = central.snapshot().pending[0].ta_id.clone();
    central.decide_join(&id, true);
    j.await.unwrap().unwrap();
    until(Duration::from_secs(10), || ta2.snapshot().peers.len() == 1).await.expect("peer link");

    let ids: Vec<String> = (1..=n).map(|i| format!("81{:07}", i)).collect();
    let roster: String = ids.iter().map(|i| format!("{i},دانشجو {i}")).collect::<Vec<_>>().join("\n");
    central.set_roster(&roster).unwrap();
    until(Duration::from_secs(10), || ta2.snapshot().roster_count == n).await.expect("roster sync");
    let mut meter = Meter::new();
    let _ = meter.read();

    // ---- 1. everybody walks in at the same moment
    let addrs = vec![caddr.clone(), format!("127.0.0.1:{}", ta2.port())];
    let t0 = Instant::now();
    let students: Vec<StudentEngine> = ids
        .iter()
        .map(|id| {
            StudentEngine::start(
                StudentConfig { room_code: room.clone(), student_id: id.clone(), manual_addrs: addrs.clone(), app_ver: "load".into(), data_dir: dir("s"), light: true, ..Default::default() },
                Arc::new(|_| {}),
            )
            .unwrap()
        })
        .collect();
    println!("started {n} clients in {:.2}s", t0.elapsed().as_secs_f64());
    let half = until(Duration::from_secs(120), || central.snapshot().students.iter().filter(|x| x.last_seen_ms > 0).count() * 2 >= n).await;
    let all_c = until(Duration::from_secs(120), || online(&central.snapshot(), n)).await;
    let all_t = until(Duration::from_secs(120), || online(&ta2.snapshot(), n)).await;
    let all_s = until(Duration::from_secs(120), || students.iter().all(|s| s.state().accepted && s.state().tas.iter().filter(|t| t.connected).count() == 2)).await;
    let (cpu, mem) = meter.read();
    println!("1. JOIN STORM   50% seen by central: {} | all seen by central: {} | all seen by TA2: {} | all clients accepted by both TAs: {}", fmt(half), fmt(all_c), fmt(all_t), fmt(all_s));
    println!("                process: cpu {cpu:.0}% of one core, {mem} MB");

    // ---- 2. steady state: heartbeats only
    let _ = meter.read();
    tokio::time::sleep(Duration::from_secs(15)).await;
    let (cpu, mem) = meter.read();
    let mut worst = Duration::ZERO;
    let mut total = Duration::ZERO;
    let runs = 20;
    for _ in 0..runs {
        let t = Instant::now();
        let s = central.snapshot();
        std::hint::black_box(&s);
        let d = t.elapsed();
        total += d;
        worst = worst.max(d);
    }
    let json = serde_json::to_vec(&central.snapshot()).unwrap().len();
    let ok = central.snapshot().students.iter().filter(|x| x.status == "online").count();
    println!("2. STEADY 15s   online on central: {ok}/{n} | cpu {cpu:.0}% of one core, {mem} MB");
    println!("                snapshot(): avg {:.2} ms, worst {:.2} ms | UI payload {:.1} KB, sent ~2.5x per second", total.as_secs_f64() * 1000.0 / runs as f64, worst.as_secs_f64() * 1000.0, json as f64 / 1024.0);

    // ---- 3. the exam starts
    let t = Instant::now();
    central.start_exam().unwrap();
    let started = until(Duration::from_secs(60), || students.iter().all(|s| s.state().phase == "running")).await;
    let _ = t;
    println!("3. EXAM START   every client running: {}", fmt(started));

    // ---- 4. all of them are caught at the same moment
    let t = Instant::now();
    for s in &students {
        s.inject_violation("load: simultaneous violation");
    }
    let c_seen = until(Duration::from_secs(120), || central.snapshot().students.iter().map(|x| x.violations as usize).sum::<usize>() >= n).await;
    let t_seen = until(Duration::from_secs(120), || ta2.snapshot().students.iter().map(|x| x.violations as usize).sum::<usize>() >= n).await;
    let red_c = central.snapshot().students.iter().filter(|x| x.status == "violation").count();
    let (cpu, mem) = meter.read();
    println!("4. VIOLATION BURST ({n} at once)  central saw all: {} | TA2 saw all: {} | rows red on central: {red_c}/{n} | alerts kept: {}", fmt(c_seen), fmt(t_seen), central.snapshot().alerts.len());
    println!("                took {:.2}s total | cpu {cpu:.0}%, {mem} MB", t.elapsed().as_secs_f64());

    // ---- 5. a TA closes every red frame
    let t = Instant::now();
    central.clear_overlay(None).unwrap();
    let cleared = until(Duration::from_secs(60), || students.iter().all(|s| s.state().overlay.is_none())).await;
    let _ = t;
    println!("5. CLEAR ALL RED  every frame gone: {}", fmt(cleared));

    // ---- 6. the exam ends, every student sends its final log
    let t = Instant::now();
    central.end_exam().unwrap();
    let fin = until(Duration::from_secs(120), || students.iter().all(|s| s.state().finished)).await;
    let logs = until(Duration::from_secs(120), || central.export_csv("events").matches("final_log").count() >= n).await;
    let _ = t;
    println!("6. EXAM END     every client finished: {} | all {n} final logs stored on central: {}", fmt(fin), fmt(logs));

    let bad = [half, all_c, all_t, all_s, started, c_seen, t_seen, cleared, fin, logs].iter().filter(|x| x.is_none()).count();
    println!("{}", if bad == 0 { "RESULT: everything completed" } else { "RESULT: some steps TIMED OUT" });
}
