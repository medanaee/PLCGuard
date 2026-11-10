//! Safe self-test of the system firewall. Run it from an ADMINISTRATOR terminal:
//!
//!     cargo run -p plcguard-student-engine --example fwtest
//!
//! It switches the firewall on for about 5 seconds, checks that a public address is blocked while an
//! allowed one still works, swaps the rules, and then drops everything again and checks that the
//! internet is back. New connections on this machine fail during those seconds.

use plcguard_student_engine::fw::{self, Firewall, Net, Rules};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

fn can_connect(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).is_ok()
}

fn check(name: &str, ok: bool, fails: &mut u32) {
    println!("{} {name}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        *fails += 1;
    }
}

fn main() {
    if !fw::is_admin() {
        println!("Not elevated: open an Administrator terminal (Linux/macOS: sudo) and run again.");
        std::process::exit(2);
    }
    fw::cleanup_leftovers();

    // Targets, resolved BEFORE the firewall goes on.
    let allowed: SocketAddr = ("example.com", 80).to_socket_addrs().ok().and_then(|mut a| a.find(|x| x.is_ipv4())).expect("resolve example.com (needs internet)");
    let blocked: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let mut fails = 0;

    check("before: allowed target reachable", can_connect(allowed), &mut fails);
    check("before: other target reachable", can_connect(blocked), &mut fails);

    let rules = Rules { allow: vec![Net::host(allowed.ip())], dns: fw::system_dns() };
    let mut f = match Firewall::enable(&rules) {
        Ok(f) => f,
        Err(e) => {
            println!("FAIL enable: {e}");
            std::process::exit(1);
        }
    };
    std::thread::sleep(Duration::from_millis(800));
    check("on: rules report active", f.active(), &mut fails);
    check("on: allowed target still reachable", can_connect(allowed), &mut fails);
    check("on: other target BLOCKED", !can_connect(blocked), &mut fails);

    // update: allow the other target instead
    let rules2 = Rules { allow: vec![Net::host(blocked.ip())], dns: rules.dns.clone() };
    check("update: swap of rules works", f.update(&rules2).is_ok(), &mut fails);
    std::thread::sleep(Duration::from_millis(500));
    check("update: previously blocked target now reachable", can_connect(blocked), &mut fails);
    check("update: previously allowed target now BLOCKED", !can_connect(allowed), &mut fails);

    drop(f); // the internet must come back by itself
    std::thread::sleep(Duration::from_millis(800));
    check("after drop: allowed target reachable again", can_connect(allowed), &mut fails);
    check("after drop: other target reachable again", can_connect(blocked), &mut fails);

    println!("{}", if fails == 0 { "ALL PASSED" } else { "SOME CHECKS FAILED" });
    std::process::exit(if fails == 0 { 0 } else { 1 });
}
