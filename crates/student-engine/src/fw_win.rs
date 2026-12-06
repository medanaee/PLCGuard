//! Windows Filtering Platform backend. All filters live in a *dynamic* session: they are
//! removed automatically when this process ends, however it ends.

use super::{parse_ips, run, Net, Rules};
use std::net::IpAddr;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::UI::Shell::IsUserAnAdmin;

/// Our own sub-layer: a Block here wins over every Permit of Windows Firewall or other software.
const SUBLAYER: GUID = GUID::from_u128(0x7c1e4b0a_9d2f_4c55_8a31_5e6f2a90b1d4);

const W_PERMIT: u8 = 10;
const W_BLOCK: u8 = 1;
const PROTO_UDP: u8 = 17;

pub struct Backend {
    engine: HANDLE,
    /// block-all filters (never change)
    fixed: Vec<u64>,
    /// permit filters (replaced on update)
    permits: Vec<u64>,
}
// The engine handle is only used behind &mut / drop.
unsafe impl Send for Backend {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

enum Cond {
    Remote(Net),
    RemotePort(u16),
    Proto(u8),
}

fn layers_v4() -> [GUID; 3] {
    [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4]
}
fn layers_v6() -> [GUID; 3] {
    [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6]
}

unsafe fn add_filter(h: HANDLE, layer: GUID, permit: bool, conds: &[Cond]) -> Result<u64, String> {
    let name = wide("PLCGuard");
    // storage that the condition values point to must outlive the call
    let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = vec![];
    let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = vec![];
    let mut fc: Vec<FWPM_FILTER_CONDITION0> = vec![];
    for c in conds {
        let mut x: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
        x.matchType = FWP_MATCH_EQUAL;
        match c {
            Cond::Remote(n) => {
                x.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                match n.ip {
                    IpAddr::V4(a) => {
                        let mask = if n.prefix == 0 { 0 } else { u32::MAX << (32 - n.prefix as u32) };
                        let mut b = Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(a), mask });
                        x.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        x.conditionValue.Anonymous.v4AddrMask = &mut *b;
                        v4.push(b);
                    }
                    IpAddr::V6(a) => {
                        let mut b = Box::new(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: n.prefix });
                        x.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        x.conditionValue.Anonymous.v6AddrMask = &mut *b;
                        v6.push(b);
                    }
                }
            }
            Cond::RemotePort(p) => {
                x.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                x.conditionValue.r#type = FWP_UINT16;
                x.conditionValue.Anonymous.uint16 = *p;
            }
            Cond::Proto(p) => {
                x.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                x.conditionValue.r#type = FWP_UINT8;
                x.conditionValue.Anonymous.uint8 = *p;
            }
        }
        fc.push(x);
    }
    let mut f: FWPM_FILTER0 = std::mem::zeroed();
    f.displayData.name = PWSTR(name.as_ptr() as *mut u16);
    f.layerKey = layer;
    f.subLayerKey = SUBLAYER;
    f.weight.r#type = FWP_UINT8;
    f.weight.Anonymous.uint8 = if permit { W_PERMIT } else { W_BLOCK };
    f.action.r#type = if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    f.numFilterConditions = fc.len() as u32;
    f.filterCondition = if fc.is_empty() { std::ptr::null_mut() } else { fc.as_mut_ptr() };
    let mut id = 0u64;
    let r = FwpmFilterAdd0(h, &f, None, Some(&mut id));
    if r != 0 {
        return Err(format!("FwpmFilterAdd0 خطا {r:#x}"));
    }
    Ok(id)
}

fn n(ip: &str, prefix: u8) -> Net {
    Net { ip: ip.parse().expect("literal"), prefix }
}

/// All permit filters for the given rules.
unsafe fn add_permits(h: HANDLE, r: &Rules) -> Result<Vec<u64>, String> {
    let mut ids = vec![];
    let fixed_v4 = [n("127.0.0.0", 8), n("224.0.0.0", 4), n("255.255.255.255", 32)];
    let fixed_v6 = [n("::1", 128), n("ff00::", 8), n("fe80::", 10)];
    for l in layers_v4() {
        for net in fixed_v4.iter() {
            ids.push(add_filter(h, l, true, &[Cond::Remote(*net)])?);
        }
        ids.push(add_filter(h, l, true, &[Cond::Proto(PROTO_UDP), Cond::RemotePort(67)])?); // DHCP
        for net in r.allow.iter().filter(|x| x.ip.is_ipv4()) {
            ids.push(add_filter(h, l, true, &[Cond::Remote(*net)])?);
        }
        for d in r.dns.iter().filter(|d| d.is_ipv4()) {
            ids.push(add_filter(h, l, true, &[Cond::Remote(Net::host(*d)), Cond::RemotePort(53)])?);
        }
    }
    for l in layers_v6() {
        for net in fixed_v6.iter() {
            ids.push(add_filter(h, l, true, &[Cond::Remote(*net)])?);
        }
        ids.push(add_filter(h, l, true, &[Cond::Proto(PROTO_UDP), Cond::RemotePort(547)])?); // DHCPv6
        for net in r.allow.iter().filter(|x| x.ip.is_ipv6()) {
            ids.push(add_filter(h, l, true, &[Cond::Remote(*net)])?);
        }
        for d in r.dns.iter().filter(|d| d.is_ipv6()) {
            ids.push(add_filter(h, l, true, &[Cond::Remote(Net::host(*d)), Cond::RemotePort(53)])?);
        }
    }
    Ok(ids)
}

impl Backend {
    pub fn enable(rules: &Rules) -> Result<Backend, String> {
        unsafe {
            let name = wide("PLCGuard");
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData.name = PWSTR(name.as_ptr() as *mut u16);
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut h = HANDLE::default();
            // 10 = RPC_C_AUTHN_WINNT
            let r = FwpmEngineOpen0(PCWSTR::null(), 10, None, Some(&session), &mut h);
            if r != 0 {
                return Err(format!("باز کردن موتور فیلتر ویندوز ممکن نشد ({r:#x}) — برنامه را با دسترسی مدیر اجرا کنید"));
            }
            let mut b = Backend { engine: h, fixed: vec![], permits: vec![] };
            let res = (|| -> Result<(), String> {
                let t = FwpmTransactionBegin0(h, 0);
                if t != 0 {
                    return Err(format!("FwpmTransactionBegin0 خطا {t:#x}"));
                }
                let inner = (|| -> Result<(), String> {
                    let sname = wide("PLCGuard");
                    let mut sl: FWPM_SUBLAYER0 = std::mem::zeroed();
                    sl.subLayerKey = SUBLAYER;
                    sl.displayData.name = PWSTR(sname.as_ptr() as *mut u16);
                    sl.weight = 0xFFFF;
                    let a = FwpmSubLayerAdd0(h, &sl, None);
                    if a != 0 {
                        return Err(format!("FwpmSubLayerAdd0 خطا {a:#x}"));
                    }
                    // block everything (lowest weight), then the permits above it
                    for l in layers_v4().into_iter().chain(layers_v6()) {
                        b.fixed.push(add_filter(h, l, false, &[])?);
                    }
                    // forwarded traffic (VMs behind NAT, internet sharing) never leaves
                    for l in [FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6] {
                        b.fixed.push(add_filter(h, l, false, &[])?);
                    }
                    b.permits = add_permits(h, rules)?;
                    Ok(())
                })();
                match inner {
                    Ok(()) => {
                        let c = FwpmTransactionCommit0(h);
                        if c != 0 {
                            return Err(format!("FwpmTransactionCommit0 خطا {c:#x}"));
                        }
                        Ok(())
                    }
                    Err(e) => {
                        let _ = FwpmTransactionAbort0(h);
                        Err(e)
                    }
                }
            })();
            match res {
                Ok(()) => Ok(b),
                Err(e) => {
                    let _ = FwpmEngineClose0(h);
                    b.engine = HANDLE::default();
                    Err(e)
                }
            }
        }
    }

    /// Atomically swaps the permit filters.
    pub fn update(&mut self, rules: &Rules) -> Result<(), String> {
        unsafe {
            let h = self.engine;
            if FwpmTransactionBegin0(h, 0) != 0 {
                return Err("FwpmTransactionBegin0 failed".into());
            }
            for id in self.permits.drain(..) {
                let _ = FwpmFilterDeleteById0(h, id);
            }
            match add_permits(h, rules) {
                Ok(ids) => {
                    self.permits = ids;
                    if FwpmTransactionCommit0(h) != 0 {
                        return Err("FwpmTransactionCommit0 failed".into());
                    }
                    Ok(())
                }
                Err(e) => {
                    let _ = FwpmTransactionAbort0(h);
                    Err(e)
                }
            }
        }
    }

    pub fn active(&self) -> bool {
        unsafe {
            let Some(id) = self.fixed.first() else { return false };
            let mut p: *mut FWPM_FILTER0 = std::ptr::null_mut();
            let r = FwpmFilterGetById0(self.engine, *id, &mut p);
            if r == 0 && !p.is_null() {
                let mut q = p as *mut std::ffi::c_void;
                FwpmFreeMemory0(&mut q);
                true
            } else {
                false
            }
        }
    }

    pub fn disable(&mut self) {
        unsafe {
            if self.engine != HANDLE::default() {
                let _ = FwpmEngineClose0(self.engine); // dynamic session: every filter goes with it
                self.engine = HANDLE::default();
            }
        }
    }
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

pub fn cleanup_leftovers() {} // dynamic session: nothing can be left behind
pub fn spawn_watchdog() {}
pub fn run_watchdog(_parent: u32) {}

pub fn system_dns() -> Vec<IpAddr> {
    run("powershell", &["-NoProfile", "-Command", "(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses }) -join ' '"])
        .map(|t| parse_ips(&t))
        .unwrap_or_default()
}
