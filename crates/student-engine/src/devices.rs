//! Detection and blocking of local file-transfer channels during an exam:
//! - Bluetooth (must be completely OFF; also blocks OBEX/file-transfer helpers)
//! - USB Mass Storage (flash drives, external disks)
//! - Phone USB Cable (MTP, PTP, ADB, RNDIS)
//! - LAN P2P file-transfer apps (LocalSend, KDE Connect, Warpinator)
//!
//! Crucial invariant: disabling a USB flash drive or phone cable blocks data transfer
//! immediately, while keeping the warning & violation ACTIVE until the student
//! physically unplugs the cable/flash drive.
//!
//! All temporary OS-level blocks (rfkill, disabled WPD/USBSTOR devices, Linux USB
//! `authorized=0`) are tracked and cleanly restored when the exam pauses, ends, or exits.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use sysinfo::{ProcessesToUpdate, System};

/// Transfer apps that are never allowed during an exam (Bluetooth OBEX, ADB, LAN file-sharing).
pub const TRANSFER_PROCS: &[&str] = &[
    "fsquirt",
    "obexd",
    "blueman-sendto",
    "adb",
    "scrcpy",
    "localsend",
    "localsend_app",
    "kdeconnectd",
    "kdeconnect-app",
    "kdeconnect-indicator",
    "warpinator",
    "gvfsd-mtp",
    "gvfsd-gphoto2",
];

#[derive(Default)]
#[allow(dead_code)]
struct LockdownState {
    blocked_bluetooth_linux: bool,
    /// Currently plugged-in Windows PnP devices we disabled: `InstanceId -> label`.
    disabled_win_pnp: HashMap<String, String>,
    /// All Windows PnP `InstanceId`s disabled during this exam (re-enabled on release).
    all_disabled_win_pnp_ids: HashSet<String>,
    /// Currently plugged-in Linux USB device dirs we de-authorized: `/sys/bus/usb/devices/<dev> -> label`.
    disabled_linux_usb: HashMap<String, String>,
}

static LOCKDOWN: LazyLock<Mutex<LockdownState>> = LazyLock::new(|| Mutex::new(LockdownState::default()));

/// Returns true if a detected device finding is a Bluetooth radio warning.
pub fn is_bluetooth_label(label: &str) -> bool {
    label.starts_with("بلوتوث")
}

/// Detects all active local transfer threats right now:
/// - Bluetooth radio ON
/// - Removable USB storage (flash drives / external disks) — including disabled ones still physically plugged in
/// - Connected phone via USB (MTP / PTP / ADB / RNDIS) — including disabled ones still physically plugged in
/// - Running transfer helper processes (fsquirt, obexd, adb, localsend, kdeconnect, etc.)
///
/// Each returned string is specific and deterministic so a TA can grant a narrow per-item
/// exemption if a specific built-in device causes a false positive.
pub fn detect_devices() -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |item: String| {
        if seen.insert(item.clone()) {
            found.push(item);
        }
    };

    // 1. Transfer helper processes (cross-platform)
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for p in sys.processes().values() {
        let raw = p.name().to_string_lossy().to_string();
        let low = raw.to_lowercase();
        let norm = low.strip_suffix(".exe").unwrap_or(&low);
        if TRANSFER_PROCS.iter().any(|&t| t == norm) {
            push(format!("برنامه انتقال فایل/کابل در حال اجرا: {raw}"));
        }
    }

    // 2. OS-specific Bluetooth, USB storage, and Phone MTP/PTP/ADB detection
    #[cfg(windows)]
    {
        for item in detect_windows_devices() {
            push(item);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for item in detect_linux_devices() {
            push(item);
        }
    }
    #[cfg(target_os = "macos")]
    {
        for item in detect_macos_devices() {
            push(item);
        }
    }

    found
}

/// Turns OFF Bluetooth ONLY (used by the manual "خاموش کردن خودکار بلوتوث" button).
pub fn disable_bluetooth_only(exempt_items: &HashSet<String>) -> Vec<String> {
    let bt_exempt = exempt_items.iter().any(|e| is_bluetooth_label(e));
    if bt_exempt {
        return vec![];
    }
    #[cfg(windows)]
    {
        enforce_windows_bluetooth_off()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        enforce_linux_bluetooth_off()
    }
    #[cfg(target_os = "macos")]
    {
        vec![]
    }
}

/// Automatically blocks USB flash drives, phone cables (MTP/PTP/ADB/RNDIS), and transfer helper processes
/// WITHOUT touching Bluetooth. Data transfer is blocked immediately, while the warning remains active
/// until the student physically unplugs the cable/flash drive.
pub fn enforce_usb_phone_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    let mut closed = Vec::new();

    // 1. Kill unauthorized transfer processes (unless explicitly exempted)
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let me = std::process::id();
    for (pid, p) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == me || pid_u32 == 0 {
            continue;
        }
        let raw = p.name().to_string_lossy().to_string();
        let low = raw.to_lowercase();
        let norm = low.strip_suffix(".exe").unwrap_or(&low);
        let label = format!("برنامه انتقال فایل/کابل در حال اجرا: {raw}");
        if TRANSFER_PROCS.iter().any(|&t| t == norm) && !exempt_items.contains(&label) {
            if p.kill() {
                closed.push(raw);
            }
        }
    }

    #[cfg(windows)]
    {
        closed.extend(enforce_windows_usb_phone_lockdown(exempt_items));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        closed.extend(enforce_linux_usb_phone_lockdown(exempt_items));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = exempt_items;
    }

    closed
}

/// Actively closes/blocks Bluetooth, USB storage mounts, phone MTP/ADB, and transfer apps.
pub fn enforce_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    let mut closed = disable_bluetooth_only(exempt_items);
    closed.extend(enforce_usb_phone_lockdown(exempt_items));
    closed
}

/// Re-enables a specific device if a TA explicitly granted an exemption for that exact item.
pub fn release_item(label: &str) {
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if is_bluetooth_label(label) && st.blocked_bluetooth_linux {
            let _ = std::process::Command::new("rfkill")
                .args(["unblock", "bluetooth"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            st.blocked_bluetooth_linux = false;
        }
        let matching: Vec<String> = st
            .disabled_linux_usb
            .iter()
            .filter(|(_, v)| v.as_str() == label)
            .map(|(k, _)| k.clone())
            .collect();
        for dev_dir in matching {
            st.disabled_linux_usb.remove(&dev_dir);
            let _ = std::fs::write(std::path::Path::new(&dev_dir).join("authorized"), "1");
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        let matching: Vec<String> = st
            .disabled_win_pnp
            .iter()
            .filter(|(_, v)| v.as_str() == label)
            .map(|(k, _)| k.clone())
            .collect();
        for id in matching {
            st.disabled_win_pnp.remove(&id);
            st.all_disabled_win_pnp_ids.remove(&id);
            let _ = std::process::Command::new("pnputil")
                .args(["/enable-device", &id])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(NO_WIN)
                .status();
        }
    }
    let _ = (&mut st, label);
}

/// Restores any temporary OS-level device blocks (rfkill / disabled PnP devices / Linux USB authorization)
/// when the exam pauses, ends, or the student app exits.
pub fn release_lockdown() {
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if st.blocked_bluetooth_linux {
            let _ = std::process::Command::new("rfkill")
                .args(["unblock", "bluetooth"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            st.blocked_bluetooth_linux = false;
        }
        for (dev_dir, _) in st.disabled_linux_usb.drain() {
            let auth_path = std::path::Path::new(&dev_dir).join("authorized");
            if auth_path.exists() {
                let _ = std::fs::write(&auth_path, "1");
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        st.disabled_win_pnp.clear();
        for id in st.all_disabled_win_pnp_ids.drain() {
            let _ = std::process::Command::new("pnputil")
                .args(["/enable-device", &id])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(NO_WIN)
                .status();
        }
    }

    let _ = &mut st;
}

// =========================================================================
// Pure parsers (unit-tested on all platforms)
// =========================================================================

/// Parses Linux USB interface class/subclass/protocol hex strings into a human-readable threat category.
/// - `08` = USB Mass Storage (flash drives, external disks)
/// - `06` = Still Image / PTP (phone camera/file transfer)
/// - `ff` + `42` + `01` = Android ADB
/// - `e0` + `01` + `03` = USB RNDIS / CDC Ethernet (phone USB tethering)
pub fn classify_usb_interface(class_hex: &str, subclass_hex: &str, proto_hex: &str) -> Option<&'static str> {
    let c = class_hex.trim().to_lowercase();
    let sc = subclass_hex.trim().to_lowercase();
    let pr = proto_hex.trim().to_lowercase();
    match (c.as_str(), sc.as_str(), pr.as_str()) {
        ("08", _, _) => Some("حافظه جانبی / فلش USB"),
        ("06", _, _) => Some("کابل گوشی (PTP/MTP)"),
        ("ff", "42", "01") => Some("کابل گوشی (Android ADB)"),
        ("e0", "01", "03") => Some("کابل گوشی (USB Tethering / RNDIS)"),
        _ => None,
    }
}

/// Formats a consistent Windows PnP device label from its class/type and friendly name.
pub fn format_win_device_label(is_usbstor: bool, friendly_name: &str) -> String {
    let name = friendly_name.trim();
    if is_usbstor {
        format!("حافظه جانبی / فلش USB متصل است: {}", if name.is_empty() { "USB Storage" } else { name })
    } else {
        format!("گوشی / دستگاه انتقال فایل متصل است: {}", if name.is_empty() { "Phone" } else { name })
    }
}

/// Filters a list of raw findings by removing any item present in `exemptions`.
pub fn filter_exempt(items: Vec<String>, exemptions: &HashSet<String>) -> Vec<String> {
    if exemptions.is_empty() {
        return items;
    }
    items.into_iter().filter(|i| !exemptions.contains(i)).collect()
}

// =========================================================================
// Windows implementation
// =========================================================================

#[cfg(windows)]
fn run_ps(script: &str) -> String {
    use std::os::windows::process::CommandExt;
    const NO_WIN: u32 = 0x0800_0000;
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
        .creation_flags(NO_WIN)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
fn detect_windows_devices() -> Vec<String> {
    // Single lightweight PowerShell query checking:
    // 1) Bluetooth radio ON (via WinRT Radio API)
    // 2) Physically PRESENT USBSTOR / WPD / AndroidUsbDeviceClass devices (regardless of whether
    //    we disabled them via pnputil — they remain Present until physically unplugged!).
    // 3) Removable logical disks (DriveType=2) as fallback.
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
  [Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime] | Out-Null
  $op = [Windows.Devices.Radios.Radio]::GetRadiosAsync()
  $task = $asTaskGeneric.MakeGenericMethod([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]]).Invoke($null, @($op))
  $task.Wait(1500) | Out-Null
  foreach ($r in $task.Result) {
    if ($r.Kind -eq 'Bluetooth' -and $r.State -eq 'On') { Write-Output "BT|$($r.Name)" }
  }
} catch {}
Get-PnpDevice -PresentOnly | Where-Object {
  ($_.InstanceId -like 'USBSTOR\*') -or $_.Class -eq 'WPD' -or $_.Class -eq 'AndroidUsbDeviceClass'
} | ForEach-Object {
  $id = $_.InstanceId
  if ($id -like 'USBSTOR\*') {
    Write-Output "USBSTOR|$($_.FriendlyName)|$id"
  } elseif (-not ($id -like 'SWD\WPDBUSENUM\_??_USBSTOR#*')) {
    Write-Output "PHONE|$($_.FriendlyName)|$id"
  }
}
"#;
    let out = run_ps(script);
    let mut items = Vec::new();
    let mut present_ids = HashSet::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("BT|") {
            items.push(format!("بلوتوث روشن است ({})", name.trim()));
        } else if let Some(rest) = line.strip_prefix("USBSTOR|") {
            let mut parts = rest.splitn(2, '|');
            let name = parts.next().unwrap_or("USB Storage");
            let inst_id = parts.next().unwrap_or("").trim();
            if !inst_id.is_empty() {
                present_ids.insert(inst_id.to_string());
            }
            items.push(format_win_device_label(true, name));
        } else if let Some(rest) = line.strip_prefix("PHONE|") {
            let mut parts = rest.splitn(2, '|');
            let name = parts.next().unwrap_or("Phone");
            let inst_id = parts.next().unwrap_or("").trim();
            if !inst_id.is_empty() {
                present_ids.insert(inst_id.to_string());
            }
            items.push(format_win_device_label(false, name));
        }
    }

    // Prune any previously disabled device that has now been physically unplugged.
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
    st.disabled_win_pnp.retain(|id, _| present_ids.contains(id));
    for label in st.disabled_win_pnp.values() {
        items.push(label.clone());
    }

    items
}

#[cfg(windows)]
fn enforce_windows_bluetooth_off() -> Vec<String> {
    let bt_off = r#"
$ErrorActionPreference='SilentlyContinue'
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
  [Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime] | Out-Null
  $op = [Windows.Devices.Radios.Radio]::GetRadiosAsync()
  $task = $asTaskGeneric.MakeGenericMethod([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]]).Invoke($null, @($op))
  $task.Wait(1500) | Out-Null
  foreach ($r in $task.Result) {
    if ($r.Kind -eq 'Bluetooth' -and $r.State -eq 'On') {
      $setOp = $r.SetStateAsync([Windows.Devices.Radios.RadioState]::Off)
      $setTask = $asTaskGeneric.MakeGenericMethod([Windows.Devices.Radios.RadioAccessStatus]).Invoke($null, @($setOp))
      $setTask.Wait(1500) | Out-Null
      Write-Output "BT_OFF"
    }
  }
} catch {}
"#;
    if run_ps(bt_off).contains("BT_OFF") {
        vec!["بلوتوث خاموش شد".into()]
    } else {
        vec![]
    }
}

#[cfg(windows)]
fn enforce_windows_usb_phone_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const NO_WIN: u32 = 0x0800_0000;
    let mut actions = Vec::new();

    // Disable only currently ENABLED (Status=OK) WPD / AndroidUsbDeviceClass / USBSTOR devices
    // so we don't re-run pnputil on devices that are already disabled and waiting to be unplugged.
    let list_ps = r#"
$ErrorActionPreference='SilentlyContinue'
Get-PnpDevice -PresentOnly -Status OK | Where-Object {
  ($_.InstanceId -like 'USBSTOR\*') -or $_.Class -eq 'WPD' -or $_.Class -eq 'AndroidUsbDeviceClass'
} | ForEach-Object {
  $id = $_.InstanceId
  if ($id -like 'USBSTOR\*') {
    Write-Output "USBSTOR|$($_.FriendlyName)|$id"
  } elseif (-not ($id -like 'SWD\WPDBUSENUM\_??_USBSTOR#*')) {
    Write-Output "PHONE|$($_.FriendlyName)|$id"
  }
}
"#;
    let out = run_ps(list_ps);
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.splitn(3, '|').collect();
        if parts.len() == 3 {
            let is_usbstor = parts[0] == "USBSTOR";
            let (name, inst_id) = (parts[1].trim(), parts[2].trim());
            let label = format_win_device_label(is_usbstor, name);
            if exempt_items.contains(&label) {
                continue;
            }
            if !inst_id.is_empty() {
                let ok = std::process::Command::new("pnputil")
                    .args(["/disable-device", inst_id])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(NO_WIN)
                    .status()
                    .map_or(false, |s| s.success());
                if ok {
                    st.disabled_win_pnp.insert(inst_id.to_string(), label);
                    st.all_disabled_win_pnp_ids.insert(inst_id.to_string());
                    actions.push(format!("{}: {name}", parts[0]));
                }
            }
        }
    }

    actions
}

// =========================================================================
// Linux implementation
// =========================================================================

#[cfg(all(unix, not(target_os = "macos")))]
fn detect_linux_devices() -> Vec<String> {
    let mut items = Vec::new();

    // 1. Bluetooth radio ON check via /sys/class/rfkill
    if let Ok(entries) = std::fs::read_dir("/sys/class/rfkill") {
        for e in entries.flatten() {
            let p = e.path();
            let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
            if kind.trim() == "bluetooth" {
                let state = std::fs::read_to_string(p.join("state")).unwrap_or_default();
                let name = std::fs::read_to_string(p.join("name"))
                    .unwrap_or_else(|_| "bluetooth".into())
                    .trim()
                    .to_string();
                // state == "1" means unblocked (Bluetooth ON)
                if state.trim() == "1" {
                    items.push(format!("بلوتوث روشن است ({name})"));
                }
            }
        }
    }

    // 2. Keep reporting any USB flash/phone we de-authorized as long as its sysfs device
    //    directory STILL exists (i.e. student has NOT physically unplugged the cable/flash!).
    {
        let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
        st.disabled_linux_usb.retain(|dev_dir, _| std::path::Path::new(dev_dir).exists());
        for label in st.disabled_linux_usb.values() {
            items.push(label.clone());
        }
    }

    // 3. Active USB Mass Storage, Phone MTP/PTP, Android ADB, USB RNDIS via /sys/bus/usb/devices
    if let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") {
        for e in entries.flatten() {
            let p = e.path();
            let fname = e.file_name().to_string_lossy().into_owned();
            // USB interface entries contain ':' (e.g. "1-2:1.0")
            if !fname.contains(':') {
                continue;
            }
            let cls = std::fs::read_to_string(p.join("bInterfaceClass")).unwrap_or_default();
            let sub = std::fs::read_to_string(p.join("bInterfaceSubClass")).unwrap_or_default();
            let pro = std::fs::read_to_string(p.join("bInterfaceProtocol")).unwrap_or_default();
            if let Some(kind_fa) = classify_usb_interface(&cls, &sub, &pro) {
                let dev_name = fname.split(':').next().unwrap_or(&fname);
                let dev_dir = std::path::Path::new("/sys/bus/usb/devices").join(dev_name);
                let prod = std::fs::read_to_string(dev_dir.join("product"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let vid = std::fs::read_to_string(dev_dir.join("idVendor"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let pid = std::fs::read_to_string(dev_dir.join("idProduct"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let desc = if !prod.is_empty() {
                    format!("{prod} ({vid}:{pid})")
                } else {
                    format!("{vid}:{pid}")
                };
                items.push(format!("{kind_fa} متصل است: {desc}"));
            }
        }
    }

    // 4. GVFS MTP/PTP phone mounts (/run/user/*/gvfs/mtp:*)
    if let Ok(users) = std::fs::read_dir("/run/user") {
        for u in users.flatten() {
            let gvfs = u.path().join("gvfs");
            if let Ok(mounts) = std::fs::read_dir(&gvfs) {
                for m in mounts.flatten() {
                    let n = m.file_name().to_string_lossy().into_owned();
                    if n.starts_with("mtp:") || n.starts_with("gphoto2:") {
                        items.push(format!("کابل گوشی (MTP/PTP) مانت شده است: {n}"));
                    }
                }
            }
        }
    }

    items
}

#[cfg(all(unix, not(target_os = "macos")))]
fn enforce_linux_bluetooth_off() -> Vec<String> {
    let mut actions = Vec::new();
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
    let ok = std::process::Command::new("rfkill")
        .args(["block", "bluetooth"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_or(false, |s| s.success());
    if ok {
        st.blocked_bluetooth_linux = true;
        actions.push("بلوتوث خاموش شد (rfkill)".into());
    }
    let _ = std::process::Command::new("bluetoothctl")
        .args(["power", "off"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    actions
}

#[cfg(all(unix, not(target_os = "macos")))]
fn enforce_linux_usb_phone_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    let mut actions = Vec::new();
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Unmount GVFS MTP/PTP phone mounts
    if let Ok(users) = std::fs::read_dir("/run/user") {
        for u in users.flatten() {
            let gvfs = u.path().join("gvfs");
            if let Ok(mounts) = std::fs::read_dir(&gvfs) {
                for m in mounts.flatten() {
                    let n = m.file_name().to_string_lossy().into_owned();
                    let label = format!("کابل گوشی (MTP/PTP) مانت شده است: {n}");
                    if (n.starts_with("mtp:") || n.starts_with("gphoto2:")) && !exempt_items.contains(&label) {
                        let _ = std::process::Command::new("umount")
                            .args(["-l", &m.path().to_string_lossy()])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                        actions.push(format!("جدا کردن {n}"));
                    }
                }
            }
        }
    }

    // 2. De-authorize connected USB Mass Storage / Phone MTP / ADB / RNDIS devices at kernel level.
    //    Because we store `(dev_dir, label)` in `st.disabled_linux_usb`, `detect_linux_devices()`
    //    continues reporting the device until `/sys/bus/usb/devices/<dev>` disappears (physically unplugged).
    if let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") {
        for e in entries.flatten() {
            let p = e.path();
            let fname = e.file_name().to_string_lossy().into_owned();
            if !fname.contains(':') {
                continue;
            }
            let cls = std::fs::read_to_string(p.join("bInterfaceClass")).unwrap_or_default();
            let sub = std::fs::read_to_string(p.join("bInterfaceSubClass")).unwrap_or_default();
            let pro = std::fs::read_to_string(p.join("bInterfaceProtocol")).unwrap_or_default();
            if let Some(kind_fa) = classify_usb_interface(&cls, &sub, &pro) {
                let dev_name = fname.split(':').next().unwrap_or(&fname);
                let dev_dir = std::path::Path::new("/sys/bus/usb/devices").join(dev_name);
                let dev_dir_str = dev_dir.to_string_lossy().into_owned();
                if st.disabled_linux_usb.contains_key(&dev_dir_str) {
                    continue;
                }
                let prod = std::fs::read_to_string(dev_dir.join("product")).unwrap_or_default().trim().to_string();
                let vid = std::fs::read_to_string(dev_dir.join("idVendor")).unwrap_or_default().trim().to_string();
                let pid = std::fs::read_to_string(dev_dir.join("idProduct")).unwrap_or_default().trim().to_string();
                let desc = if !prod.is_empty() { format!("{prod} ({vid}:{pid})") } else { format!("{vid}:{pid}") };
                let label = format!("{kind_fa} متصل است: {desc}");
                if exempt_items.contains(&label) {
                    continue;
                }
                let auth_path = dev_dir.join("authorized");
                if std::fs::write(&auth_path, "0").is_ok() {
                    st.disabled_linux_usb.insert(dev_dir_str, label);
                    actions.push(format!("مسدودسازی {desc}"));
                }
            }
        }
    }

    actions
}

// =========================================================================
// macOS implementation
// =========================================================================

#[cfg(target_os = "macos")]
fn detect_macos_devices() -> Vec<String> {
    let mut items = Vec::new();
    if let Ok(out) = std::process::Command::new("defaults")
        .args(["read", "/Library/Preferences/com.apple.Bluetooth", "ControllerPowerState"])
        .output()
    {
        if String::from_utf8_lossy(&out.stdout).trim() == "1" {
            items.push("بلوتوث روشن است (macOS)".into());
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_interface_classification() {
        assert_eq!(classify_usb_interface("08", "06", "50"), Some("حافظه جانبی / فلش USB"));
        assert_eq!(classify_usb_interface("06", "01", "01"), Some("کابل گوشی (PTP/MTP)"));
        assert_eq!(classify_usb_interface("ff", "42", "01"), Some("کابل گوشی (Android ADB)"));
        assert_eq!(classify_usb_interface("e0", "01", "03"), Some("کابل گوشی (USB Tethering / RNDIS)"));
        // Keyboard / Mouse (HID = 03) and Audio (01) and Hub (09) must NEVER be flagged!
        assert_eq!(classify_usb_interface("03", "01", "01"), None);
        assert_eq!(classify_usb_interface("03", "01", "02"), None);
        assert_eq!(classify_usb_interface("01", "01", "00"), None);
        assert_eq!(classify_usb_interface("09", "00", "00"), None);
    }

    #[test]
    fn exemption_filtering_is_exact() {
        let mut ex = HashSet::new();
        ex.insert("بلوتوث روشن است (hci0)".to_string());
        let raw = vec![
            "بلوتوث روشن است (hci0)".to_string(),
            "حافظه جانبی / فلش USB متصل است: SanDisk (0781:5583)".to_string(),
        ];
        let filtered = filter_exempt(raw, &ex);
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].contains("SanDisk"));
    }

    #[test]
    fn bluetooth_vs_usb_label_classification() {
        assert!(is_bluetooth_label("بلوتوث روشن است (hci0)"));
        assert!(!is_bluetooth_label(&format_win_device_label(true, "SanDisk Ultra")));
        assert!(!is_bluetooth_label(&format_win_device_label(false, "Pixel 8")));
    }
}
