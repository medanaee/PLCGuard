//! Detection and blocking of local file-transfer channels during an exam:
//! - Bluetooth (must be completely OFF; also blocks OBEX/file-transfer helpers)
//! - USB Mass Storage (flash drives, external disks)
//! - Phone USB Cable (MTP, PTP, ADB)
//! - LAN P2P file-transfer apps (LocalSend, KDE Connect, Warpinator)
//!
//! All temporary OS-level blocks (e.g. rfkill on Linux, disabled WPD/USBSTOR devices on Windows)
//! are tracked and cleanly restored when the exam pauses, ends, or the app exits.

use std::collections::HashSet;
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
    disabled_win_pnp_ids: HashSet<String>,
    disabled_linux_usb_paths: HashSet<String>,
}

static LOCKDOWN: LazyLock<Mutex<LockdownState>> = LazyLock::new(|| Mutex::new(LockdownState::default()));

/// Detects all active local transfer threats right now:
/// - Bluetooth radio ON
/// - Removable USB storage (flash drives / external disks)
/// - Connected phone via USB (MTP / PTP / ADB)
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

/// Actively closes/blocks Bluetooth, USB storage mounts, phone MTP/ADB, and transfer apps.
/// Safe to call both from the student's "بستن خودکار" button and periodically while exam is running.
pub fn enforce_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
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
        closed.extend(enforce_windows_lockdown(exempt_items));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        closed.extend(enforce_linux_lockdown(exempt_items));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = exempt_items;
    }

    closed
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
        for path in st.disabled_linux_usb_paths.drain() {
            let _ = std::fs::write(&path, "1");
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WIN: u32 = 0x0800_0000;
        for id in st.disabled_win_pnp_ids.drain() {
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
/// - `02` + `02`/`06` or `e0` + `01` + `03` = USB RNDIS / CDC Ethernet (phone USB tethering)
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
    // 2) Removable USB drives (DriveType=2)
    // 3) Connected Phone / WPD / Android USB devices (PNPClass WPD / AndroidUsbDeviceClass)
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
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | ForEach-Object {
  $lbl = if ($_.VolumeName) { " ($($_.VolumeName))" } else { "" }
  Write-Output "USB|$($_.DeviceID)$lbl"
}
Get-PnpDevice -Status OK | Where-Object { $_.Class -eq 'WPD' -or $_.Class -eq 'AndroidUsbDeviceClass' } | ForEach-Object {
  Write-Output "PHONE|$($_.FriendlyName)|$($_.InstanceId)"
}
"#;
    let out = run_ps(script);
    let mut items = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("BT|") {
            items.push(format!("بلوتوث روشن است ({})", name.trim()));
        } else if let Some(drv) = line.strip_prefix("USB|") {
            items.push(format!("حافظه جانبی / فلش USB متصل است: {}", drv.trim()));
        } else if let Some(rest) = line.strip_prefix("PHONE|") {
            let name = rest.split('|').next().unwrap_or("Phone").trim();
            items.push(format!("گوشی / دستگاه انتقال فایل متصل است: {name}"));
        }
    }
    items
}

#[cfg(windows)]
fn enforce_windows_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const NO_WIN: u32 = 0x0800_0000;
    let mut actions = Vec::new();

    // 1. Turn OFF Bluetooth radio if not exempted
    let bt_exempt = exempt_items.iter().any(|e| e.starts_with("بلوتوث روشن است"));
    if !bt_exempt {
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
            actions.push("بلوتوث خاموش شد".into());
        }
    }

    // 2. Disable connected WPD (phone MTP/PTP) & USBSTOR devices (strictly excluding internal disks)
    let list_ps = r#"
$ErrorActionPreference='SilentlyContinue'
Get-PnpDevice -Status OK | Where-Object {
  $_.Class -eq 'WPD' -or $_.Class -eq 'AndroidUsbDeviceClass' -or ($_.InstanceId -like 'USBSTOR\*')
} | ForEach-Object {
  Write-Output "$($_.Class)|$($_.FriendlyName)|$($_.InstanceId)"
}
"#;
    let out = run_ps(list_ps);
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.splitn(3, '|').collect();
        if parts.len() == 3 {
            let (cls, name, inst_id) = (parts[0], parts[1].trim(), parts[2].trim());
            let phone_label = format!("گوشی / دستگاه انتقال فایل متصل است: {name}");
            if exempt_items.contains(&phone_label) {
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
                    st.disabled_win_pnp_ids.insert(inst_id.to_string());
                    actions.push(format!("{cls}: {name}"));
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

    // 2. USB Mass Storage, Phone MTP/PTP, Android ADB, USB RNDIS via /sys/bus/usb/devices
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
                // Ignore devices we already de-authorized (authorized == "0")
                if std::fs::read_to_string(dev_dir.join("authorized"))
                    .map(|s| s.trim() == "0")
                    .unwrap_or(false)
                {
                    continue;
                }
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

    // 3. GVFS MTP/PTP phone mounts (/run/user/*/gvfs/mtp:*)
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
fn enforce_linux_lockdown(exempt_items: &HashSet<String>) -> Vec<String> {
    let mut actions = Vec::new();
    let mut st = LOCKDOWN.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Block Bluetooth radio via rfkill + bluetoothctl if not exempted
    let bt_exempt = exempt_items.iter().any(|e| e.starts_with("بلوتوث روشن است"));
    if !bt_exempt {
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
    }

    // 2. Unmount GVFS MTP/PTP phone mounts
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

    // 3. De-authorize connected USB Mass Storage / Phone MTP / ADB / RNDIS devices at kernel level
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
                    st.disabled_linux_usb_paths.insert(auth_path.to_string_lossy().into_owned());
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
}
