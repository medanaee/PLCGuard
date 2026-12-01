//! Detects whether this machine is itself running inside a Virtual Machine (guest).
//!
//! Carefully avoids false positives on physical laptops that merely have Hyper-V,
//! WSL2, or Windows Virtualization-Based Security (VBS) enabled on the host.

/// Classifies hardware / firmware / hypervisor identity strings.
/// Returns a human-readable VM name when the strings clearly belong to a VM guest.
pub fn classify(fields: &[&str]) -> Option<String> {
    let joined = fields.iter().map(|s| s.trim().to_lowercase()).collect::<Vec<_>>().join(" | ");
    if joined.trim().is_empty() {
        return None;
    }

    // Direct unambiguous hypervisor / VM markers in manufacturer, product, BIOS, or board strings.
    const MARKERS: [(&str, &str); 18] = [
        ("vmware", "VMware"),
        ("virtualbox", "VirtualBox"),
        ("vbox", "VirtualBox"),
        ("innotek", "VirtualBox"),
        ("qemu", "QEMU/KVM"),
        ("bochs", "Bochs/QEMU"),
        ("parallels", "Parallels"),
        ("virtualmac", "macOS VM"),
        ("apple virtualization", "Apple Virtualization"),
        ("xen", "Xen"),
        ("hvm domu", "Xen"),
        ("bhyve", "bhyve"),
        ("nutanix", "Nutanix"),
        ("openstack", "OpenStack"),
        ("ovirt", "oVirt/KVM"),
        ("amazon ec2", "Amazon EC2"),
        ("google compute engine", "Google Compute Engine"),
        ("standard pc (i440fx", "QEMU/KVM"),
    ];
    for (needle, label) in MARKERS {
        if joined.contains(needle) {
            return Some(label.into());
        }
    }
    if joined.contains("standard pc (q35") || joined.contains("kvm") {
        return Some("QEMU/KVM".into());
    }
    // Hyper-V / Azure / generic guest: "Virtual Machine" or "Virtual Platform" in product/model
    // (real Microsoft Surface laptops have product "Surface ...", never "Virtual Machine").
    if joined.contains("virtual machine") || joined.contains("virtual platform") {
        return Some("Hyper-V / Virtual Machine".into());
    }
    None
}

/// Returns `Some(reason)` if this process appears to be running inside a VM guest.
pub fn detect() -> Option<String> {
    detect_os()
}

#[cfg(windows)]
fn detect_os() -> Option<String> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut vals: Vec<String> = vec![];
    if let Ok(bios) = hklm.open_subkey("HARDWARE\\DESCRIPTION\\System\\BIOS") {
        for key in ["SystemManufacturer", "SystemProductName", "BIOSVendor", "BaseBoardManufacturer", "BaseBoardProduct", "SystemFamily"] {
            if let Ok(v) = bios.get_value::<String, _>(key) {
                if !v.trim().is_empty() {
                    vals.push(v);
                }
            }
        }
    }
    let refs: Vec<&str> = vals.iter().map(|s| s.as_str()).collect();
    if let Some(vm) = classify(&refs) {
        return Some(vm);
    }

    // Guest-only drivers / guest additions registry keys (never present on physical hosts).
    if hklm.open_subkey("SOFTWARE\\Oracle\\VirtualBox Guest Additions").is_ok() {
        return Some("VirtualBox Guest Additions".into());
    }
    if hklm.open_subkey("SOFTWARE\\VMware, Inc.\\VMware Tools").is_ok() {
        return Some("VMware Tools".into());
    }
    if hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\VBoxGuest").is_ok() {
        return Some("VirtualBox Guest".into());
    }
    if hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\vmmouse").is_ok()
        && hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\vmhgfs").is_ok()
    {
        return Some("VMware Guest".into());
    }

    // Boot disk (Disk 0) model string in registry.
    if let Ok(disk) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum") {
        if let Ok(d0) = disk.get_value::<String, _>("0") {
            let low = d0.to_lowercase();
            if low.contains("vbox") || low.contains("vmware") || low.contains("qemu") || low.contains("msft_virtual_disk") {
                return Some(format!("دیسک مجازی ({d0})"));
            }
        }
    }

    None
}

#[cfg(target_os = "macos")]
fn detect_os() -> Option<String> {
    // Apple Silicon & Intel macOS VMs set kern.hv_vmm_present = 1; physical Macs report 0.
    if let Some(v) = crate::fw::run("sysctl", &["-n", "kern.hv_vmm_present"]) {
        if v.trim() == "1" {
            return Some("macOS Virtual Machine".into());
        }
    }
    if let Some(v) = crate::fw::run("sysctl", &["-n", "machdep.cpu.features"]) {
        if v.split_whitespace().any(|tok| tok.eq_ignore_ascii_case("VMM")) {
            return Some("Virtual Machine (VMM)".into());
        }
    }
    let mut vals: Vec<String> = vec![];
    if let Some(m) = crate::fw::run("sysctl", &["-n", "hw.model"]) {
        vals.push(m);
    }
    if let Some(hw) = crate::fw::run("system_profiler", &["SPHardwareDataType"]) {
        vals.push(hw);
    }
    let refs: Vec<&str> = vals.iter().map(|s| s.as_str()).collect();
    classify(&refs)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn detect_os() -> Option<String> {
    // 1. DMI / SMBIOS sysfs fields (world-readable, no root needed).
    let mut vals: Vec<String> = vec![];
    for p in [
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/bios_vendor",
        "/sys/class/dmi/id/board_vendor",
        "/sys/class/dmi/id/board_name",
        "/sys/class/dmi/id/chassis_vendor",
    ] {
        if let Ok(t) = std::fs::read_to_string(p) {
            let t = t.trim();
            if !t.is_empty() {
                vals.push(t.to_string());
            }
        }
    }
    let refs: Vec<&str> = vals.iter().map(|s| s.as_str()).collect();
    if let Some(vm) = classify(&refs) {
        return Some(vm);
    }

    // 2. Xen / hypervisor sysfs.
    if let Ok(h) = std::fs::read_to_string("/sys/hypervisor/type") {
        let h = h.trim();
        if !h.is_empty() {
            return Some(format!("Hypervisor ({h})"));
        }
    }

    // 3. WSL guest.
    if let Ok(ver) = std::fs::read_to_string("/proc/version") {
        let low = ver.to_lowercase();
        if low.contains("microsoft") || low.contains("wsl") {
            return Some("WSL".into());
        }
    }

    // 4. systemd-detect-virt --vm (only flags VMs, not containers or bare metal).
    if let Ok(out) = std::process::Command::new("systemd-detect-virt").arg("--vm").output() {
        if out.status.success() {
            let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !t.is_empty() && t != "none" {
                return Some(t);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_vms() {
        assert!(classify(&["VMware, Inc.", "VMware Virtual Platform"]).is_some());
        assert!(classify(&["innotek GmbH", "VirtualBox"]).is_some());
        assert!(classify(&["QEMU", "Standard PC (Q35 + ICH9, 2009)"]).is_some());
        assert!(classify(&["Microsoft Corporation", "Virtual Machine"]).is_some());
        assert!(classify(&["Parallels Software International Inc.", "Parallels Virtual Platform"]).is_some());
        assert!(classify(&["Xen", "HVM domU"]).is_some());
        assert!(classify(&["Apple Inc.", "VirtualMac2,1"]).is_some());
    }

    #[test]
    fn allows_real_hardware() {
        assert!(classify(&["LENOVO", "20XW003GUS", "ThinkPad X1 Carbon"]).is_none());
        assert!(classify(&["Dell Inc.", "XPS 15 9520"]).is_none());
        assert!(classify(&["ASUSTeK COMPUTER INC.", "ROG Zephyrus G14"]).is_none());
        assert!(classify(&["Microsoft Corporation", "Surface Laptop 5"]).is_none());
        assert!(classify(&["Apple Inc.", "MacBookPro18,1"]).is_none());
    }
}
