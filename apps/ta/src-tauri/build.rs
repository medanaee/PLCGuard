fn main() {
    let attrs = tauri_build::Attributes::new();
    // Release builds request Administrator rights at launch so the TA app can automatically
    // open Windows Defender Firewall inbound rules for students & other TAs (including on Public Wi-Fi).
    // Debug builds keep the normal manifest so `pnpm ta` works from a regular terminal.
    #[cfg(windows)]
    let attrs = if std::env::var("PROFILE").map_or(false, |p| p == "release") {
        attrs.windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows-manifest.xml")))
    } else {
        attrs
    };
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
