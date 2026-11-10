fn main() {
    let attrs = tauri_build::Attributes::new();
    // The release build asks for administrator rights at launch (the firewall needs them).
    // Debug builds keep the normal manifest so `pnpm student` works from a normal terminal.
    #[cfg(windows)]
    let attrs = if std::env::var("PROFILE").map_or(false, |p| p == "release") {
        attrs.windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(include_str!("windows-manifest.xml")))
    } else {
        attrs
    };
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
