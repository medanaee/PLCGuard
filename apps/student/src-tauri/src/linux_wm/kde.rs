#![cfg(all(unix, not(target_os = "macos")))]

use super::session::SessionContext;
use super::{WmCommand, WmResponse};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub const SCRIPT_ID: &str = "plcguard-overlay-kwin";

const METADATA_KWIN6: &str = r#"{
  "KPlugin": {
    "Id": "plcguard-overlay-kwin",
    "Name": "PLCGuard Overlay Controller",
    "Description": "Keeps PLCGuard overlay pinned above all windows without fullscreen black-screen unredirection",
    "Version": "1.0.0"
  },
  "KPackageStructure": "KWin/Script",
  "X-Plasma-API": "javascript",
  "X-Plasma-API-Minimum-Version": "6.0",
  "X-Plasma-MainScript": "code/main.js"
}
"#;

const METADATA_KWIN5: &str = r#"{
  "KPlugin": {
    "Id": "plcguard-overlay-kwin",
    "Name": "PLCGuard Overlay Controller",
    "Description": "Keeps PLCGuard overlay pinned above all windows without fullscreen black-screen unredirection",
    "Version": "1.0.0",
    "ServiceTypes": ["KWin/Script"]
  },
  "X-Plasma-API": "javascript",
  "X-Plasma-MainScript": "code/main.js"
}
"#;

/// Runtime-adaptive KWin script supporting BOTH Plasma 6 (6.0–6.6+) and Plasma 5 (5.20–5.27)
/// without throwing errors if APIs shift across minor versions.
const MAIN_JS_UNIFIED: &str = r#"
var TARGET_TITLE = "PLCGuardOverlay";

function listWindows() {
    if (typeof workspace.windowList === "function") return workspace.windowList();
    if (typeof workspace.clientList === "function") return workspace.clientList();
    return [];
}

function isOverlay(w) {
    if (!w) return false;
    var cap = (w.caption || "").toString();
    return cap === TARGET_TITLE || cap.indexOf(TARGET_TITLE) !== -1;
}

function pinOverlay(w) {
    if (!w) return;
    try {
        if (w.fullScreen) w.fullScreen = false;
        w.noBorder = true;
        w.keepAbove = true;
        w.onAllDesktops = true;
        if (typeof w.desktop === "number") {
            try { w.desktop = -1; } catch (_) {}
        }
        w.skipTaskbar = true;
        w.skipPager = true;
        w.skipSwitcher = true;
        w.minimized = false;
        var area = workspace.clientArea(KWin.FullScreenArea, w);
        if (area && area.width > 0 && area.height > 0) {
            var rect = { x: area.x, y: area.y, width: area.width, height: area.height };
            if (typeof w.frameGeometry !== "undefined") {
                w.frameGeometry = rect;
            } else if (typeof w.geometry !== "undefined") {
                w.geometry = rect;
            }
        }
        if (typeof workspace.raiseWindow === "function") {
            workspace.raiseWindow(w);
        }
    } catch (e) {}
}

function hookWindow(w) {
    if (!isOverlay(w)) return;
    pinOverlay(w);
    try {
        if (w.fullScreenChanged) {
            w.fullScreenChanged.connect(function() {
                if (w.fullScreen) {
                    w.fullScreen = false;
                    pinOverlay(w);
                }
            });
        }
        if (w.keepAboveChanged) {
            w.keepAboveChanged.connect(function() {
                if (!w.keepAbove) w.keepAbove = true;
            });
        }
        if (w.minimizedChanged) {
            w.minimizedChanged.connect(function() {
                if (w.minimized) {
                    w.minimized = false;
                    pinOverlay(w);
                }
            });
        }
    } catch (e) {}
}

function reassertAll() {
    try {
        var list = listWindows();
        for (var i = 0; i < list.length; i++) {
            if (isOverlay(list[i])) pinOverlay(list[i]);
        }
    } catch (e) {}
}

if (workspace.windowAdded) {
    workspace.windowAdded.connect(function(w) {
        hookWindow(w);
        reassertAll();
    });
} else if (workspace.clientAdded) {
    workspace.clientAdded.connect(function(c) {
        hookWindow(c);
        reassertAll();
    });
}

if (workspace.windowActivated) {
    workspace.windowActivated.connect(function() { reassertAll(); });
} else if (workspace.clientActivated) {
    workspace.clientActivated.connect(function() { reassertAll(); });
}

try {
    var initial = listWindows();
    for (var i = 0; i < initial.length; i++) {
        hookWindow(initial[i]);
    }
} catch (e) {}
"#;

fn detect_plasma_major(ctx: &SessionContext) -> u32 {
    if let Ok(v) = std::env::var("KDE_SESSION_VERSION") {
        if let Ok(n) = v.trim().parse::<u32>() {
            return n;
        }
    }
    for bin in ["kwin_wayland", "kwin_x11", "plasmashell"] {
        if let Ok(out) = ctx.run_as_user(bin, &["--version"]) {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                for tok in s.split_whitespace() {
                    if let Some(maj) = tok.split('.').next() {
                        if let Ok(n) = maj.parse::<u32>() {
                            if n == 5 || n == 6 {
                                return n;
                            }
                        }
                    }
                }
            }
        }
    }
    6
}

fn qdbus_call(ctx: &SessionContext, args: &[&str]) -> Result<String, String> {
    for bin in ["qdbus6", "qdbus-qt6", "qdbus", "qdbus-qt5"] {
        if let Ok(out) = ctx.run_as_user(bin, args) {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
        }
    }
    // Fallback 1: gdbus when qdbus is not installed
    if args.len() >= 3 {
        let dest = args[0];
        let path = args[1];
        let method = args[2];
        let mut gdbus_args = vec![
            "call",
            "--session",
            "--dest",
            dest,
            "--object-path",
            path,
            "--method",
            method,
        ];
        for extra in &args[3..] {
            gdbus_args.push(extra);
        }
        if let Ok(out) = ctx.run_as_user("gdbus", &gdbus_args) {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
        }
        // Fallback 2: busctl --user with explicit string signature (handles overloaded loadScript(ss))
        if let Some((iface, member)) = method.rsplit_once('.') {
            let extra = &args[3..];
            let sig = "s".repeat(extra.len());
            let mut busctl_args = vec!["--user", "call", dest, path, iface, member];
            if !extra.is_empty() {
                busctl_args.push(&sig);
                for a in extra {
                    busctl_args.push(a);
                }
            }
            if let Ok(out) = ctx.run_as_user("busctl", &busctl_args) {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
                }
            }
        }
    }
    Err("qdbus/gdbus/busctl call to KWin failed".into())
}

/// Automatically installs and activates the KWin Script + KWin Window Rules with multiple fallbacks & retries.
pub fn install_and_activate(ctx: &SessionContext) -> bool {
    let major = detect_plasma_major(ctx);
    let meta = if major >= 6 { METADATA_KWIN6 } else { METADATA_KWIN5 };
    let main_js = MAIN_JS_UNIFIED;

    // 1. Write KWin script package into user dir
    let user_dir = ctx.home.join(".local/share/kwin/scripts").join(SCRIPT_ID);
    let main_js_path = user_dir.join("contents/code/main.js");
    let _ = ctx.write_user_file(&user_dir.join("metadata.json"), meta, false);
    let _ = ctx.write_user_file(&main_js_path, main_js, false);

    // 2. Also install system-wide if running as root
    if ctx.is_root {
        let sys_dir = PathBuf::from("/usr/share/kwin/scripts").join(SCRIPT_ID);
        let _ = ctx.write_system_file(&sys_dir.join("metadata.json"), meta, false);
        let _ = ctx.write_system_file(&sys_dir.join("contents/code/main.js"), main_js, false);
    }

    // 3. Enable in kwinrc via kwriteconfig6 / kwriteconfig5 + direct INI fallback
    let key = format!("{SCRIPT_ID}Enabled");
    let mut wrote_cfg = false;
    for tool in ["kwriteconfig6", "kwriteconfig5"] {
        if let Ok(out) = ctx.run_as_user(
            tool,
            &["--file", "kwinrc", "--group", "Plugins", "--key", &key, "true"],
        ) {
            if out.status.success() {
                wrote_cfg = true;
                break;
            }
        }
    }
    if !wrote_cfg {
        ensure_kwinrc_plugin_enabled(ctx, &key);
    }

    // 4. Add native KWin Window Rule in kwinrulesrc as an extra layer of protection
    ensure_kwin_window_rule(ctx);

    // 5. Activate LIVE without logout/restart using multiple fallback paths & retries
    let main_js_str = main_js_path.to_string_lossy().into_owned();
    for attempt in 0..5 {
        // Unload any stale copy first
        let _ = qdbus_call(
            ctx,
            &[
                "org.kde.KWin",
                "/Scripting",
                "org.kde.kwin.Scripting.unloadScript",
                SCRIPT_ID,
            ],
        );

        // Method A: Reconfigure KWin (loads enabled plugins + window rules)
        let _ = qdbus_call(ctx, &["org.kde.KWin", "/KWin", "org.kde.KWin.reconfigure"]);

        // Method B: Directly load & run the script via KWin Scripting D-Bus (works instantaneously!)
        if let Ok(id_raw) = qdbus_call(
            ctx,
            &[
                "org.kde.KWin",
                "/Scripting",
                "org.kde.kwin.Scripting.loadScript",
                &main_js_str,
                SCRIPT_ID,
            ],
        ) {
            let script_num: String = id_raw.chars().filter(|c| c.is_ascii_digit()).collect();
            let _ = qdbus_call(ctx, &["org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting.start"]);
            if !script_num.is_empty() {
                let obj = format!("/Scripting/Script{script_num}");
                let _ = qdbus_call(ctx, &["org.kde.KWin", &obj, "org.kde.kwin.Script.run"]);
            }
        }

        thread::sleep(Duration::from_millis(250 + attempt * 200));
        if is_loaded(ctx) {
            return true;
        }
    }

    false
}

pub fn is_loaded(ctx: &SessionContext) -> bool {
    qdbus_call(
        ctx,
        &[
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting.isScriptLoaded",
            SCRIPT_ID,
        ],
    )
    .map(|s| s.to_lowercase().contains("true"))
    .unwrap_or(false)
}

/// Executes a flexible `WmCommand` directly inside KWin by running a short-lived dynamic KWin script via D-Bus.
pub fn exec(ctx: &SessionContext, cmd: &WmCommand) -> Result<WmResponse, String> {
    if matches!(cmd, WmCommand::Ping) {
        if is_loaded(ctx) {
            return Ok(WmResponse::ok("kde-kwin", json!({ "loaded": true })));
        }
        return Err("KWin script not loaded".into());
    }

    let major = detect_plasma_major(ctx);
    let js = build_oneshot_kwin_js(cmd, major >= 6);
    let tmp_path = ctx.home.join(".local/share/plcguard/kwin-oneshot.js");
    ctx.write_user_file(&tmp_path, &js, false)?;

    let oneshot_id = "plcguard-oneshot";
    let _ = qdbus_call(
        ctx,
        &[
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting.unloadScript",
            oneshot_id,
        ],
    );

    let id_raw = qdbus_call(
        ctx,
        &[
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting.loadScript",
            &tmp_path.to_string_lossy(),
            oneshot_id,
        ],
    )?;
    let script_num: String = id_raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if !script_num.is_empty() {
        let obj = format!("/Scripting/Script{script_num}");
        let _ = qdbus_call(ctx, &["org.kde.KWin", &obj, "org.kde.kwin.Script.run"]);
    } else {
        let _ = qdbus_call(ctx, &["org.kde.KWin", "/Scripting", "org.kde.kwin.Scripting.start"]);
    }
    let _ = qdbus_call(
        ctx,
        &[
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting.unloadScript",
            oneshot_id,
        ],
    );

    Ok(WmResponse::ok("kde-kwin", json!({ "executed": true })))
}

fn build_oneshot_kwin_js(cmd: &WmCommand, is_kwin6: bool) -> String {
    let list_expr = if is_kwin6 {
        "workspace.windowList()"
    } else {
        "workspace.clientList()"
    };
    let geom_prop = if is_kwin6 { "frameGeometry" } else { "geometry" };
    let raise_stmt = if is_kwin6 {
        "if (workspace.raiseWindow) workspace.raiseWindow(w);"
    } else {
        ""
    };
    let activate_stmt = if is_kwin6 {
        "workspace.activeWindow = w;"
    } else {
        "workspace.activeClient = w;"
    };

    let (title, body) = match cmd {
        WmCommand::PinOverlay { title, rect, .. } => {
            let geom_js = if let Some(r) = rect {
                format!("w.{geom_prop} = {{ x: {}, y: {}, width: {}, height: {} }};", r.x, r.y, r.width, r.height)
            } else {
                format!(
                    "var a = workspace.clientArea(KWin.FullScreenArea, w); if (a && a.width > 0) w.{geom_prop} = {{ x: a.x, y: a.y, width: a.width, height: a.height }};"
                )
            };
            (
                title.as_str(),
                format!(
                    "if (w.fullScreen) w.fullScreen = false; w.noBorder = true; w.keepAbove = true; w.onAllDesktops = true; w.skipTaskbar = true; w.skipPager = true; w.skipSwitcher = true; w.minimized = false; {geom_js} {raise_stmt}"
                ),
            )
        }
        WmCommand::UnpinOverlay { title } => (
            title.as_str(),
            "w.keepAbove = false; w.onAllDesktops = false;".to_string(),
        ),
        WmCommand::SetAbove { title, above } => (
            title.as_str(),
            format!("w.keepAbove = {};", if *above { "true" } else { "false" }),
        ),
        WmCommand::SetSticky { title, sticky } => (
            title.as_str(),
            format!("w.onAllDesktops = {};", if *sticky { "true" } else { "false" }),
        ),
        WmCommand::SetGeometry { title, rect } => (
            title.as_str(),
            format!(
                "w.{geom_prop} = {{ x: {}, y: {}, width: {}, height: {} }};",
                rect.x, rect.y, rect.width, rect.height
            ),
        ),
        WmCommand::RaiseWindow { title } => (
            title.as_str(),
            format!("w.keepAbove = true; {raise_stmt}"),
        ),
        WmCommand::FocusWindow { title } => (
            title.as_str(),
            format!("w.minimized = false; {activate_stmt} {raise_stmt}"),
        ),
        WmCommand::SetClickThrough { .. } | WmCommand::ListWindows | WmCommand::Ping => {
            ("", String::new())
        }
    };

    let escaped_title = title.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"(function() {{
    var list = {list_expr};
    for (var i = 0; i < list.length; i++) {{
        var w = list[i];
        var cap = (w.caption || "").toString();
        if (cap === "{escaped_title}" || cap.indexOf("{escaped_title}") !== -1) {{
            try {{ {body} }} catch (e) {{}}
        }}
    }}
}})();
"#
    )
}

fn ensure_kwinrc_plugin_enabled(ctx: &SessionContext, key: &str) {
    let path = ctx.home.join(".config/kwinrc");
    let content = fs::read_to_string(&path).unwrap_or_default();
    let needle = format!("{key}=true");
    if content.contains(&needle) {
        return;
    }
    let updated = if content.contains("[Plugins]") {
        content.replacen("[Plugins]", &format!("[Plugins]\n{needle}"), 1)
    } else {
        format!("{content}\n[Plugins]\n{needle}\n")
    };
    let _ = ctx.write_user_file(&path, &updated, false);
}

fn ensure_kwin_window_rule(ctx: &SessionContext) {
    let path = ctx.home.join(".config/kwinrulesrc");
    let content = fs::read_to_string(&path).unwrap_or_default();
    if content.contains("Description=PLCGuardOverlay") {
        return;
    }
    let rule_id = "plcguard-overlay-rule";
    let rule_block = format!(
        r#"
[{rule_id}]
Description=PLCGuardOverlay
above=true
aboverule=2
desktops=all
desktopsrule=2
fullscreen=false
fullscreenrule=2
noborder=true
noborderrule=2
skippager=true
skippagerrule=2
skipswitcher=true
skipswitcherrule=2
skiptaskbar=true
skiptaskbarrule=2
title=PLCGuardOverlay
titlematch=1
"#
    );

    let updated = if content.contains("[General]") {
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        let mut found_rules = false;
        for line in &mut lines {
            if let Some(rest) = line.strip_prefix("rules=") {
                found_rules = true;
                if !rest.contains(rule_id) {
                    if rest.trim().is_empty() {
                        *line = format!("rules={rule_id}");
                    } else {
                        *line = format!("rules={rest},{rule_id}");
                    }
                }
            }
        }
        let mut out = lines.join("\n");
        if !found_rules {
            out = out.replacen("[General]", &format!("[General]\nrules={rule_id}"), 1);
        }
        format!("{out}\n{rule_block}")
    } else {
        format!("[General]\ncount=1\nrules={rule_id}\n{rule_block}")
    };

    let _ = ctx.write_user_file(&path, &updated, false);
}
