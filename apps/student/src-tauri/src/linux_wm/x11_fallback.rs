#![cfg(all(unix, not(target_os = "macos")))]

use super::session::{DesktopEnv, SessionContext};
use super::{OverlayRect, WmCommand, WmResponse};
use serde_json::json;

/// Universal X11/EWMH fallback + MATE compositor fix.
/// Used automatically whenever a DE-specific bridge is unavailable or on other X11 WMs
/// (MATE, LXQt/Openbox, Budgie, i3, Enlightenment, etc.).
pub fn prepare_compositor(ctx: &SessionContext) {
    if ctx.desktop_env == DesktopEnv::Mate {
        // Ensure Marco compositing is enabled so transparent overlays don't turn black.
        let _ = ctx.run_as_user(
            "gsettings",
            &["set", "org.mate.Marco.general", "compositing-manager", "true"],
        );
    }
}

pub fn exec(ctx: &SessionContext, cmd: &WmCommand) -> WmResponse {
    match cmd {
        WmCommand::Ping => WmResponse::ok("x11-fallback", json!({ "status": "ready" })),
        WmCommand::PinOverlay { title, rect, .. } => {
            let wid = find_window_id(ctx, title);
            if let Some(ref id) = wid {
                // CRITICAL: _NET_WM_BYPASS_COMPOSITOR = 2 tells compositors NOT to unredirect
                // this window (preventing opaque black background on transparent overlays).
                let _ = ctx.run_as_user(
                    "xprop",
                    &[
                        "-id",
                        id,
                        "-f",
                        "_NET_WM_BYPASS_COMPOSITOR",
                        "32c",
                        "-set",
                        "_NET_WM_BYPASS_COMPOSITOR",
                        "2",
                    ],
                );
                // Remove fullscreen (which causes black unredirected surfaces) and apply above+sticky.
                let _ = ctx.run_as_user("wmctrl", &["-i", "-r", id, "-b", "remove,fullscreen"]);
                let _ = ctx.run_as_user(
                    "wmctrl",
                    &[
                        "-i",
                        "-r",
                        id,
                        "-b",
                        "add,above,sticky,skip_taskbar,skip_pager",
                    ],
                );
                if let Some(r) = rect {
                    let geom = format!("0,{},{},{},{}", r.x, r.y, r.width, r.height);
                    let _ = ctx.run_as_user("wmctrl", &["-i", "-r", id, "-e", &geom]);
                }
                let _ = ctx.run_as_user("xdotool", &["windowraise", id]);
                WmResponse::ok("x11-fallback", json!({ "wid": id }))
            } else {
                // Best-effort by title if window ID lookup tools aren't installed
                let _ = ctx.run_as_user("wmctrl", &["-r", title, "-b", "remove,fullscreen"]);
                let _ = ctx.run_as_user(
                    "wmctrl",
                    &[
                        "-r",
                        title,
                        "-b",
                        "add,above,sticky,skip_taskbar,skip_pager",
                    ],
                );
                if let Some(r) = rect {
                    let geom = format!("0,{},{},{},{}", r.x, r.y, r.width, r.height);
                    let _ = ctx.run_as_user("wmctrl", &["-r", title, "-e", &geom]);
                }
                WmResponse::ok("x11-fallback", json!({ "title": title }))
            }
        }
        WmCommand::UnpinOverlay { title } => {
            let _ = ctx.run_as_user("wmctrl", &["-r", title, "-b", "remove,above,sticky"]);
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::SetAbove { title, above } => {
            let action = if *above { "add,above" } else { "remove,above" };
            let _ = ctx.run_as_user("wmctrl", &["-r", title, "-b", action]);
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::SetSticky { title, sticky } => {
            let action = if *sticky { "add,sticky" } else { "remove,sticky" };
            let _ = ctx.run_as_user("wmctrl", &["-r", title, "-b", action]);
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::SetGeometry { title, rect } => {
            let geom = format!("0,{},{},{},{}", rect.x, rect.y, rect.width, rect.height);
            let _ = ctx.run_as_user("wmctrl", &["-r", title, "-e", &geom]);
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::SetClickThrough { .. } => {
            // Handled natively by Tauri/GTK `set_ignore_cursor_events` on fallback
            WmResponse::ok("x11-fallback", json!({ "delegated_to_gtk": true }))
        }
        WmCommand::RaiseWindow { title } => {
            if let Some(id) = find_window_id(ctx, title) {
                let _ = ctx.run_as_user("xdotool", &["windowraise", &id]);
                let _ = ctx.run_as_user("wmctrl", &["-i", "-r", &id, "-b", "add,above"]);
            } else {
                let _ = ctx.run_as_user("wmctrl", &["-r", title, "-b", "add,above"]);
            }
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::FocusWindow { title } => {
            if let Some(id) = find_window_id(ctx, title) {
                let _ = ctx.run_as_user("wmctrl", &["-i", "-a", &id]);
                let _ = ctx.run_as_user("xdotool", &["windowactivate", "--sync", &id]);
            } else {
                let _ = ctx.run_as_user("wmctrl", &["-a", title]);
            }
            WmResponse::ok("x11-fallback", json!({}))
        }
        WmCommand::ListWindows => {
            let out = ctx
                .run_as_user("wmctrl", &["-l"])
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let windows: Vec<serde_json::Value> = out
                .lines()
                .filter_map(|line| {
                    let mut parts = line.splitn(4, char::is_whitespace);
                    let id = parts.next()?.trim();
                    let _desk = parts.next()?;
                    let _host = parts.next()?;
                    let title = parts.next()?.trim();
                    Some(json!({ "id": id, "title": title }))
                })
                .collect();
            WmResponse::ok("x11-fallback", json!({ "windows": windows }))
        }
    }
}

pub fn find_window_id(ctx: &SessionContext, title: &str) -> Option<String> {
    if let Ok(out) = ctx.run_as_user("xdotool", &["search", "--name", &format!("^{title}$")]) {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = s.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Some(first.to_string());
            }
        }
    }
    if let Ok(out) = ctx.run_as_user("wmctrl", &["-l"]) {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            for line in s.lines() {
                if line.contains(title) {
                    if let Some(id) = line.split_whitespace().next() {
                        return Some(id.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn rect_to_json(rect: &Option<OverlayRect>) -> serde_json::Value {
    match rect {
        Some(r) => json!({ "x": r.x, "y": r.y, "width": r.width, "height": r.height }),
        None => serde_json::Value::Null,
    }
}
