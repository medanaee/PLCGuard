#![cfg(all(unix, not(target_os = "macos")))]

use super::session::SessionContext;
use super::{WmCommand, WmResponse};
use serde_json::json;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub const EXTENSION_UUID: &str = "plcguard-overlay@plcguard.ut.ac.ir";
pub const DBUS_NAME: &str = "ir.ut.plcguard.GnomeBridge";
pub const DBUS_PATH: &str = "/ir/ut/plcguard/GnomeBridge";
pub const DBUS_IFACE: &str = "ir.ut.plcguard.GnomeBridge";

const METADATA_JSON: &str = r#"{
  "uuid": "plcguard-overlay@plcguard.ut.ac.ir",
  "name": "PLCGuard Overlay Bridge",
  "description": "Flexible D-Bus window & overlay controller for PLCGuard Exam Monitor",
  "version": 1,
  "shell-version": ["40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "50"]
}
"#;

/// Shared core logic injected into both GNOME 45+ (ESM) and GNOME 40-44 (legacy) extensions.
/// Exposes a flexible JSON D-Bus API (`Ping`, `Exec`) and reactively pins the overlay window
/// above all normal & fullscreen windows without triggering Mutter fullscreen unredirection (black screen).
const GNOME_SHARED_CORE: &str = r#"
const DBUS_XML = `
<node>
  <interface name="ir.ut.plcguard.GnomeBridge">
    <method name="Ping">
      <arg type="s" direction="out" name="result"/>
    </method>
    <method name="Exec">
      <arg type="s" direction="in" name="command_json"/>
      <arg type="s" direction="out" name="result"/>
    </method>
  </interface>
</node>`;

class PLCGuardController {
    constructor() {
        this._pinnedTitle = 'PLCGuardOverlay';
        this._pinnedRect = null;
        this._clickThrough = true;
        this._pinnedActive = true;
        this._signals = [];
        this._winSignals = new Map();
        this._dbusObj = null;
        this._dbusNameId = 0;
        this._reassertTimer = 0;
    }

    start() {
        // Prevent Mutter fullscreen unredirection (fixes black transparent overlay on GNOME 40-50)
        this._unredirectDisabled = false;
        try {
            if (global.compositor && typeof global.compositor.disable_unredirect === 'function') {
                global.compositor.disable_unredirect();
                this._unredirectDisabled = 'compositor';
            } else if (typeof Meta !== 'undefined' && typeof Meta.disable_unredirect_for_display === 'function') {
                Meta.disable_unredirect_for_display(global.display);
                this._unredirectDisabled = 'meta';
            }
        } catch (_) {}

        this._dbusObj = Gio.DBusExportedObject.wrapJSObject(DBUS_XML, this);
        this._dbusObj.export(Gio.DBus.session, '/ir/ut/plcguard/GnomeBridge');
        this._dbusNameId = Gio.bus_own_name(
            Gio.BusType.SESSION,
            'ir.ut.plcguard.GnomeBridge',
            Gio.BusNameOwnerFlags.ALLOW_REPLACEMENT | Gio.BusNameOwnerFlags.REPLACE,
            null,
            null,
            null
        );

        this._connect(global.display, 'window-created', (_d, win) => {
            this._maybePin(win);
            this._reassertPinned();
        });
        this._connect(global.display, 'notify::focus-window', () => {
            this._reassertPinned();
        });
        this._connect(global.display, 'restacked', () => {
            this._reassertPinned();
        });
        if (global.window_manager) {
            this._connect(global.window_manager, 'map', (_wm, actor) => {
                if (actor && actor.meta_window) {
                    this._maybePin(actor.meta_window);
                }
                this._reassertPinned();
            });
        }

        // Gentle periodic re-assertion in case a fullscreen app grabs top layer
        this._reassertTimer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1200, () => {
            if (this._pinnedActive) {
                this._reassertPinned();
            }
            return GLib.SOURCE_CONTINUE;
        });

        this._reassertPinned();
    }

    stop() {
        if (this._unredirectDisabled === 'compositor') {
            try { global.compositor.enable_unredirect(); } catch (_) {}
        } else if (this._unredirectDisabled === 'meta') {
            try { Meta.enable_unredirect_for_display(global.display); } catch (_) {}
        }
        this._unredirectDisabled = false;
        if (this._reassertTimer) {
            GLib.source_remove(this._reassertTimer);
            this._reassertTimer = 0;
        }
        for (const [obj, id] of this._signals) {
            try { obj.disconnect(id); } catch (_) {}
        }
        this._signals = [];
        for (const [win, ids] of this._winSignals.entries()) {
            for (const id of ids) {
                try { win.disconnect(id); } catch (_) {}
            }
        }
        this._winSignals.clear();
        if (this._dbusObj) {
            try { this._dbusObj.unexport(); } catch (_) {}
            this._dbusObj = null;
        }
        if (this._dbusNameId) {
            try { Gio.bus_unown_name(this._dbusNameId); } catch (_) {}
            this._dbusNameId = 0;
        }
    }

    _connect(obj, sig, cb) {
        try {
            const id = obj.connect(sig, cb);
            this._signals.push([obj, id]);
        } catch (_) {}
    }

    _allWindows() {
        // GNOME 48+ moved get_window_actors onto global.compositor; fall back to global.get_window_actors for 40-47.
        let actors = [];
        try {
            if (global.compositor && typeof global.compositor.get_window_actors === 'function') {
                actors = global.compositor.get_window_actors();
            } else if (typeof global.get_window_actors === 'function') {
                actors = global.get_window_actors();
            }
        } catch (_) {}
        const wins = [];
        for (const a of actors) {
            const w = a.get_meta_window ? a.get_meta_window() : a.meta_window;
            if (w) wins.push(w);
        }
        return wins;
    }

    _findWindow(title) {
        if (!title) return null;
        const lower = title.toLowerCase();
        for (const w of this._allWindows()) {
            const t = (w.get_title ? w.get_title() : '') || '';
            if (t === title || t.toLowerCase() === lower) return w;
        }
        for (const w of this._allWindows()) {
            const t = (w.get_title ? w.get_title() : '') || '';
            if (t.toLowerCase().includes(lower)) return w;
        }
        return null;
    }

    _attachWindowWatchers(win) {
        if (this._winSignals.has(win)) return;
        const ids = [];
        try {
            ids.push(win.connect('notify::above', () => {
                if (this._pinnedActive && !win.is_above()) {
                    try { win.make_above(); } catch (_) {}
                }
            }));
            ids.push(win.connect('notify::fullscreen', () => {
                // Never allow Mutter fullscreen state on the overlay (prevents opaque black unredirected surface)
                if (this._pinnedActive && win.is_fullscreen && win.is_fullscreen()) {
                    try { win.unmake_fullscreen(); } catch (_) {}
                    this._applyPin(win);
                }
            }));
            ids.push(win.connect('unmanaged', () => {
                this._winSignals.delete(win);
            }));
        } catch (_) {}
        this._winSignals.set(win, ids);
    }

    _applyPin(win) {
        if (!win) return false;
        this._attachWindowWatchers(win);
        try {
            if (win.is_fullscreen && win.is_fullscreen()) {
                win.unmake_fullscreen();
            }
        } catch (_) {}
        try { win.make_above(); } catch (_) {}
        try { win.stick(); } catch (_) {}
        try { win.raise(); } catch (_) {}

        let rect = this._pinnedRect ? { ...this._pinnedRect } : null;
        const pm = (Main && Main.layoutManager) ? Main.layoutManager.primaryMonitor : null;
        if (!rect && pm) {
            rect = { x: pm.x, y: pm.y, width: pm.width, height: pm.height };
        }
        if (rect && rect.width > 0 && rect.height > 0) {
            // CRITICAL: Never match the exact monitor width+height on an undecorated window,
            // otherwise Mutter treats it as legacy-fullscreen and hides the top bar & Ubuntu Dock!
            if (pm && rect.width >= pm.width && rect.height >= pm.height) {
                rect.height = Math.max(100, pm.height - 2);
            }
            try {
                win.move_resize_frame(false, rect.x, rect.y, rect.width, rect.height);
            } catch (_) {}
        }

        try {
            const actor = win.get_compositor_private ? win.get_compositor_private() : null;
            if (actor) {
                const parent = actor.get_parent ? actor.get_parent() : null;
                if (parent && parent.set_child_above_sibling) {
                    parent.set_child_above_sibling(actor, null);
                }
                if (typeof actor.reactive !== 'undefined') {
                    actor.reactive = !this._clickThrough;
                }
            }
        } catch (_) {}
        return true;
    }

    _maybePin(win) {
        if (!this._pinnedActive || !win) return;
        const t = (win.get_title ? win.get_title() : '') || '';
        if (t === this._pinnedTitle) {
            this._applyPin(win);
        }
    }

    _reassertPinned() {
        if (!this._pinnedActive) return;
        const win = this._findWindow(this._pinnedTitle);
        if (win) {
            this._applyPin(win);
        }
    }

    Ping() {
        return JSON.stringify({
            ok: true,
            backend: 'gnome-extension',
            pinnedTitle: this._pinnedTitle,
            pinnedActive: this._pinnedActive,
            clickThrough: this._clickThrough,
        });
    }

    Exec(commandJson) {
        try {
            const req = JSON.parse(commandJson || '{}');
            const op = req.op || '';
            const title = req.title || this._pinnedTitle;

            if (op === 'ping' || op === 'status') {
                return this.Ping();
            }
            if (op === 'pin_overlay') {
                this._pinnedTitle = title;
                this._pinnedRect = req.rect || this._pinnedRect;
                if (typeof req.click_through === 'boolean') {
                    this._clickThrough = req.click_through;
                }
                this._pinnedActive = true;
                const win = this._findWindow(title);
                const found = win ? this._applyPin(win) : false;
                return JSON.stringify({ ok: true, backend: 'gnome-extension', found });
            }
            if (op === 'unpin_overlay') {
                this._pinnedActive = false;
                const win = this._findWindow(title);
                if (win) {
                    try { win.unmake_above(); } catch (_) {}
                    try { win.unstick(); } catch (_) {}
                }
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'set_above') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                if (req.above) win.make_above(); else win.unmake_above();
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'set_sticky') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                if (req.sticky) win.stick(); else win.unstick();
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'set_geometry') {
                const win = this._findWindow(title);
                const r = req.rect;
                if (title === this._pinnedTitle && r) this._pinnedRect = r;
                if (!win || !r) return JSON.stringify({ ok: false, error: 'window_or_rect_missing' });
                win.move_resize_frame(false, r.x, r.y, r.width, r.height);
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'set_click_through') {
                this._clickThrough = !!req.click_through;
                const win = this._findWindow(title);
                if (win) {
                    const actor = win.get_compositor_private ? win.get_compositor_private() : null;
                    if (actor && typeof actor.reactive !== 'undefined') {
                        actor.reactive = !this._clickThrough;
                    }
                }
                return JSON.stringify({ ok: true, backend: 'gnome-extension', clickThrough: this._clickThrough });
            }
            if (op === 'raise') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                this._applyPin(win);
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'focus_window') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                try { win.unminimize(); } catch (_) {}
                try { win.activate(global.get_current_time()); } catch (_) {}
                return JSON.stringify({ ok: true, backend: 'gnome-extension' });
            }
            if (op === 'list_windows') {
                const list = this._allWindows().map((w) => ({
                    title: (w.get_title && w.get_title()) || '',
                    wm_class: (w.get_wm_class && w.get_wm_class()) || '',
                    above: !!(w.is_above && w.is_above()),
                    fullscreen: !!(w.is_fullscreen && w.is_fullscreen()),
                }));
                return JSON.stringify({ ok: true, backend: 'gnome-extension', windows: list });
            }
            return JSON.stringify({ ok: false, error: `unknown_op:${op}` });
        } catch (e) {
            return JSON.stringify({ ok: false, error: String(e) });
        }
    }
}
"#;

fn gnome_extension_js_esm() -> String {
    format!(
        r#"import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {{ Extension }} from 'resource:///org/gnome/shell/extensions/extension.js';
{GNOME_SHARED_CORE}
export default class PLCGuardOverlayExtension extends Extension {{
    enable() {{
        this._ctrl = new PLCGuardController();
        this._ctrl.start();
    }}
    disable() {{
        if (this._ctrl) {{
            this._ctrl.stop();
            this._ctrl = null;
        }}
    }}
}}
"#
    )
}

fn gnome_extension_js_legacy() -> String {
    format!(
        r#"const {{ Gio, GLib, Meta }} = imports.gi;
const Main = imports.ui.main;
{GNOME_SHARED_CORE}
let _ctrl = null;
function init() {{}}
function enable() {{
    _ctrl = new PLCGuardController();
    _ctrl.start();
}}
function disable() {{
    if (_ctrl) {{
        _ctrl.stop();
        _ctrl = null;
    }}
}}
"#
    )
}

fn detect_gnome_major_version(ctx: &SessionContext) -> u32 {
    if let Ok(out) = ctx.run_as_user("gnome-shell", &["--version"]) {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            // e.g. "GNOME Shell 46.0"
            for tok in s.split_whitespace() {
                if let Some(major) = tok.split('.').next() {
                    if let Ok(v) = major.parse::<u32>() {
                        if v >= 3 && v <= 99 {
                            return v;
                        }
                    }
                }
            }
        }
    }
    46 // Default to modern ESM (GNOME 45+)
}

/// Automatically installs and activates the GNOME Shell extension with multiple fallbacks and retries.
/// Preserves ALL existing user extensions (including Ubuntu Dock / Dash-to-Dock / AppIndicators / Taskbar).
/// Zero user clicks required.
pub fn install_and_activate(ctx: &SessionContext) -> bool {
    let major = detect_gnome_major_version(ctx);
    let ext_js = if major >= 45 {
        gnome_extension_js_esm()
    } else {
        gnome_extension_js_legacy()
    };

    // 1. Write to user extension directory (primary)
    let user_dir = ctx
        .home
        .join(".local/share/gnome-shell/extensions")
        .join(EXTENSION_UUID);
    let _ = ctx.write_user_file(&user_dir.join("metadata.json"), METADATA_JSON, false);
    let _ = ctx.write_user_file(&user_dir.join("extension.js"), &ext_js, false);

    // 2. Also install system-wide if running as root (fallback for locked-down profiles)
    if ctx.is_root {
        let sys_dir = PathBuf::from("/usr/share/gnome-shell/extensions").join(EXTENSION_UUID);
        let _ = ctx.write_system_file(&sys_dir.join("metadata.json"), METADATA_JSON, false);
        let _ = ctx.write_system_file(&sys_dir.join("extension.js"), &ext_js, false);
    }

    // 3. Ensure user extensions are allowed and version validation won't block us on newer GNOME releases
    let _ = ctx.run_as_user(
        "gsettings",
        &["set", "org.gnome.shell", "disable-user-extensions", "false"],
    );
    let _ = ctx.run_as_user(
        "gsettings",
        &[
            "set",
            "org.gnome.shell",
            "disable-extension-version-validation",
            "true",
        ],
    );

    // 4. Already alive?
    if ping(ctx) {
        return true;
    }

    // 5. Try enabling cleanly without restarting GNOME Shell first (preserves all existing extensions!)
    if try_enable_loop(ctx, 3) {
        return true;
    }

    // 6. On GNOME X11, a newly written extension directory may require a gentle in-place
    //    GNOME Shell reload so Mutter rescans ~/.local/share/gnome-shell/extensions.
    //    NEVER kill gnome-shell on Wayland (that would terminate the user's session!).
    if is_x11_session(ctx) {
        soft_restart_gnome_shell_x11(ctx);
        if try_enable_loop(ctx, 4) {
            return true;
        }
    }

    false
}

fn is_x11_session(ctx: &SessionContext) -> bool {
    let st = ctx.xdg_session_type.to_lowercase();
    if st == "x11" {
        return true;
    }
    if st == "wayland" {
        return false;
    }
    ctx.wayland_display.is_empty() && !ctx.display.is_empty()
}

/// Performs a gentle in-place GNOME Shell reload on X11 ONLY (keeps open apps, dock, taskbar & extensions intact).
fn soft_restart_gnome_shell_x11(ctx: &SessionContext) {
    // Method 1: Meta.restart via D-Bus Eval (cleanest if enabled)
    let eval_ok = ctx
        .dbus_call_string(
            "org.gnome.Shell",
            "/org/gnome/Shell",
            "org.gnome.Shell.Eval",
            Some("Meta.restart('PLCGuard')"),
        )
        .map(|s| s.contains("true"))
        .unwrap_or(false);

    // Method 2: SIGHUP to gnome-shell on X11 triggers an in-place soft reload without closing windows
    if !eval_ok {
        let _ = ctx.run_as_user("pkill", &["-HUP", "-x", "gnome-shell"]);
    }

    // Wait for GNOME Shell D-Bus to come back up (up to ~4.5s)
    thread::sleep(Duration::from_millis(1200));
    for _ in 0..10 {
        let alive = ctx
            .dbus_call_string(
                "org.gnome.Shell",
                "/org/gnome/Shell",
                "org.gnome.Shell.Extensions.ListExtensions",
                None,
            )
            .is_ok();
        if alive {
            break;
        }
        thread::sleep(Duration::from_millis(350));
    }
}

fn try_enable_loop(ctx: &SessionContext, attempts: u64) -> bool {
    for attempt in 0..attempts {
        // Primary & safest: gnome-extensions enable (never touches other extensions like Ubuntu Dock!)
        let _ = ctx.run_as_user("gnome-extensions", &["enable", EXTENSION_UUID]);

        // Secondary & safe: D-Bus EnableExtension (also appends cleanly without overwriting)
        let _ = ctx.dbus_call_string(
            "org.gnome.Shell",
            "/org/gnome/Shell",
            "org.gnome.Shell.Extensions.EnableExtension",
            Some(EXTENSION_UUID),
        );

        // Tertiary: safe merge into gsettings enabled-extensions ONLY while preserving all existing UUIDs
        ensure_in_gsettings_enabled_safe(ctx);

        // Reload extension if Shell already discovered it
        let _ = ctx.dbus_call_string(
            "org.gnome.Shell",
            "/org/gnome/Shell",
            "org.gnome.Shell.Extensions.ReloadExtension",
            Some(EXTENSION_UUID),
        );

        thread::sleep(Duration::from_millis(350 + attempt * 250));
        if ping(ctx) {
            return true;
        }
    }
    false
}

/// Safely adds our UUID to `org.gnome.shell enabled-extensions` WITHOUT ever wiping out
/// existing extensions (such as `ubuntu-dock@ubuntu.com`, `ding@rastersoft.com`, `ubuntu-appindicators@ubuntu.com`).
fn ensure_in_gsettings_enabled_safe(ctx: &SessionContext) {
    let mut existing: Vec<String> = Vec::new();

    // 1. Collect currently enabled extensions from `gnome-extensions list --enabled`
    if let Ok(out) = ctx.run_as_user("gnome-extensions", &["list", "--enabled"]) {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let u = line.trim();
                if !u.is_empty() && !existing.iter().any(|x| x == u) {
                    existing.push(u.to_string());
                }
            }
        }
    }

    // 2. Collect from `gsettings get org.gnome.shell enabled-extensions`
    let gsettings_raw = ctx
        .run_as_user("gsettings", &["get", "org.gnome.shell", "enabled-extensions"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    let Some(raw) = gsettings_raw else {
        // If we cannot even read gsettings reliably, DO NOT write to it (prevents wiping user's dock/extensions!).
        return;
    };

    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        for part in inner.split(',') {
            let u = part.trim().trim_matches('\'').trim_matches('"').trim();
            if !u.is_empty() && !existing.iter().any(|x| x == u) {
                existing.push(u.to_string());
            }
        }
    }

    // Already present? Nothing to touch!
    if existing.iter().any(|x| x == EXTENSION_UUID) && raw.contains(EXTENSION_UUID) {
        return;
    }

    existing.push(EXTENSION_UUID.to_string());
    let formatted = format!(
        "[{}]",
        existing
            .iter()
            .map(|u| format!("'{u}'"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = ctx.run_as_user(
        "gsettings",
        &["set", "org.gnome.shell", "enabled-extensions", &formatted],
    );

    // Only remove our own UUID from disabled-extensions if it somehow landed there
    if let Ok(out) = ctx.run_as_user("gsettings", &["get", "org.gnome.shell", "disabled-extensions"]) {
        if out.status.success() {
            let current = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if current.contains(EXTENSION_UUID) {
                let updated = remove_from_gsettings_str_array(&current, EXTENSION_UUID);
                let _ = ctx.run_as_user(
                    "gsettings",
                    &["set", "org.gnome.shell", "disabled-extensions", &updated],
                );
            }
        }
    }
}

pub fn append_gsettings_str_array(raw: &str, item: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "@as []" || trimmed == "[]" || trimmed.is_empty() {
        return format!("['{item}']");
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let inner = inner.trim();
        if inner.is_empty() {
            return format!("['{item}']");
        }
        return format!("[{inner}, '{item}']");
    }
    format!("['{item}']")
}

pub fn remove_from_gsettings_str_array(raw: &str, item: &str) -> String {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return "@as []".into();
    };
    let kept: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.trim_matches('\'').trim_matches('"') != item)
        .collect();
    if kept.is_empty() {
        "@as []".into()
    } else {
        format!("[{}]", kept.join(", "))
    }
}

pub fn ping(ctx: &SessionContext) -> bool {
    ctx.dbus_call_string(DBUS_NAME, DBUS_PATH, &format!("{DBUS_IFACE}.Ping"), None)
        .map(|s| s.contains("\"ok\":true") || s.contains("gnome-extension"))
        .unwrap_or(false)
}

pub fn exec(ctx: &SessionContext, cmd: &WmCommand) -> Result<WmResponse, String> {
    let payload = cmd.to_json_string();
    let raw = ctx.dbus_call_string(
        DBUS_NAME,
        DBUS_PATH,
        &format!("{DBUS_IFACE}.Exec"),
        Some(&payload),
    )?;
    parse_dbus_json_response("gnome-extension", &raw)
}

/// Extracts JSON payload from `gdbus`/`busctl`/`dbus-send` formatted string output.
pub fn parse_dbus_json_response(backend: &str, raw: &str) -> Result<WmResponse, String> {
    let start = raw.find('{');
    let end = raw.rfind('}');
    if let (Some(s), Some(e)) = (start, end) {
        if e >= s {
            let slice = &raw[s..=e];
            // gdbus escapes quotes inside single-quoted tuples; busctl escapes inside double quotes.
            let unescaped = slice.replace("\\\"", "\"").replace("\\'", "'");
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&unescaped) {
                let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
                let err = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                return Ok(WmResponse {
                    ok,
                    backend: backend.to_string(),
                    data: val,
                    error: err,
                });
            }
        }
    }
    Ok(WmResponse::ok(backend, json!({ "raw": raw })))
}
