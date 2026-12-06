#![cfg(all(unix, not(target_os = "macos")))]

use super::gnome::{append_gsettings_str_array, parse_dbus_json_response};
use super::session::SessionContext;
use super::{WmCommand, WmResponse};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub const EXTENSION_UUID: &str = "plcguard-overlay@plcguard.ut.ac.ir";
pub const DBUS_NAME: &str = "ir.ut.plcguard.CinnamonBridge";
pub const DBUS_PATH: &str = "/ir/ut/plcguard/CinnamonBridge";
pub const DBUS_IFACE: &str = "ir.ut.plcguard.CinnamonBridge";

const METADATA_JSON: &str = r#"{
  "uuid": "plcguard-overlay@plcguard.ut.ac.ir",
  "name": "PLCGuard Overlay Bridge",
  "description": "Flexible D-Bus window & overlay controller for PLCGuard on Cinnamon (Muffin)",
  "version": "1.0",
  "cinnamon-version": ["4.0", "4.2", "4.4", "4.6", "4.8", "5.0", "5.2", "5.4", "5.6", "5.8", "6.0", "6.2", "6.4", "6.6"]
}
"#;

const EXTENSION_JS: &str = r#"
const Gio = imports.gi.Gio;
const GLib = imports.gi.GLib;
const Main = imports.ui.main;

const DBUS_XML = `
<node>
  <interface name="ir.ut.plcguard.CinnamonBridge">
    <method name="Ping">
      <arg type="s" direction="out" name="result"/>
    </method>
    <method name="Exec">
      <arg type="s" direction="in" name="command_json"/>
      <arg type="s" direction="out" name="result"/>
    </method>
  </interface>
</node>`;

class PLCGuardCinnamonController {
    constructor() {
        this._pinnedTitle = 'PLCGuardOverlay';
        this._pinnedRect = null;
        this._clickThrough = true;
        this._pinnedActive = true;
        this._signals = [];
        this._dbusObj = null;
        this._dbusNameId = 0;
        this._timerId = 0;
    }

    start() {
        this._unredirectDisabled = false;
        try {
            if (global.compositor && typeof global.compositor.disable_unredirect === 'function') {
                global.compositor.disable_unredirect();
                this._unredirectDisabled = 'compositor';
            } else if (typeof imports.gi.Meta !== 'undefined' && typeof imports.gi.Meta.disable_unredirect_for_display === 'function') {
                imports.gi.Meta.disable_unredirect_for_display(global.display);
                this._unredirectDisabled = 'meta';
            }
        } catch (_) {}

        this._dbusObj = Gio.DBusExportedObject.wrapJSObject(DBUS_XML, this);
        this._dbusObj.export(Gio.DBus.session, '/ir/ut/plcguard/CinnamonBridge');
        this._dbusNameId = Gio.bus_own_name(
            Gio.BusType.SESSION,
            'ir.ut.plcguard.CinnamonBridge',
            Gio.BusNameOwnerFlags.ALLOW_REPLACEMENT | Gio.BusNameOwnerFlags.REPLACE,
            null,
            null,
            null
        );

        this._connect(global.display, 'window-created', (_d, win) => {
            this._maybePin(win);
            this._reassert();
        });
        this._connect(global.display, 'notify::focus-window', () => this._reassert());
        this._connect(global.display, 'restacked', () => this._reassert());

        this._timerId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1200, () => {
            if (this._pinnedActive) this._reassert();
            return GLib.SOURCE_CONTINUE;
        });

        this._reassert();
    }

    stop() {
        if (this._unredirectDisabled === 'compositor') {
            try { global.compositor.enable_unredirect(); } catch (_) {}
        } else if (this._unredirectDisabled === 'meta') {
            try { imports.gi.Meta.enable_unredirect_for_display(global.display); } catch (_) {}
        }
        this._unredirectDisabled = false;
        if (this._timerId) {
            GLib.source_remove(this._timerId);
            this._timerId = 0;
        }
        for (const [obj, id] of this._signals) {
            try { obj.disconnect(id); } catch (_) {}
        }
        this._signals = [];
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

    _applyPin(win) {
        if (!win) return false;
        try {
            if (win.is_fullscreen && win.is_fullscreen()) win.unmake_fullscreen();
        } catch (_) {}
        try { win.make_above(); } catch (_) {}
        try { win.stick(); } catch (_) {}
        try { win.raise(); } catch (_) {}

        let rect = this._pinnedRect;
        if (!rect && Main && Main.layoutManager && Main.layoutManager.primaryMonitor) {
            const m = Main.layoutManager.primaryMonitor;
            rect = { x: m.x, y: m.y, width: m.width, height: m.height };
        }
        if (rect && rect.width > 0 && rect.height > 0) {
            try { win.move_resize_frame(false, rect.x, rect.y, rect.width, rect.height); } catch (_) {}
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
        if (t === this._pinnedTitle) this._applyPin(win);
    }

    _reassert() {
        if (!this._pinnedActive) return;
        const win = this._findWindow(this._pinnedTitle);
        if (win) this._applyPin(win);
    }

    Ping() {
        return JSON.stringify({
            ok: true,
            backend: 'cinnamon-extension',
            pinnedTitle: this._pinnedTitle,
            pinnedActive: this._pinnedActive,
        });
    }

    Exec(commandJson) {
        try {
            const req = JSON.parse(commandJson || '{}');
            const op = req.op || '';
            const title = req.title || this._pinnedTitle;

            if (op === 'ping' || op === 'status') return this.Ping();
            if (op === 'pin_overlay') {
                this._pinnedTitle = title;
                this._pinnedRect = req.rect || this._pinnedRect;
                if (typeof req.click_through === 'boolean') this._clickThrough = req.click_through;
                this._pinnedActive = true;
                const win = this._findWindow(title);
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension', found: win ? this._applyPin(win) : false });
            }
            if (op === 'unpin_overlay') {
                this._pinnedActive = false;
                const win = this._findWindow(title);
                if (win) {
                    try { win.unmake_above(); } catch (_) {}
                    try { win.unstick(); } catch (_) {}
                }
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'set_above') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                if (req.above) win.make_above(); else win.unmake_above();
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'set_sticky') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                if (req.sticky) win.stick(); else win.unstick();
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'set_geometry') {
                const win = this._findWindow(title);
                const r = req.rect;
                if (title === this._pinnedTitle && r) this._pinnedRect = r;
                if (!win || !r) return JSON.stringify({ ok: false, error: 'window_or_rect_missing' });
                win.move_resize_frame(false, r.x, r.y, r.width, r.height);
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'set_click_through') {
                this._clickThrough = !!req.click_through;
                const win = this._findWindow(title);
                if (win) {
                    const actor = win.get_compositor_private ? win.get_compositor_private() : null;
                    if (actor && typeof actor.reactive !== 'undefined') actor.reactive = !this._clickThrough;
                }
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'raise') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                this._applyPin(win);
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'focus_window') {
                const win = this._findWindow(title);
                if (!win) return JSON.stringify({ ok: false, error: 'window_not_found' });
                try { win.unminimize(); } catch (_) {}
                try { win.activate(global.get_current_time()); } catch (_) {}
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension' });
            }
            if (op === 'list_windows') {
                const list = this._allWindows().map((w) => ({
                    title: (w.get_title && w.get_title()) || '',
                    above: !!(w.is_above && w.is_above()),
                }));
                return JSON.stringify({ ok: true, backend: 'cinnamon-extension', windows: list });
            }
            return JSON.stringify({ ok: false, error: `unknown_op:${op}` });
        } catch (e) {
            return JSON.stringify({ ok: false, error: String(e) });
        }
    }
}

let _ctrl = null;
function init() {}
function enable() {
    _ctrl = new PLCGuardCinnamonController();
    _ctrl.start();
}
function disable() {
    if (_ctrl) {
        _ctrl.stop();
        _ctrl = null;
    }
}
"#;

/// Automatically installs and activates the Cinnamon extension with multiple fallbacks and retries.
pub fn install_and_activate(ctx: &SessionContext) -> bool {
    let user_dir = ctx
        .home
        .join(".local/share/cinnamon/extensions")
        .join(EXTENSION_UUID);
    let _ = ctx.write_user_file(&user_dir.join("metadata.json"), METADATA_JSON, false);
    let _ = ctx.write_user_file(&user_dir.join("extension.js"), EXTENSION_JS, false);

    if ctx.is_root {
        let sys_dir = PathBuf::from("/usr/share/cinnamon/extensions").join(EXTENSION_UUID);
        let _ = ctx.write_system_file(&sys_dir.join("metadata.json"), METADATA_JSON, false);
        let _ = ctx.write_system_file(&sys_dir.join("extension.js"), EXTENSION_JS, false);
    }

    // Disable Muffin unredirect-fullscreen-windows so transparent overlay never turns black
    let _ = ctx.run_as_user(
        "gsettings",
        &["set", "org.cinnamon.muffin", "unredirect-fullscreen-windows", "false"],
    );

    if ping(ctx) {
        return true;
    }

    for attempt in 0..5 {
        // Fallback A: gsettings org.cinnamon enabled-extensions
        if let Ok(out) = ctx.run_as_user("gsettings", &["get", "org.cinnamon", "enabled-extensions"]) {
            if out.status.success() {
                let current = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !current.contains(EXTENSION_UUID) {
                    let updated = append_gsettings_str_array(&current, EXTENSION_UUID);
                    let _ = ctx.run_as_user(
                        "gsettings",
                        &["set", "org.cinnamon", "enabled-extensions", &updated],
                    );
                }
            }
        }

        // Fallback B: D-Bus EnableExtension / ReloadExtension
        let _ = ctx.dbus_call_string(
            "org.Cinnamon",
            "/org/Cinnamon",
            "org.Cinnamon.EnableExtension",
            Some(EXTENSION_UUID),
        );
        let _ = ctx.run_as_user(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.Cinnamon",
                "--object-path",
                "/org/Cinnamon",
                "--method",
                "org.Cinnamon.ReloadExtension",
                EXTENSION_UUID,
                "EXTENSION",
            ],
        );

        thread::sleep(Duration::from_millis(350 + attempt * 250));
        if ping(ctx) {
            return true;
        }
    }

    false
}

pub fn ping(ctx: &SessionContext) -> bool {
    ctx.dbus_call_string(DBUS_NAME, DBUS_PATH, &format!("{DBUS_IFACE}.Ping"), None)
        .map(|s| s.contains("\"ok\":true") || s.contains("cinnamon-extension"))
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
    parse_dbus_json_response("cinnamon-extension", &raw)
}
