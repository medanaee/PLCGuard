#![cfg(all(unix, not(target_os = "macos")))]

use super::session::SessionContext;
use super::{WmCommand, WmResponse};
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

/// Self-contained zero-dependency Python 3 bridge for XFCE (Xfwm4) and X11 compositors.
/// Uses `ctypes` (libX11 + libXext XShape) with CLI fallbacks (`xprop`, `wmctrl`, `xdotool`).
/// Exposes a flexible newline-delimited JSON-RPC Unix socket API.
const XFCE_BRIDGE_PY: &str = r#"#!/usr/bin/env python3
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time

SOCK_PATH = sys.argv[1] if len(sys.argv) > 1 else f"/tmp/plcguard-wm-bridge-{os.getuid()}.sock"

state = {
    "pinned_title": "PLCGuardOverlay",
    "pinned_active": True,
    "rect": None,
    "click_through": True,
}
lock = threading.Lock()

# Best-effort X11 / XShape ctypes bindings for zero-dependency click-through & bypass-compositor
_x11 = None
_xext = None
try:
    _x11 = ctypes.CDLL("libX11.so.6")
    _x11.XOpenDisplay.restype = ctypes.c_void_p
    _x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    _x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    _x11.XFlush.argtypes = [ctypes.c_void_p]
    _x11.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    try:
        _xext = ctypes.CDLL("libXext.so.6")
    except Exception:
        _xext = None
except Exception:
    _x11 = None


def run_cmd(args):
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=2)
        return r.returncode == 0, r.stdout.strip()
    except Exception:
        return False, ""


def find_wid(title):
    ok, out = run_cmd(["xdotool", "search", "--name", f"^{title}$"])
    if ok and out:
        for line in out.splitlines():
            line = line.strip()
            if line:
                return line
    ok, out = run_cmd(["wmctrl", "-l"])
    if ok and out:
        for line in out.splitlines():
            if title in line:
                parts = line.split()
                if parts:
                    return parts[0]
    return None


def set_click_through_xshape(wid_str, click_through):
    if not _x11 or not _xext or not wid_str:
        return False
    try:
        wid = int(wid_str, 0)
        dpy = _x11.XOpenDisplay(None)
        if not dpy:
            return False
        try:
            # ShapeInput = 2, ShapeSet = 0
            if click_through:
                _xext.XShapeCombineRectangles(
                    ctypes.c_void_p(dpy),
                    ctypes.c_ulong(wid),
                    ctypes.c_int(2),
                    ctypes.c_int(0),
                    ctypes.c_int(0),
                    None,
                    ctypes.c_int(0),
                    ctypes.c_int(0),
                    ctypes.c_int(0),
                )
            else:
                _xext.XShapeCombineMask(
                    ctypes.c_void_p(dpy),
                    ctypes.c_ulong(wid),
                    ctypes.c_int(2),
                    ctypes.c_int(0),
                    ctypes.c_int(0),
                    ctypes.c_ulong(0),
                    ctypes.c_int(0),
                )
            _x11.XFlush(dpy)
            return True
        finally:
            _x11.XCloseDisplay(dpy)
    except Exception:
        return False


def apply_pin(title, rect, click_through):
    wid = find_wid(title)
    if not wid:
        return False
    # CRITICAL: _NET_WM_BYPASS_COMPOSITOR = 2 forces compositing (prevents black screen on xfwm4!)
    run_cmd(["xprop", "-id", wid, "-f", "_NET_WM_BYPASS_COMPOSITOR", "32c", "-set", "_NET_WM_BYPASS_COMPOSITOR", "2"])
    # Never leave fullscreen flag set (causes xfwm4 unredirect -> black screen)
    run_cmd(["wmctrl", "-i", "-r", wid, "-b", "remove,fullscreen"])
    run_cmd(["wmctrl", "-i", "-r", wid, "-b", "add,above,sticky,skip_taskbar,skip_pager"])
    if rect and rect.get("width", 0) > 0 and rect.get("height", 0) > 0:
        geom = f"0,{rect['x']},{rect['y']},{rect['width']},{rect['height']}"
        run_cmd(["wmctrl", "-i", "-r", wid, "-e", geom])
    run_cmd(["xdotool", "windowraise", wid])
    if _x11:
        try:
            dpy = _x11.XOpenDisplay(None)
            if dpy:
                _x11.XRaiseWindow(dpy, int(wid, 0))
                _x11.XFlush(dpy)
                _x11.XCloseDisplay(dpy)
        except Exception:
            pass
    set_click_through_xshape(wid, click_through)
    return True


def handle_cmd(req):
    op = req.get("op", "")
    title = req.get("title") or state["pinned_title"]

    if op in ("ping", "status"):
        return {"ok": True, "backend": "xfce-bridge", "pid": os.getpid()}

    if op == "pin_overlay":
        with lock:
            state["pinned_title"] = title
            if req.get("rect"):
                state["rect"] = req["rect"]
            if isinstance(req.get("click_through"), bool):
                state["click_through"] = req["click_through"]
            state["pinned_active"] = True
            r, ct = state["rect"], state["click_through"]
        found = apply_pin(title, r, ct)
        return {"ok": True, "backend": "xfce-bridge", "found": found}

    if op == "unpin_overlay":
        with lock:
            state["pinned_active"] = False
        wid = find_wid(title)
        if wid:
            run_cmd(["wmctrl", "-i", "-r", wid, "-b", "remove,above,sticky"])
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "set_above":
        wid = find_wid(title)
        if wid:
            act = "add,above" if req.get("above") else "remove,above"
            run_cmd(["wmctrl", "-i", "-r", wid, "-b", act])
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "set_sticky":
        wid = find_wid(title)
        if wid:
            act = "add,sticky" if req.get("sticky") else "remove,sticky"
            run_cmd(["wmctrl", "-i", "-r", wid, "-b", act])
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "set_geometry":
        r = req.get("rect")
        with lock:
            if title == state["pinned_title"] and r:
                state["rect"] = r
        wid = find_wid(title)
        if wid and r:
            geom = f"0,{r['x']},{r['y']},{r['width']},{r['height']}"
            run_cmd(["wmctrl", "-i", "-r", wid, "-e", geom])
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "set_click_through":
        ct = bool(req.get("click_through", True))
        with lock:
            state["click_through"] = ct
        wid = find_wid(title)
        applied = set_click_through_xshape(wid, ct)
        return {"ok": True, "backend": "xfce-bridge", "xshape": applied}

    if op == "raise":
        with lock:
            r, ct = state["rect"], state["click_through"]
        apply_pin(title, r, ct)
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "focus_window":
        wid = find_wid(title)
        if wid:
            run_cmd(["wmctrl", "-i", "-a", wid])
            run_cmd(["xdotool", "windowactivate", "--sync", wid])
        else:
            run_cmd(["wmctrl", "-a", title])
        return {"ok": True, "backend": "xfce-bridge"}

    if op == "list_windows":
        ok, out = run_cmd(["wmctrl", "-l"])
        wins = []
        if ok and out:
            for line in out.splitlines():
                parts = line.split(None, 3)
                if len(parts) >= 4:
                    wins.append({"id": parts[0], "title": parts[3]})
        return {"ok": True, "backend": "xfce-bridge", "windows": wins}

    return {"ok": False, "error": f"unknown_op:{op}"}


def watchdog_loop():
    while True:
        time.sleep(1.2)
        with lock:
            active = state["pinned_active"]
            title = state["pinned_title"]
            rect = state["rect"]
            ct = state["click_through"]
        if active:
            apply_pin(title, rect, ct)


def main():
    try:
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)
    except Exception:
        pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o660)
    srv.listen(16)

    t = threading.Thread(target=watchdog_loop, daemon=True)
    t.start()

    while True:
        try:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(65536).decode("utf-8", errors="replace").strip()
                if not data:
                    continue
                req = json.loads(data)
                resp = handle_cmd(req)
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        except Exception:
            pass


if __name__ == "__main__":
    main()
"#;

pub fn socket_path(ctx: &SessionContext) -> PathBuf {
    if !ctx.xdg_runtime_dir.is_empty() {
        PathBuf::from(&ctx.xdg_runtime_dir).join("plcguard-wm-bridge.sock")
    } else {
        PathBuf::from(format!("/tmp/plcguard-wm-bridge-{}.sock", ctx.uid))
    }
}

/// Automatically configures XFCE compositor (fixing black screen!) and launches the persistent bridge daemon.
pub fn install_and_activate(ctx: &SessionContext) -> bool {
    // 1. CRITICAL XFCE BLACK-SCREEN FIX:
    //    Ensure xfwm4 compositing is enabled AND fullscreen/overlay unredirection is disabled.
    let _ = ctx.run_as_user(
        "xfconf-query",
        &["-c", "xfwm4", "-p", "/general/use_compositing", "-s", "true"],
    );
    let _ = ctx.run_as_user(
        "xfconf-query",
        &["-c", "xfwm4", "-p", "/general/unredirect_overlays", "-s", "false"],
    );
    let _ = ctx.run_as_user(
        "xfconf-query",
        &["-c", "xfwm4", "-p", "/general/show_popup_shadow", "-s", "false"],
    );

    // 2. Write the Python3 X11/XShape bridge script
    let script_path = ctx.home.join(".local/share/plcguard/xfce-overlay-bridge.py");
    let _ = ctx.write_user_file(&script_path, XFCE_BRIDGE_PY, true);

    if ping(ctx) {
        return true;
    }

    // 3. Launch bridge daemon with retries
    let sock = socket_path(ctx);
    let script_str = script_path.to_string_lossy().into_owned();
    let sock_str = sock.to_string_lossy().into_owned();

    for attempt in 0..4 {
        let _ = ctx.spawn_as_user("python3", &[&script_str, &sock_str]);
        thread::sleep(Duration::from_millis(250 + attempt * 200));
        if ping(ctx) {
            return true;
        }
    }

    false
}

pub fn ping(ctx: &SessionContext) -> bool {
    exec(ctx, &WmCommand::Ping).map(|r| r.ok).unwrap_or(false)
}

pub fn exec(ctx: &SessionContext, cmd: &WmCommand) -> Result<WmResponse, String> {
    let sock = socket_path(ctx);
    let mut stream = UnixStream::connect(&sock).map_err(|e| format!("connect {}: {e}", sock.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let line = format!("{}\n", cmd.to_json_string());
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).map_err(|e| e.to_string())?;
    let val: serde_json::Value =
        serde_json::from_str(resp_line.trim()).unwrap_or_else(|_| json!({ "raw": resp_line.trim() }));
    let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
    let error = val.get("error").and_then(|v| v.as_str()).map(|s| s.to_string());
    Ok(WmResponse {
        ok,
        backend: "xfce-bridge".into(),
        data: val,
        error,
    })
}
