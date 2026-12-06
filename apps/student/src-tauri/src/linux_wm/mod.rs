#![cfg(all(unix, not(target_os = "macos")))]

pub mod cinnamon;
pub mod gnome;
pub mod kde;
pub mod session;
pub mod wlroots;
pub mod x11_fallback;
pub mod xfce;

use serde::{Deserialize, Serialize};
use serde_json::json;
use session::{DesktopEnv, SessionContext};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::thread;
use std::time::Duration;

pub const OVERLAY_TITLE: &str = "PLCGuardOverlay";
pub const MAIN_WINDOW_TITLE: &str = "PLCGuard";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct OverlayRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Flexible command API dispatched to the active Linux DE bridge (GNOME Extension,
/// KDE KWin Script, Cinnamon Extension, XFCE X11/XShape Bridge, Hyprland/Sway IPC)
/// with automatic fallback to generic X11/EWMH when a native bridge is unavailable.
#[derive(Debug, Clone)]
pub enum WmCommand {
    Ping,
    PinOverlay {
        title: String,
        rect: Option<OverlayRect>,
        click_through: bool,
    },
    UnpinOverlay {
        title: String,
    },
    SetAbove {
        title: String,
        above: bool,
    },
    SetSticky {
        title: String,
        sticky: bool,
    },
    SetGeometry {
        title: String,
        rect: OverlayRect,
    },
    SetClickThrough {
        title: String,
        click_through: bool,
    },
    RaiseWindow {
        title: String,
    },
    FocusWindow {
        title: String,
    },
    ListWindows,
}

impl WmCommand {
    pub fn to_json_string(&self) -> String {
        let v = match self {
            Self::Ping => json!({ "op": "ping" }),
            Self::PinOverlay {
                title,
                rect,
                click_through,
            } => json!({
                "op": "pin_overlay",
                "title": title,
                "rect": x11_fallback::rect_to_json(rect),
                "click_through": click_through,
            }),
            Self::UnpinOverlay { title } => json!({ "op": "unpin_overlay", "title": title }),
            Self::SetAbove { title, above } => json!({ "op": "set_above", "title": title, "above": above }),
            Self::SetSticky { title, sticky } => json!({ "op": "set_sticky", "title": title, "sticky": sticky }),
            Self::SetGeometry { title, rect } => json!({
                "op": "set_geometry",
                "title": title,
                "rect": { "x": rect.x, "y": rect.y, "width": rect.width, "height": rect.height },
            }),
            Self::SetClickThrough {
                title,
                click_through,
            } => json!({
                "op": "set_click_through",
                "title": title,
                "click_through": click_through,
            }),
            Self::RaiseWindow { title } => json!({ "op": "raise", "title": title }),
            Self::FocusWindow { title } => json!({ "op": "focus_window", "title": title }),
            Self::ListWindows => json!({ "op": "list_windows" }),
        };
        v.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WmResponse {
    pub ok: bool,
    pub backend: String,
    pub data: serde_json::Value,
    pub error: Option<String>,
}

impl WmResponse {
    pub fn ok(backend: &str, data: serde_json::Value) -> Self {
        Self {
            ok: true,
            backend: backend.to_string(),
            data,
            error: None,
        }
    }
}

struct WmState {
    ctx: SessionContext,
    native_ready: bool,
    last_rect: Option<OverlayRect>,
    click_through: bool,
    overlay_active: bool,
}

static STATE: LazyLock<Mutex<WmState>> = LazyLock::new(|| {
    Mutex::new(WmState {
        ctx: SessionContext::discover(),
        native_ready: false,
        last_rect: None,
        click_through: true,
        overlay_active: false,
    })
});

static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Starts the zero-click Linux DE bridge auto-installer and background keep-on-top guard.
/// Safe to call immediately at app startup (non-blocking).
pub fn init_on_startup() {
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return;
    }
    thread::spawn(|| {
        // Refresh session context once GUI has started
        let ctx = SessionContext::discover();
        {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.ctx = ctx.clone();
        }

        // Always apply universal compositor fixes (e.g. MATE Marco compositing)
        x11_fallback::prepare_compositor(&ctx);

        // Zero-click multi-fallback installation & activation with outer retry loop
        let mut ready = false;
        for outer_try in 0..3 {
            ready = install_and_activate_for_de(&ctx);
            if ready {
                break;
            }
            thread::sleep(Duration::from_millis(800 + outer_try * 700));
        }

        {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.native_ready = ready;
        }

        // Immediately pin overlay if it's already active
        let (active, rect, ct) = {
            let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            (st.overlay_active, st.last_rect, st.click_through)
        };
        if active {
            let _ = send_command(WmCommand::PinOverlay {
                title: OVERLAY_TITLE.into(),
                rect,
                click_through: ct,
            });
        }

        // Lightweight keep-alive & fallback guard:
        // - If native DE bridge is active, periodically verify it's still responsive (every 6s)
        //   and re-activate if the compositor reloaded.
        // - If falling back to X11/EWMH, reinforce above/sticky/bypass-compositor every 1.8s.
        let mut tick: u64 = 0;
        loop {
            let (overlay_on, native_ok, rect, ct, ctx_now) = {
                let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
                (
                    st.overlay_active,
                    st.native_ready,
                    st.last_rect,
                    st.click_through,
                    st.ctx.clone(),
                )
            };

            if native_ok {
                thread::sleep(Duration::from_secs(6));
                tick += 1;
                if overlay_on && tick % 2 == 0 {
                    // Gently ensure overlay stays pinned via native bridge (falls back if bridge died)
                    let resp = send_command(WmCommand::PinOverlay {
                        title: OVERLAY_TITLE.into(),
                        rect,
                        click_through: ct,
                    });
                    if resp.backend == "x11-fallback" {
                        // Native bridge went away (e.g., Shell restarted) — try re-activating
                        let revived = install_and_activate_for_de(&ctx_now);
                        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
                        st.native_ready = revived;
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(1800));
                tick += 1;
                if overlay_on {
                    let _ = x11_fallback::exec(
                        &ctx_now,
                        &WmCommand::PinOverlay {
                            title: OVERLAY_TITLE.into(),
                            rect,
                            click_through: ct,
                        },
                    );
                }
                // Periodically retry native activation (e.g. if DE finished loading after app start)
                if tick % 15 == 0 {
                    if ping_for_de(&ctx_now) || install_and_activate_for_de(&ctx_now) {
                        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
                        st.native_ready = true;
                    }
                }
            }
        }
    });
}

fn install_and_activate_for_de(ctx: &SessionContext) -> bool {
    match ctx.desktop_env {
        DesktopEnv::Gnome => gnome::install_and_activate(ctx),
        DesktopEnv::Kde => kde::install_and_activate(ctx),
        DesktopEnv::Cinnamon => cinnamon::install_and_activate(ctx),
        DesktopEnv::Xfce => xfce::install_and_activate(ctx),
        DesktopEnv::Hyprland => wlroots::hyprland_install_and_activate(ctx),
        DesktopEnv::Sway => wlroots::sway_install_and_activate(ctx),
        DesktopEnv::Mate => {
            x11_fallback::prepare_compositor(ctx);
            false
        }
        DesktopEnv::Other(_) => false,
    }
}

fn ping_for_de(ctx: &SessionContext) -> bool {
    match ctx.desktop_env {
        DesktopEnv::Gnome => gnome::ping(ctx),
        DesktopEnv::Kde => kde::is_loaded(ctx),
        DesktopEnv::Cinnamon => cinnamon::ping(ctx),
        DesktopEnv::Xfce => xfce::ping(ctx),
        DesktopEnv::Hyprland => wlroots::hyprland_ping(ctx),
        DesktopEnv::Sway => wlroots::sway_ping(ctx),
        DesktopEnv::Mate | DesktopEnv::Other(_) => false,
    }
}

/// Dispatches any `WmCommand` to the active DE bridge, automatically falling back
/// to the generic X11/EWMH controller if the DE bridge is absent or returns an error.
pub fn send_command(cmd: WmCommand) -> WmResponse {
    let ctx = {
        let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.ctx.clone()
    };

    let native_res = match ctx.desktop_env {
        DesktopEnv::Gnome => gnome::exec(&ctx, &cmd),
        DesktopEnv::Kde => kde::exec(&ctx, &cmd),
        DesktopEnv::Cinnamon => cinnamon::exec(&ctx, &cmd),
        DesktopEnv::Xfce => xfce::exec(&ctx, &cmd),
        DesktopEnv::Hyprland => wlroots::hyprland_exec(&ctx, &cmd),
        DesktopEnv::Sway => wlroots::sway_exec(&ctx, &cmd),
        DesktopEnv::Mate | DesktopEnv::Other(_) => Err("no dedicated bridge".into()),
    };

    if let Ok(resp) = native_res {
        if resp.ok {
            return resp;
        }
    }

    // Seamless fallback to X11/EWMH
    x11_fallback::exec(&ctx, &cmd)
}

/// High-level helper called by `main.rs` whenever the overlay is shown/updated.
pub fn pin_overlay_async(rect: Option<OverlayRect>, click_through: bool) {
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.overlay_active = true;
        if rect.is_some() {
            st.last_rect = rect;
        }
        st.click_through = click_through;
    }
    thread::spawn(move || {
        let _ = send_command(WmCommand::PinOverlay {
            title: OVERLAY_TITLE.into(),
            rect,
            click_through,
        });
    });
}

/// Marks the overlay inactive when closed.
pub fn unpin_overlay_async() {
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.overlay_active = false;
    }
    thread::spawn(|| {
        let _ = send_command(WmCommand::UnpinOverlay {
            title: OVERLAY_TITLE.into(),
        });
    });
}

/// Toggles click-through state on the overlay window via the active DE bridge.
pub fn set_overlay_click_through_async(click_through: bool) {
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.click_through = click_through;
    }
    thread::spawn(move || {
        let _ = send_command(WmCommand::SetClickThrough {
            title: OVERLAY_TITLE.into(),
            click_through,
        });
    });
}

/// Focuses and raises the main PLCGuard window via the active DE bridge.
pub fn focus_main_window_async() {
    thread::spawn(|| {
        let _ = send_command(WmCommand::FocusWindow {
            title: MAIN_WINDOW_TITLE.into(),
        });
    });
}

/// Returns diagnostic info about the detected Linux desktop environment and bridge state.
pub fn bridge_status() -> serde_json::Value {
    let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    json!({
        "desktop_env": st.ctx.desktop_env.as_str(),
        "session_type": st.ctx.xdg_session_type,
        "user": st.ctx.user,
        "is_root": st.ctx.is_root,
        "native_bridge_ready": st.native_ready,
    })
}

/// Re-exports environment variable preservation for `relaunch_elevated`.
pub fn preserved_session_env_for_sudo() -> Vec<String> {
    session::preserved_session_env_for_sudo()
}
