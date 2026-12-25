//! Native OS system-tray menu, traffic-light icon sync, and lifecycle actions.

use std::fmt;

use localshield_desktop::{DesktopController, TrayStateSnapshot, TrayStatus};
use tauri::menu::{MenuBuilder, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::ACTIVITY_EVENT_NAME;
use crate::icons::tray_icon_image;

/// Identifier of the native OS system-tray icon registered with Tauri v2.
pub const TRAY_ID: &str = "localshield-tray";
/// Identifier of the primary dashboard window.
pub const MAIN_WINDOW_LABEL: &str = "main";

/// Menu item IDs for the system-tray context menu.
pub const MENU_STATUS: &str = "tray_status";
pub const MENU_SHOW: &str = "tray_show";
pub const MENU_START: &str = "tray_start";
pub const MENU_PAUSE: &str = "tray_pause";
pub const MENU_RELOAD: &str = "tray_reload";
pub const MENU_ACK: &str = "tray_ack";
pub const MENU_QUIT: &str = "tray_quit";

/// Plaintext-free view model projected from [`TrayStateSnapshot`] onto the OS tray UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayViewModel {
    /// Traffic-light status controlling the tray icon color.
    pub status: TrayStatus,
    /// Tray hover tooltip (strictly zero plaintext).
    pub tooltip: String,
    /// Disabled status header item inside the tray context menu.
    pub status_line: String,
    /// Whether "Start Proxy" is enabled.
    pub start_enabled: bool,
    /// Whether "Pause Proxy" is enabled.
    pub pause_enabled: bool,
    /// Whether "Acknowledge Blocks" is enabled.
    pub ack_enabled: bool,
    /// Label for the "Acknowledge Blocks" menu item.
    pub ack_label: String,
}

impl TrayViewModel {
    /// Projects a plaintext-free [`TrayStateSnapshot`] into tray labels and item states.
    pub fn from_snapshot(snap: &TrayStateSnapshot) -> Self {
        let bind_display = snap.bind_addr.as_deref().unwrap_or("127.0.0.1 (stopped)");

        let (tooltip, status_line, start_enabled, pause_enabled) = match snap.status {
            TrayStatus::Active => (
                format!("localshield — Active ({bind_display})"),
                format!("Status: Active · {bind_display}"),
                false,
                true,
            ),
            TrayStatus::Blocked => (
                format!(
                    "localshield — Blocked ({} unacknowledged · {bind_display})",
                    snap.unacknowledged_blocks
                ),
                format!(
                    "Status: Blocked ({}) · {bind_display}",
                    snap.unacknowledged_blocks
                ),
                false,
                true,
            ),
            TrayStatus::Paused => (
                format!(
                    "localshield — Paused (fail-closed, 127.0.0.1:{})",
                    snap.port
                ),
                format!("Status: Paused · 127.0.0.1:{}", snap.port),
                true,
                false,
            ),
            TrayStatus::Error => (
                "localshield — Error (fail-closed, proxy stopped)".to_owned(),
                "Status: Error (fail-closed)".to_owned(),
                true,
                false,
            ),
        };

        let ack_enabled = snap.unacknowledged_blocks > 0;
        let ack_label = if ack_enabled {
            format!("Acknowledge Blocks ({})", snap.unacknowledged_blocks)
        } else {
            "Acknowledge Blocks".to_owned()
        };

        Self {
            status: snap.status,
            tooltip,
            status_line,
            start_enabled,
            pause_enabled,
            ack_enabled,
            ack_label,
        }
    }
}

/// Managed handles for live-updating the OS tray context menu items.
pub struct TrayHandles<R: Runtime> {
    status_item: MenuItem<R>,
    start_item: MenuItem<R>,
    pause_item: MenuItem<R>,
    ack_item: MenuItem<R>,
}

impl<R: Runtime> fmt::Debug for TrayHandles<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrayHandles").finish_non_exhaustive()
    }
}

/// Creates and registers the native OS system-tray icon and menu.
pub fn build_tray<R: Runtime>(
    app: &AppHandle<R>,
    controller: DesktopController,
) -> tauri::Result<TrayHandles<R>> {
    let initial = TrayViewModel::from_snapshot(&controller.snapshot());

    let status_item =
        MenuItem::with_id(app, MENU_STATUS, &initial.status_line, false, None::<&str>)?;
    let show_item = MenuItem::with_id(app, MENU_SHOW, "Show Dashboard", true, None::<&str>)?;
    let start_item = MenuItem::with_id(
        app,
        MENU_START,
        "Start Proxy (127.0.0.1)",
        initial.start_enabled,
        None::<&str>,
    )?;
    let pause_item = MenuItem::with_id(
        app,
        MENU_PAUSE,
        "Pause Proxy (Fail-Closed)",
        initial.pause_enabled,
        None::<&str>,
    )?;
    let reload_item = MenuItem::with_id(app, MENU_RELOAD, "Reload Policy", true, None::<&str>)?;
    let ack_item = MenuItem::with_id(
        app,
        MENU_ACK,
        &initial.ack_label,
        initial.ack_enabled,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit localshield", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[
            &status_item,
            &sep1,
            &show_item,
            &start_item,
            &pause_item,
            &reload_item,
            &ack_item,
            &sep2,
            &quit_item,
        ])
        .build()?;

    let menu_controller = controller;
    let _tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon(tray_icon_image(initial.status))
        .tooltip(&initial.tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| {
            handle_menu_event(app, &menu_controller, event.id().as_ref());
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(TrayHandles {
        status_item,
        start_item,
        pause_item,
        ack_item,
    })
}

/// Synchronizes the OS tray icon, tooltip, and menu items to reflect `snapshot`.
pub fn sync_tray_ui<R: Runtime>(app: &AppHandle<R>, snapshot: &TrayStateSnapshot) {
    let vm = TrayViewModel::from_snapshot(snapshot);

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_icon(Some(tray_icon_image(vm.status)));
        let _ = tray.set_tooltip(Some(&vm.tooltip));
    }

    if let Some(handles) = app.try_state::<TrayHandles<R>>() {
        let _ = handles.status_item.set_text(&vm.status_line);
        let _ = handles.start_item.set_enabled(vm.start_enabled);
        let _ = handles.pause_item.set_enabled(vm.pause_enabled);
        let _ = handles.ack_item.set_text(&vm.ack_label);
        let _ = handles.ack_item.set_enabled(vm.ack_enabled);
    }
}

/// Reveals, unminimizes, and focuses the main dashboard window.
pub fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn handle_menu_event<R: Runtime>(
    app: &AppHandle<R>,
    controller: &DesktopController,
    menu_id: &str,
) {
    match menu_id {
        MENU_SHOW => show_main_window(app),
        MENU_START => {
            let app_handle = app.clone();
            let ctrl = controller.clone();
            tauri::async_runtime::spawn(async move {
                let _ = ctrl.start().await;
                let snap = ctrl.snapshot();
                sync_tray_ui(&app_handle, &snap);
                let _ = app_handle.emit(ACTIVITY_EVENT_NAME, &snap);
            });
        }
        MENU_PAUSE => {
            let app_handle = app.clone();
            let ctrl = controller.clone();
            tauri::async_runtime::spawn(async move {
                let snap = ctrl.pause().await;
                sync_tray_ui(&app_handle, &snap);
                let _ = app_handle.emit(ACTIVITY_EVENT_NAME, &snap);
            });
        }
        MENU_RELOAD => {
            let app_handle = app.clone();
            let ctrl = controller.clone();
            tauri::async_runtime::spawn(async move {
                let _ = ctrl.reload().await;
                let snap = ctrl.snapshot();
                sync_tray_ui(&app_handle, &snap);
                let _ = app_handle.emit(ACTIVITY_EVENT_NAME, &snap);
            });
        }
        MENU_ACK => {
            let snap = controller.acknowledge_blocks();
            sync_tray_ui(app, &snap);
            let _ = app.emit(ACTIVITY_EVENT_NAME, &snap);
        }
        MENU_QUIT => {
            let app_handle = app.clone();
            let ctrl = controller.clone();
            tauri::async_runtime::spawn(async move {
                // Cleanly unbind loopback listener and zeroize RAM vault before exiting.
                let _ = ctrl.pause().await;
                app_handle.exit(0);
            });
        }
        _ => {}
    }
}
