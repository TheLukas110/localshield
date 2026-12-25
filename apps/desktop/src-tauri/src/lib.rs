//! # localshield-desktop-app
//!
//! Work package **P3.1b**: thin native Tauri v2 system-tray shell bridging
//! [`localshield_desktop::DesktopController`] / [`localshield_desktop::dispatch_json`]
//! with the offline bilingual WebView UI under `apps/desktop/ui/`.

pub mod commands;
pub mod config;
pub mod icons;
pub mod tray;

use localshield_desktop::DesktopController;
use tauri::{AppHandle, Emitter, Manager, RunEvent, Runtime, WindowEvent};
use tokio::sync::broadcast::error::RecvError;

use crate::config::load_from_env;
use crate::tray::{MAIN_WINDOW_LABEL, build_tray, sync_tray_ui};

/// Tauri v2 event name emitted whenever a plaintext-free activity or tray status change occurs.
pub const ACTIVITY_EVENT_NAME: &str = "localshield://activity";

/// Managed application state wrapping the shared [`DesktopController`].
#[derive(Debug, Clone)]
pub struct AppState {
    controller: DesktopController,
}

impl AppState {
    /// Wraps `controller` for Tauri managed state.
    pub fn new(controller: DesktopController) -> Self {
        Self { controller }
    }

    /// Returns a reference to the underlying [`DesktopController`].
    pub fn controller(&self) -> &DesktopController {
        &self.controller
    }
}

/// Spawns a background task forwarding plaintext-free [`localshield_desktop::ActivityEvent`]s
/// and [`localshield_desktop::TrayStateSnapshot`] lifecycle transitions (including unexpected
/// server exits) to the OS tray and the WebView (`localshield://activity`).
pub fn spawn_activity_bridge<R: Runtime>(app: AppHandle<R>, controller: DesktopController) {
    let mut event_rx = controller.subscribe_events();
    let mut status_rx = controller.subscribe_status();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::select! {
                ev = event_rx.recv() => match ev {
                    Ok(event) => {
                        sync_tray_ui(&app, &controller.snapshot());
                        let _ = app.emit(ACTIVITY_EVENT_NAME, &event);
                    }
                    Err(RecvError::Lagged(_)) => {
                        let snap = controller.snapshot();
                        sync_tray_ui(&app, &snap);
                        let _ = app.emit(ACTIVITY_EVENT_NAME, &snap);
                    }
                    Err(RecvError::Closed) => break,
                },
                st = status_rx.recv() => match st {
                    Ok(snap) => {
                        sync_tray_ui(&app, &snap);
                        let _ = app.emit(ACTIVITY_EVENT_NAME, &snap);
                    }
                    Err(RecvError::Lagged(_)) => {
                        let snap = controller.snapshot();
                        sync_tray_ui(&app, &snap);
                        let _ = app.emit(ACTIVITY_EVENT_NAME, &snap);
                    }
                    Err(RecvError::Closed) => break,
                },
            }
        }
    });
}

/// Registers [`AppState`] and the audited [`commands::localshield_ipc`] handler on a Tauri builder.
///
/// Shared between [`run`] and headless `tauri::test::mock_builder()` integration tests.
pub fn configure_builder<R: Runtime>(
    builder: tauri::Builder<R>,
    controller: DesktopController,
) -> tauri::Builder<R> {
    builder
        .manage(AppState::new(controller))
        .invoke_handler(tauri::generate_handler![commands::localshield_ipc])
}

/// Launches the native Tauri v2 desktop tray application.
///
/// Fails closed with exit code `2` if environment configuration is invalid or the Tauri runtime
/// fails to initialize.
pub fn run() {
    let launch = match load_from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("localshield-desktop configuration error: {err}");
            std::process::exit(2);
        }
    };

    let controller = DesktopController::new(launch.desktop);
    let setup_controller = controller.clone();
    let autostart = launch.autostart;

    let app_result = configure_builder(tauri::Builder::default(), controller.clone())
        .on_window_event(|window, event| {
            // Keep the firewall tray running when the dashboard window is closed.
            if window.label() == MAIN_WINDOW_LABEL {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let tray_handles = build_tray(&handle, setup_controller.clone())?;
            app.manage(tray_handles);

            spawn_activity_bridge(handle.clone(), setup_controller.clone());

            if autostart {
                let start_handle = handle;
                let start_ctrl = setup_controller;
                tauri::async_runtime::spawn(async move {
                    let _ = start_ctrl.start().await;
                    let snap = start_ctrl.snapshot();
                    sync_tray_ui(&start_handle, &snap);
                    let _ = start_handle.emit(ACTIVITY_EVENT_NAME, &snap);
                });
            }

            Ok(())
        })
        .build(tauri::generate_context!());

    let app = match app_result {
        Ok(app) => app,
        Err(err) => {
            eprintln!("localshield-desktop startup error: {err}");
            std::process::exit(2);
        }
    };

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            // Ensure loopback listener is unbound and RAM vault is zeroized on exit.
            let exit_ctrl = controller.clone();
            tauri::async_runtime::block_on(async move {
                let _ = exit_ctrl.pause().await;
            });
        }
    });
}
