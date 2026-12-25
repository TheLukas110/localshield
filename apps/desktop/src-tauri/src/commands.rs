//! Tauri v2 IPC command surface bridging `apps/desktop/ui/app.js` to `localshield-desktop`.

use localshield_desktop::dispatch_json;
use tauri::{AppHandle, Runtime, State};

use crate::AppState;
use crate::tray::sync_tray_ui;

/// Single audited IPC entry point invoked by `apps/desktop/ui/app.js`.
///
/// Routes `payload` directly to [`localshield_desktop::dispatch_json`] and synchronizes the OS
/// system-tray icon, tooltip, and menu state to the latest plaintext-free snapshot.
#[tauri::command]
pub async fn localshield_ipc<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    payload: String,
) -> Result<String, String> {
    let response = dispatch_json(state.controller(), &payload).await;
    sync_tray_ui(&app, &state.controller().snapshot());
    Ok(response)
}
