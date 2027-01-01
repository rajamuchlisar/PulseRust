//! PulseRust v2.0 Tauri 2 desktop shell and Rust backend library.
//! Native Windows title bar, single-instance focus, close-confirmation with <=5s bounded drain,
//! strict main-window IPC allowlist, zero background service/tray/autostart/network.

pub mod collectors;
pub mod contracts;
pub mod diagnostics;
pub mod runtime;
pub mod security;
pub mod service;
pub mod storage;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::{Emitter, Manager, State, WebviewWindow, WindowEvent};

use crate::contracts::CommandResponse;
use crate::security::guards::verify_main_window_label;
use crate::service::{AppInfoSnapshot, AppService};

struct AppRuntimeState {
    service: Arc<AppService>,
    close_confirmed: AtomicBool,
}

#[tauri::command]
fn pulserust_invoke(
    window: WebviewWindow,
    state: State<'_, AppRuntimeState>,
    raw_json: String,
) -> CommandResponse {
    state.service.dispatch_raw(window.label(), &raw_json)
}

#[tauri::command]
fn pulserust_app_info(
    window: WebviewWindow,
    state: State<'_, AppRuntimeState>,
) -> Result<AppInfoSnapshot, String> {
    verify_main_window_label(window.label()).map_err(|e| e.message)?;
    Ok(state.service.app_info_snapshot())
}

#[tauri::command]
fn pulserust_confirm_close(
    window: WebviewWindow,
    state: State<'_, AppRuntimeState>,
) -> Result<(), String> {
    verify_main_window_label(window.label()).map_err(|e| e.message)?;
    state.close_confirmed.store(true, Ordering::SeqCst);
    state.service.shutdown_and_drain();
    let _ = window.close();
    Ok(())
}

pub fn run() {
    let service = AppService::initialize_default(None)
        .expect("PulseRust failed to initialize safe user-scoped data root");

    let service_for_setup = Arc::clone(&service);
    let service_for_close = Arc::clone(&service);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // LIF-001: second instance activates existing main window without spawning background daemon
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }))
        .manage(AppRuntimeState {
            service,
            close_confirmed: AtomicBool::new(false),
        })
        .setup(move |app| {
            let app_handle = app.handle().clone();
            service_for_setup.set_auto_close_callback(Arc::new(move || {
                if let Some(st) = app_handle.try_state::<AppRuntimeState>() {
                    st.close_confirmed.store(true, Ordering::SeqCst);
                    st.service.shutdown_and_drain();
                }
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.close();
                }
            }));
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let st = window.state::<AppRuntimeState>();
                if !st.close_confirmed.load(Ordering::SeqCst)
                    && service_for_close.jobs.has_any_active_job()
                {
                    // WIN-004 / LIF-003 / F-05: Active job requires explicit user close confirmation.
                    // Cancel keeps original deadline; Confirm stops & drains <=5s then exits.
                    api.prevent_close();
                    let _ = window.emit("pulserust://close-confirm-required", ());
                } else {
                    service_for_close.shutdown_and_drain();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            pulserust_invoke,
            pulserust_app_info,
            pulserust_confirm_close,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PulseRust desktop application");
}
