//! Real Windows Service Control Manager (SCM) integration for `DingoService`.
//!
//! Lifecycle guarantees:
//! - Registers with SCM via `StartServiceCtrlDispatcherW` and `RegisterServiceCtrlHandlerExW`.
//! - Runs idempotent `dingo_recovery::restore()` during startup BEFORE opening the named pipe or
//!   reporting `SERVICE_RUNNING`.
//! - Never auto-starts any tunnel on service startup or restart (always starts `Disconnected`).
//! - Control handler never blocks on engine/recovery I/O: signals stop event or wakes the
//!   watchdog thread immediately.
//! - Handles `STOP`, `PRESHUTDOWN`, `SHUTDOWN`, `SESSIONCHANGE` (`WTS_SESSION_LOGOFF`), and
//!   `POWEREVENT` (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`).
//! - On shutdown: stops accepting pipe requests, cancels pending pipe I/O, stops any active
//!   engine, zeroizes YAML, runs `dingo_recovery::restore()`, and reports `SERVICE_STOPPED`.

/// Registered Windows SCM service name.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SERVICE_NAME: &str = "DingoService";

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, OnceLock};

    use windows_sys::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, GetLastError, HANDLE,
        NO_ERROR,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_PRESHUTDOWN,
        SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_PRESHUTDOWN,
        SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, WTS_SESSION_LOGOFF,
    };

    use super::SERVICE_NAME;
    use crate::logging;
    use crate::manager::{ProductionManager, TunnelManager};
    use crate::pipe::{PipeServer, StopEventHandle};
    use crate::security::{OwnedHandle, to_wide_nul};

    const STARTUP_WAIT_HINT_MS: u32 = 15_000;
    const SHUTDOWN_WAIT_HINT_MS: u32 = 20_000;

    /// Context shared between `service_main` and `service_ctrl_handler`.
    struct ScmContext {
        status_handle: SERVICE_STATUS_HANDLE,
        stop_event: StopEventHandle,
        manager: Arc<ProductionManager>,
        current_state: AtomicU32,
        checkpoint: AtomicU32,
    }

    // SAFETY: `SERVICE_STATUS_HANDLE` and Win32 Event handles are safe to access from the SCM
    // control dispatcher thread and `service_main`.
    unsafe impl Send for ScmContext {}
    unsafe impl Sync for ScmContext {}

    impl ScmContext {
        fn report_status(&self, state: u32, win32_exit_code: u32, wait_hint_ms: u32) {
            self.current_state.store(state, Ordering::SeqCst);
            let controls_accepted = match state {
                SERVICE_RUNNING => {
                    SERVICE_ACCEPT_STOP
                        | SERVICE_ACCEPT_SHUTDOWN
                        | SERVICE_ACCEPT_PRESHUTDOWN
                        | SERVICE_ACCEPT_SESSIONCHANGE
                        | SERVICE_ACCEPT_POWEREVENT
                }
                _ => 0,
            };
            let check_point = match state {
                SERVICE_RUNNING | SERVICE_STOPPED => {
                    self.checkpoint.store(0, Ordering::SeqCst);
                    0
                }
                _ => self.checkpoint.fetch_add(1, Ordering::SeqCst) + 1,
            };

            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: state,
                dwControlsAccepted: controls_accepted,
                dwWin32ExitCode: win32_exit_code,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: check_point,
                dwWaitHint: wait_hint_ms,
            };

            // SAFETY: `status_handle` was returned by `RegisterServiceCtrlHandlerExW`.
            unsafe {
                let _ = SetServiceStatus(self.status_handle, &status);
            }
        }
    }

    static SCM_EXIT_CODE: OnceLock<AtomicU32> = OnceLock::new();

    /// Entry point for running `DingoService.exe` under the Windows Service Control Manager.
    pub fn run_scm_service() -> i32 {
        logging::enable_event_log();
        install_service_panic_hook();

        let mut service_name_wide = to_wide_nul(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: service_name_wide.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];

        // SAFETY: `table` is null-terminated and `service_name_wide` remains alive until
        // `StartServiceCtrlDispatcherW` returns.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                eprintln!(
                    "DingoService must be started by the Windows Service Control Manager, \
                     or invoked with --repair or --self-test."
                );
                return 2;
            }
            logging::error(&format!(
                "StartServiceCtrlDispatcherW failed (win32={err})"
            ));
            return 1;
        }

        let code = SCM_EXIT_CODE
            .get()
            .map_or(0, |a| a.load(Ordering::Acquire));
        if code == 0 { 0 } else { 1 }
    }

    fn install_service_panic_hook() {
        std::panic::set_hook(Box::new(|info| {
            // Never log arbitrary panic payloads (could contain sensitive strings); log location only.
            if let Some(loc) = info.location() {
                logging::error(&format!(
                    "DingoService panicked at {}:{}; attempting emergency network recovery",
                    loc.file(),
                    loc.line()
                ));
            } else {
                logging::error("DingoService panicked; attempting emergency network recovery");
            }
            let _ = dingo_recovery::restore();
        }));
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        dw_event_type: u32,
        lp_event_data: *mut c_void,
        lp_context: *mut c_void,
    ) -> u32 {
        if lp_context.is_null() {
            return NO_ERROR;
        }
        // SAFETY: `lp_context` points to the `ScmContext` allocated in `service_main` and kept
        // alive until after `SERVICE_STOPPED` is reported.
        let ctx = unsafe { &*(lp_context.cast::<ScmContext>()) };

        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
                ctx.report_status(SERVICE_STOP_PENDING, NO_ERROR, SHUTDOWN_WAIT_HINT_MS);
                // SAFETY: Valid manual-reset event handle owned by `service_main`.
                unsafe {
                    let _ = SetEvent(ctx.stop_event.raw());
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => {
                let st = ctx.current_state.load(Ordering::SeqCst);
                ctx.report_status(st, NO_ERROR, 0);
                NO_ERROR
            }
            SERVICE_CONTROL_SESSIONCHANGE => {
                if dw_event_type == WTS_SESSION_LOGOFF && !lp_event_data.is_null() {
                    // SAFETY: Windows passes `WTSSESSION_NOTIFICATION` for `SERVICE_CONTROL_SESSIONCHANGE`.
                    let note = unsafe { &*(lp_event_data.cast::<WTSSESSION_NOTIFICATION>()) };
                    ctx.manager.notify_session_logoff(note.dwSessionId);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_POWEREVENT => {
                if dw_event_type == PBT_APMRESUMEAUTOMATIC || dw_event_type == PBT_APMRESUMESUSPEND
                {
                    ctx.manager.notify_power_resume();
                }
                NO_ERROR
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let stop_event_raw: HANDLE = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let Ok(stop_event_owned) = OwnedHandle::new(stop_event_raw) else {
            logging::error("Failed to create service stop event");
            let _ = SCM_EXIT_CODE.set(AtomicU32::new(1));
            return;
        };

        let manager = TunnelManager::new_production();
        let ctx_ptr = Box::into_raw(Box::new(ScmContext {
            status_handle: ptr::null_mut(),
            stop_event: StopEventHandle::new(stop_event_owned.raw()),
            manager: Arc::clone(&manager),
            current_state: AtomicU32::new(SERVICE_START_PENDING),
            checkpoint: AtomicU32::new(0),
        }));

        let service_name_wide = to_wide_nul(SERVICE_NAME);
        // SAFETY: `service_name_wide` is NUL-terminated UTF-16. `ctx_ptr` is intentionally kept
        // live for the remaining lifetime of the service process (until exit immediately after
        // `StartServiceCtrlDispatcherW` returns) so a racing SCM control callback can never
        // observe freed memory.
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                service_name_wide.as_ptr(),
                Some(service_ctrl_handler),
                ctx_ptr.cast::<c_void>(),
            )
        };
        if status_handle.is_null() {
            let err = unsafe { GetLastError() };
            logging::error(&format!(
                "RegisterServiceCtrlHandlerExW failed (win32={err})"
            ));
            // SAFETY: Handler was never registered, so reclaiming `ctx_ptr` is safe.
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            let _ = SCM_EXIT_CODE.set(AtomicU32::new(err.max(1)));
            return;
        }

        // SAFETY: `status_handle` is written before any status report or control callback uses it.
        unsafe {
            (*ctx_ptr).status_handle = status_handle;
        }
        let ctx_ref = unsafe { &*ctx_ptr };

        // Step 1: Report START_PENDING immediately.
        ctx_ref.report_status(SERVICE_START_PENDING, NO_ERROR, STARTUP_WAIT_HINT_MS);
        logging::info("DingoService starting");

        // Step 2: Run idempotent startup recovery cleanup BEFORE accepting pipe connections.
        // Never auto-start any tunnel after restart or crash.
        if let Err(err) = manager.startup_cleanup() {
            logging::warn(&format!(
                "Startup network recovery restore reported warning (continuing in disconnected state): {err}"
            ));
        }

        // Step 3: Advance checkpoint and initialize restricted named pipe host + watchdog.
        ctx_ref.report_status(SERVICE_START_PENDING, NO_ERROR, STARTUP_WAIT_HINT_MS);
        let pipe_server = match PipeServer::start(Arc::clone(&manager), ctx_ref.stop_event) {
            Ok(server) => server,
            Err(err) => {
                logging::error(&format!("Failed to start restricted named pipe host: {err}"));
                let _ = dingo_recovery::restore();
                let _ = SCM_EXIT_CODE.set(AtomicU32::new(1));
                ctx_ref.report_status(SERVICE_STOPPED, 1, 0);
                // Leak `stop_event_owned` alongside `ctx_ptr` until process exit immediately after
                // `StartServiceCtrlDispatcherW` returns.
                std::mem::forget(stop_event_owned);
                return;
            }
        };

        let watchdog = manager.start_watchdog();

        // Step 4: Service is ready — always in clean Disconnected state until GUI connects.
        ctx_ref.report_status(SERVICE_RUNNING, NO_ERROR, 0);
        logging::info("DingoService running (state=disconnected)");

        // Step 5: Block until SCM signals STOP / PRESHUTDOWN / SHUTDOWN.
        // SAFETY: `stop_event_owned` is a valid manual-reset event.
        unsafe {
            let _ = WaitForSingleObject(stop_event_owned.raw(), INFINITE);
        }

        // Step 6: Graceful shutdown: stop pipe workers, tear down engine, restore DNS/routes.
        logging::info("DingoService stop signal received");
        ctx_ref.report_status(SERVICE_STOP_PENDING, NO_ERROR, SHUTDOWN_WAIT_HINT_MS);
        // A probe would otherwise hold its pipe worker until the probe's own deadline.
        dingo_engine::probe::cancel();
        pipe_server.join();

        ctx_ref.report_status(SERVICE_STOP_PENDING, NO_ERROR, SHUTDOWN_WAIT_HINT_MS);
        manager.shutdown();
        let _ = watchdog.join();

        logging::info("DingoService stopped cleanly");
        let _ = SCM_EXIT_CODE.set(AtomicU32::new(0));
        ctx_ref.report_status(SERVICE_STOPPED, 0, 0);
        // Keep `stop_event_owned` and `ctx_ptr` valid until process exits right after dispatcher returns.
        std::mem::forget(stop_event_owned);
    }
}

#[cfg(windows)]
pub use win::run_scm_service;

#[cfg(not(windows))]
pub fn run_scm_service() -> i32 {
    eprintln!(
        "DingoService SCM mode is only supported on Windows (use --self-test for offline checks)."
    );
    2
}
