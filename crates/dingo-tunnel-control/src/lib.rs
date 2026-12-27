//! Standalone NSH-free Rust staticlib (`libdingo_tunnel_control.a`) for the iOS Packet Tunnel
//! Extension (`net.xvv.dingo.ios.tunnel`).
//!
//! Exports the C ABI declared in `include/dingo_tunnel_control.h` and delegates all control-plane
//! logic to [`engine::TunnelControlEngine`], reusing `dingo-core` without duplicating signature,
//! anti-rollback, session, or WebSocket code.

pub mod engine;
pub mod provider_policy;
pub mod provider_policy_ffi;

pub use provider_policy_ffi::*;

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;

use dingo_core::probe::{
    MAX_PROBE_RESULT_BYTES, ProbeRequest, ProbeResult, ProbeRow, probe_error,
};
use dingo_core::types::HostResourceSource;
use serde_json::json;
use zeroize::Zeroize as _;

use crate::engine::{
    EngineStats, TunnelControlConfigInput, TunnelControlEngine, TunnelProviderAdapter,
};

/// C ABI struct matching `DingoTunnelEngineStats` in `include/dingo_tunnel_control.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DingoTunnelEngineStats {
    pub state: u8,
    pub uploaded: u64,
    pub downloaded: u64,
    pub connected_at_ms: u64,
    pub revision: u64,
    pub active_tcp: u64,
    pub session_epoch: u64,
}

/// C ABI struct matching `DingoTunnelControlCallbacks` in `include/dingo_tunnel_control.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DingoTunnelControlCallbacks {
    pub ctx: *mut c_void,
    pub get_stats: Option<unsafe extern "C" fn(*mut c_void, *mut DingoTunnelEngineStats) -> bool>,
    pub on_reload_config: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            u64,
            u64,
            bool,
            *mut c_char,
            usize,
        ) -> i32,
    >,
    pub on_renew_expiry: Option<unsafe extern "C" fn(*mut c_void, u64, u64) -> bool>,
    pub on_terminate_tunnel: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_char)>,
    pub control_snapshot:
        Option<unsafe extern "C" fn(*mut c_void, u64, bool, *mut u8, usize) -> usize>,
    pub on_resource_source: Option<
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char) -> bool,
    >,
    pub release_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    pub control_probe: Option<
        unsafe extern "C" fn(*mut c_void, u64, *const u8, usize, *mut u8, usize) -> usize,
    >,
}

/// C ABI struct matching `DingoTunnelControlConfig` in `include/dingo_tunnel_control.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DingoTunnelControlConfig {
    pub app_group_dir: *const c_char,
    pub app_bundle_id: *const c_char,
    pub default_server_url: *const c_char,
    pub default_server_key: *const c_char,
    pub product_version: *const c_char,
}

/// C ABI struct matching `DingoTunnelStartConfig` in `include/dingo_tunnel_control.h`.
#[repr(C)]
pub struct DingoTunnelStartConfig {
    pub yaml: *mut c_char,
    pub revision: u64,
    pub expires_at_secs: u64,
    pub diagnostics: bool,
    pub error: *mut c_char,
}

/// Opaque C handle owning an `Arc<TunnelControlEngine>`.
pub struct DingoTunnelControl {
    engine: Arc<TunnelControlEngine>,
}

/// Room for one engine page: the engine's flow payload budget plus its envelope. The provider
/// drops a larger page whole, and rows with `detail` outgrow 64 KiB.
const CONTROL_PAGE_BYTES: usize = dingo_core::types::MAX_STATUS_FLOW_BYTES + 1024;

struct CCallbackAdapter {
    callbacks: DingoTunnelControlCallbacks,
}

// SAFETY: Per `dingo_tunnel_control.h`, `DingoTunnelControlCallbacks::ctx` and all callback
// function pointers are guaranteed thread-safe by `DingoPacketTunnelProvider` (serialized on
// `_controlQueue` / `@synchronized`).
unsafe impl Send for CCallbackAdapter {}
unsafe impl Sync for CCallbackAdapter {}

impl Drop for CCallbackAdapter {
    fn drop(&mut self) {
        if let Some(release) = self.callbacks.release_ctx {
            // SAFETY: successful creation transferred one retained callback context.
            unsafe { release(self.callbacks.ctx) };
        }
    }
}

impl TunnelProviderAdapter for CCallbackAdapter {
    fn control_snapshot(&self, epoch: u64, live: bool) -> Option<dingo_core::types::HostResponse> {
        let callback = self.callbacks.control_snapshot?;
        let mut buf = vec![0u8; CONTROL_PAGE_BYTES];
        // SAFETY: writable buffer valid for the synchronous callback only.
        let len = unsafe { callback(self.callbacks.ctx, epoch, live, buf.as_mut_ptr(), buf.len()) };
        let mut page: serde_json::Value = serde_json::from_slice(buf.get(..len)?).ok()?;
        // Use the desktop bridge's per-row deserialization and sanitization.
        page.as_object_mut()?
            .insert("state".into(), json!("connected"));
        serde_json::from_value(page).ok()
    }

    fn supports_probe(&self) -> bool {
        self.callbacks.control_probe.is_some()
    }

    fn probe(&self, epoch: u64, request: &ProbeRequest) -> Result<Vec<ProbeRow>, &'static str> {
        let callback = self.callbacks.control_probe.ok_or("unsupported")?;
        let input = serde_json::to_vec(request).map_err(|_| "failed")?;
        let mut buf = vec![0u8; MAX_PROBE_RESULT_BYTES];
        // SAFETY: both buffers are valid for the synchronous callback only.
        let len = unsafe {
            callback(
                self.callbacks.ctx,
                epoch,
                input.as_ptr(),
                input.len(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        parse_probe_reply(buf.get(..len).ok_or("failed")?, &request.id)
    }

    fn get_stats(&self) -> Option<EngineStats> {
        let cb = self.callbacks.get_stats?;
        let mut raw = DingoTunnelEngineStats::default();
        // SAFETY: `raw` is valid writable storage; callback obeys C ABI contract.
        let ok = unsafe { cb(self.callbacks.ctx, &mut raw) };
        if !ok {
            return None;
        }
        Some(EngineStats {
            state: EngineStats::tunnel_state_from_u8(raw.state),
            uploaded: raw.uploaded,
            downloaded: raw.downloaded,
            connected_at_ms: raw.connected_at_ms,
            revision: raw.revision,
            active_tcp: raw.active_tcp,
            session_epoch: raw.session_epoch,
        })
    }

    fn reload_config(
        &self,
        yaml: &str,
        revision: u64,
        expires_at_secs: u64,
    ) -> Result<(), String> {
        let Some(cb) = self.callbacks.on_reload_config else {
            return Err("Reload callback is not configured.".to_owned());
        };
        let c_yaml = CString::new(yaml)
            .map_err(|_| "Configuration YAML contained an unexpected NUL byte.".to_owned())?;
        let mut err_buf = [0u8; 512];
        // SAFETY: `c_yaml` is NUL-terminated UTF-8 and `err_buf` is valid writable storage.
        // Managed samples use the private worker callback, independent of app IPC.
        let rc = unsafe {
            cb(
                self.callbacks.ctx,
                c_yaml.as_ptr(),
                revision,
                expires_at_secs,
                false,
                err_buf.as_mut_ptr().cast::<c_char>(),
                err_buf.len(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            let end = err_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(err_buf.len());
            let detail = String::from_utf8_lossy(&err_buf[..end]).trim().to_owned();
            if detail.is_empty() {
                Err(format!("Tunnel reload failed (code {rc})."))
            } else {
                Err(detail)
            }
        }
    }

    fn set_resource_source(&self, source: &HostResourceSource) -> Result<(), String> {
        let Some(cb) = self.callbacks.on_resource_source else {
            return Err("Resource source callback is not configured.".to_owned());
        };
        let c_string = |value: Option<&str>| {
            value
                .map(CString::new)
                .transpose()
                .map_err(|_| "Resource source contained an unexpected NUL byte.".to_owned())
        };
        let pointer = |value: &Option<CString>| value.as_ref().map_or(ptr::null(), |v| v.as_ptr());
        let name = c_string(Some(source.source.as_str()))?;
        let server_url = c_string(source.server_url.as_deref())?;
        let token = c_string(source.token.as_deref())?;
        // SAFETY: each pointer is NULL or NUL-terminated UTF-8, valid for the callback only.
        let ok = unsafe {
            cb(
                self.callbacks.ctx,
                pointer(&name),
                pointer(&server_url),
                pointer(&token),
            )
        };
        if let Some(token) = token {
            token.into_bytes().zeroize();
        }
        ok.then_some(())
            .ok_or_else(|| "The engine rejected the resource source.".to_owned())
    }

    fn renew_expiry(&self, revision: u64, expires_at_secs: u64) -> bool {
        let Some(cb) = self.callbacks.on_renew_expiry else {
            return false;
        };
        // SAFETY: Callback obeys C ABI contract.
        unsafe { cb(self.callbacks.ctx, revision, expires_at_secs) }
    }

    fn terminate_tunnel(&self, reason_code: u32, reason: &str) {
        let Some(cb) = self.callbacks.on_terminate_tunnel else {
            return;
        };
        let clean = reason.replace('\0', " ");
        let c_reason =
            CString::new(clean).unwrap_or_else(|_| CString::new("Tunnel terminated.").unwrap());
        // SAFETY: `c_reason` is valid NUL-terminated UTF-8 for the duration of the callback.
        unsafe { cb(self.callbacks.ctx, reason_code, c_reason.as_ptr()) };
    }
}

/// `{"id","results"}` or `{"error"}` from `control_probe`; nothing written means unavailable.
fn parse_probe_reply(raw: &[u8], id: &str) -> Result<Vec<ProbeRow>, &'static str> {
    if raw.is_empty() {
        return Err("failed");
    }
    let reply: serde_json::Value = serde_json::from_slice(raw).map_err(|_| "failed")?;
    if let Some(error) = reply.get("error").and_then(serde_json::Value::as_str) {
        return Err(probe_error(error));
    }
    let result: ProbeResult = serde_json::from_value(reply).map_err(|_| "failed")?;
    (result.id == id).then_some(result.results).ok_or("failed")
}

unsafe fn read_optional_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn alloc_c_string(s: &str) -> *mut c_char {
    let clean = s.replace('\0', " ");
    match CString::new(clean) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

unsafe fn free_c_string(ptr: *mut c_char, scrub: bool) {
    if ptr.is_null() {
        return;
    }
    let cs = unsafe { CString::from_raw(ptr) };
    if scrub {
        let mut bytes = cs.into_bytes();
        bytes.zeroize();
    }
}

/// Create a control-plane handle for one iOS Packet Tunnel session.
///
/// # Safety
/// `config` and `callbacks` must be valid pointers for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_create(
    config: *const DingoTunnelControlConfig,
    callbacks: *const DingoTunnelControlCallbacks,
) -> *mut DingoTunnelControl {
    if config.is_null() || callbacks.is_null() {
        return ptr::null_mut();
    }

    let cfg = unsafe { &*config };
    let cbs = unsafe { *callbacks };

    let Some(app_group_dir) = (unsafe { read_optional_c_str(cfg.app_group_dir) }) else {
        return ptr::null_mut();
    };
    let app_bundle_id = unsafe { read_optional_c_str(cfg.app_bundle_id) }
        .unwrap_or_else(|| "net.xvv.dingo.ios".to_owned());
    let default_server_url = unsafe { read_optional_c_str(cfg.default_server_url) };
    let default_server_key = unsafe { read_optional_c_str(cfg.default_server_key) };
    let product_version = unsafe { read_optional_c_str(cfg.product_version) };

    // Match `dingo_core::storage::ios_app_group_data_dir()` which appends `"dingo"` to the raw
    // App Group container path so App and Tunnel Extension share the exact same directories/files.
    let input = TunnelControlConfigInput {
        data_dir: PathBuf::from(app_group_dir).join("dingo"),
        app_bundle_id,
        default_server_url,
        default_server_key,
        product_version,
    };

    let adapter: Arc<dyn TunnelProviderAdapter> = Arc::new(CCallbackAdapter { callbacks: cbs });
    let engine = TunnelControlEngine::new_production(input, adapter);
    Box::into_raw(Box::new(DingoTunnelControl { engine }))
}

/// Load and strictly verify a fresh/cached signed configuration from shared Keychain + App Group.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_prepare_start_config(
    handle: *mut DingoTunnelControl,
    force_refresh: bool,
) -> *mut DingoTunnelStartConfig {
    let result = if handle.is_null() {
        Err("Invalid tunnel control handle.".to_owned())
    } else {
        let ctrl = unsafe { &*handle };
        ctrl.engine.prepare_start_config(force_refresh)
    };

    let boxed = match result {
        Ok(verified) => Box::new(DingoTunnelStartConfig {
            yaml: alloc_c_string(&verified.yaml),
            revision: verified.revision,
            expires_at_secs: verified.expires_at,
            diagnostics: false,
            error: ptr::null_mut(),
        }),
        Err(err) => Box::new(DingoTunnelStartConfig {
            yaml: ptr::null_mut(),
            revision: 0,
            expires_at_secs: 0,
            diagnostics: false,
            error: alloc_c_string(&err),
        }),
    };
    Box::into_raw(boxed)
}

/// Pass this device's engine resource source to `on_resource_source` before the engine validates
/// or starts a configuration. Later changes are passed while the session runs.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_apply_resource_source(
    handle: *mut DingoTunnelControl,
) -> bool {
    if handle.is_null() {
        return false;
    }
    let ctrl = unsafe { &*handle };
    ctrl.engine.apply_resource_source().is_ok()
}

/// Free a `DingoTunnelStartConfig`, scrubbing YAML bytes before deallocation.
///
/// # Safety
/// `cfg` must be NULL or a pointer previously returned by `dingo_tunnel_control_prepare_start_config`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_free_start_config(cfg: *mut DingoTunnelStartConfig) {
    if cfg.is_null() {
        return;
    }
    let boxed = unsafe { Box::from_raw(cfg) };
    unsafe {
        free_c_string(boxed.yaml, true);
        free_c_string(boxed.error, false);
    }
}

/// Start background management for an active tunnel session.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_start(
    handle: *mut DingoTunnelControl,
    active_revision: u64,
    active_expires_at_secs: u64,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let ctrl = unsafe { &*handle };
    match ctrl
        .engine
        .start(active_revision, active_expires_at_secs)
    {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Notify control plane of wake / network path change.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_notify_wake(handle: *mut DingoTunnelControl) {
    if handle.is_null() {
        return;
    }
    let ctrl = unsafe { &*handle };
    ctrl.engine.notify_wake();
}

/// Perform an explicit synchronous config sync and return a JSON status string.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
/// Free the returned string via `dingo_tunnel_control_free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_sync_now(
    handle: *mut DingoTunnelControl,
) -> *mut c_char {
    // SAFETY: the legacy entry has identical ownership and handle requirements.
    unsafe { dingo_tunnel_control_sync_now_with_context(handle, 0, 0) }
}

fn control_reply(status: dingo_core::types::ControlPlaneStatus) -> String {
    let mut reply = json!(&status);
    reply["ok"] = json!(status.error.is_none());
    reply.to_string()
}

/// Perform an explicit synchronous sync with request correlation and session-epoch validation.
///
/// # Safety
///
/// `handle` must be a pointer returned by `dingo_tunnel_control_create` and must remain
/// valid for the duration of this call. A null handle is accepted and produces an error
/// response. The returned string must be released with `dingo_tunnel_control_free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_sync_now_with_context(
    handle: *mut DingoTunnelControl,
    request_id: u64,
    session_epoch: u64,
) -> *mut c_char {
    let payload = if handle.is_null() {
        json!({
            "ok": false,
            "requestId": request_id,
            "sessionEpoch": session_epoch,
            "error": "Invalid tunnel control handle.",
            "errorKind": "internal"
        })
        .to_string()
    } else {
        let ctrl = unsafe { &*handle };
        let status = ctrl
            .engine
            .sync_now_with_context(request_id, session_epoch);
        control_reply(status)
    };
    alloc_c_string(&payload)
}

/// Return the current shared control-plane status without causing a network sync.
///
/// # Safety
///
/// `handle` must be a pointer returned by `dingo_tunnel_control_create` and must remain
/// valid for the duration of this call. A null handle is accepted and produces an error
/// response. The returned string must be released with `dingo_tunnel_control_free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_status(
    handle: *mut DingoTunnelControl,
    request_id: u64,
) -> *mut c_char {
    let payload = if handle.is_null() {
        json!({
            "ok": false,
            "requestId": request_id,
            "sessionEpoch": 0,
            "error": "Invalid tunnel control handle.",
            "errorKind": "internal"
        })
        .to_string()
    } else {
        let ctrl = unsafe { &*handle };
        let status = ctrl.engine.status(request_id);
        control_reply(status)
    };
    alloc_c_string(&payload)
}

/// Stop background workers cleanly, flush aggregate reports with bounded timeout, and release
/// the App Group `WsLease`. Safe to call multiple times.
///
/// # Safety
/// `handle` must be NULL or a valid pointer returned by `dingo_tunnel_control_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_stop(handle: *mut DingoTunnelControl) {
    if handle.is_null() {
        return;
    }
    let ctrl = unsafe { &*handle };
    ctrl.engine.stop();
}

/// Destroy the handle (calls stop if still running).
///
/// # Safety
/// `handle` must be NULL or an owned pointer returned by `dingo_tunnel_control_create` that has
/// not already been destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_destroy(handle: *mut DingoTunnelControl) {
    if handle.is_null() {
        return;
    }
    let boxed = unsafe { Box::from_raw(handle) };
    boxed.engine.stop();
}

/// Free a heap-allocated C string returned by `dingo_tunnel_control_sync_now`.
///
/// # Safety
/// `s` must be NULL or a pointer previously returned by `dingo_tunnel_control_sync_now`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_tunnel_control_free_string(s: *mut c_char) {
    unsafe { free_c_string(s, false) };
}

#[cfg(test)]
mod probe_reply_tests {
    use super::parse_probe_reply;

    #[test]
    fn replies_must_match_the_request_and_errors_are_closed_values() {
        let rows = parse_probe_reply(br#"{"id":"a","results":[{"ok":true}]}"#, "a").unwrap();
        assert!(rows[0].ok);
        assert_eq!(parse_probe_reply(br#"{"id":"b","results":[]}"#, "a"), Err("failed"));
        assert_eq!(parse_probe_reply(br#"{"error":"timeout"}"#, "a"), Err("timeout"));
        assert_eq!(parse_probe_reply(br#"{"error":"dial 10.0.0.1"}"#, "a"), Err("failed"));
        assert_eq!(parse_probe_reply(b"", "a"), Err("failed"));
    }
}
