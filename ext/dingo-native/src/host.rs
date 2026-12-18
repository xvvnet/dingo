use crate::types::{HostRequest, HostResponse};

/// Abstract tunnel host bridge called on a blocking worker thread.
pub trait HostBridge: Send + Sync {
    fn request(&self, req: &HostRequest) -> HostResponse;
}

/// Production macOS host bridge backed by `platform/macos/DingoHost.m` (`dingo_host_request`).
#[cfg(target_os = "macos")]
pub struct AppleHostBridge;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn dingo_host_request(json: *const libc::c_char) -> *mut libc::c_char;
}

#[cfg(target_os = "macos")]
impl HostBridge for AppleHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        use std::ffi::{CStr, CString};

        let json = match serde_json::to_string(req) {
            Ok(s) => s,
            Err(e) => {
                return HostResponse::error(format!(
                    "Failed to serialize host bridge request: {e}"
                ));
            }
        };

        let c_input = match CString::new(json) {
            Ok(c) => c,
            Err(_) => {
                return HostResponse::error(
                    "Host bridge request contained an unexpected NUL byte.",
                );
            }
        };

        // SAFETY: `c_input` is a valid NUL-terminated UTF-8 C string for the duration of the call.
        // `dingo_host_request` returns a newly heap-allocated (strdup) NUL-terminated string owned
        // by the caller, or NULL on allocation failure. We always call `libc::free` on non-NULL.
        let raw_ptr = unsafe { dingo_host_request(c_input.as_ptr()) };
        if raw_ptr.is_null() {
            return HostResponse::error("macOS host bridge returned a null response.");
        }

        let response_str = unsafe {
            let s = CStr::from_ptr(raw_ptr).to_string_lossy().into_owned();
            libc::free(raw_ptr as *mut libc::c_void);
            s
        };

        serde_json::from_str::<HostResponse>(&response_str).unwrap_or_else(|e| {
            HostResponse::error(format!(
                "macOS host bridge returned invalid JSON response: {e}"
            ))
        })
    }
}

/// Non-macOS fallback (Dingo tunnel is macOS-only).
#[cfg(not(target_os = "macos"))]
pub struct UnsupportedPlatformHostBridge;

#[cfg(not(target_os = "macos"))]
impl HostBridge for UnsupportedPlatformHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        match req.action.as_str() {
            "status" | "disconnect" => HostResponse::default(),
            _ => HostResponse::error("Dingo Network Extension tunnel is only supported on macOS."),
        }
    }
}

/// Construct the default host bridge for the current platform.
pub fn default_host_bridge() -> Box<dyn HostBridge> {
    #[cfg(target_os = "macos")]
    {
        Box::new(AppleHostBridge)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(UnsupportedPlatformHostBridge)
    }
}
