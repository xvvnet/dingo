use serde::Deserialize;

use crate::types::{HostRequest, HostResponse};

/// Local named pipe endpoint exposed by the privileged Windows `DingoService`.
#[cfg(any(target_os = "windows", test))]
pub const WINDOWS_PIPE_NAME: &str = r"\\.\pipe\Dingo.Host.v1";

/// Windows SCM service name verified before writing any request to [`WINDOWS_PIPE_NAME`].
#[cfg(any(target_os = "windows", test))]
pub const WINDOWS_SERVICE_NAME: &str = "DingoService";

/// Maximum UTF-8 JSON payload size (4 MiB) per framed Windows named pipe message.
#[cfg(any(target_os = "windows", test))]
pub const MAX_PIPE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Abstract tunnel host bridge called on a blocking worker thread.
pub trait HostBridge: Send + Sync {
    fn request(&self, req: &HostRequest) -> HostResponse;

    /// Forward an on-demand native QR setup link scan request (`{"action":"scanSetupLink"}`) to
    /// the iOS Host when supported. Desktop and non-iOS platforms return an unsupported error.
    fn scan_setup_link(&self) -> Result<String, String> {
        Err("QR code scanning is only supported on iOS.".to_owned())
    }
}

#[derive(Deserialize)]
struct ScanLinkHostReply {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Parse a raw JSON string returned by the iOS Host for `{"action":"scanSetupLink"}`.
pub fn parse_scan_setup_link_reply(raw: &str) -> Result<String, String> {
    let parsed = serde_json::from_str::<ScanLinkHostReply>(raw)
        .map_err(|e| format!("iOS host bridge returned invalid JSON response: {e}"))?;
    if parsed.ok {
        let link = parsed
            .link
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "iOS host bridge returned an empty setup link.".to_owned())?;
        Ok(link)
    } else {
        let err = parsed
            .error
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "QR scan cancelled.".to_owned());
        Err(err)
    }
}

/// Production macOS host bridge backed by `platform/macos/DingoHost.m` (`dingo_host_request`).
#[cfg(all(target_os = "macos", feature = "native-apple-host"))]
pub struct AppleHostBridge;

#[cfg(all(target_os = "macos", feature = "native-apple-host"))]
unsafe extern "C" {
    fn dingo_host_request(json: *const libc::c_char) -> *mut libc::c_char;
}

#[cfg(all(target_os = "macos", feature = "native-apple-host"))]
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

/// Production iOS host bridge backed by the iOS app host C ABI (`dingo_host_request` +
/// `dingo_host_free`) provided by `platform/ios/App/DingoHostBridge.m` + `DingoSharedKeychain.m`.
///
/// Forwards tunnel lifecycle requests (`status`, `connect`, `disconnect`, `reload`) AND
/// on-demand QR setup link scanning (`scanSetupLink`).
#[cfg(all(target_os = "ios", feature = "native-apple-host"))]
pub struct IosHostBridge;

#[cfg(all(target_os = "ios", feature = "native-apple-host"))]
unsafe extern "C" {
    fn dingo_host_request(json: *const libc::c_char) -> *mut libc::c_char;
    fn dingo_host_free(ptr: *mut libc::c_char);
}

#[cfg(all(target_os = "ios", feature = "native-apple-host"))]
impl IosHostBridge {
    fn invoke_raw(json: &str) -> Result<String, String> {
        use std::ffi::{CStr, CString};

        let c_input = CString::new(json)
            .map_err(|_| "Host bridge request contained an unexpected NUL byte.".to_owned())?;

        // SAFETY: `c_input` is a valid NUL-terminated UTF-8 C string for the duration of the call.
        // `dingo_host_request` returns a heap-allocated NUL-terminated string owned by the caller
        // and released via `dingo_host_free`.
        let raw_ptr = unsafe { dingo_host_request(c_input.as_ptr()) };
        if raw_ptr.is_null() {
            return Err("iOS host bridge returned a null response.".to_owned());
        }

        let response_str = unsafe {
            let s = CStr::from_ptr(raw_ptr).to_string_lossy().into_owned();
            dingo_host_free(raw_ptr);
            s
        };
        Ok(response_str)
    }
}

#[cfg(all(target_os = "ios", feature = "native-apple-host"))]
impl HostBridge for IosHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        let json = match serde_json::to_string(req) {
            Ok(s) => s,
            Err(e) => {
                return HostResponse::error(format!(
                    "Failed to serialize host bridge request: {e}"
                ));
            }
        };

        let response_str = match Self::invoke_raw(&json) {
            Ok(s) => s,
            Err(e) => return HostResponse::error(e),
        };

        serde_json::from_str::<HostResponse>(&response_str).unwrap_or_else(|e| {
            HostResponse::error(format!(
                "iOS host bridge returned invalid JSON response: {e}"
            ))
        })
    }

    fn scan_setup_link(&self) -> Result<String, String> {
        let raw = Self::invoke_raw(r#"{"action":"scanSetupLink"}"#)?;
        parse_scan_setup_link_reply(&raw)
    }
}

/// Production Windows host bridge communicating with the local SCM service `DingoService`
/// over `\\.\pipe\Dingo.Host.v1`.
#[cfg(target_os = "windows")]
pub struct WindowsHostBridge {
    inner: windows_bridge::WindowsHostBridgeInner<windows_bridge::Win32PipeTransport>,
}

#[cfg(target_os = "windows")]
impl WindowsHostBridge {
    pub fn new() -> Self {
        Self {
            inner: windows_bridge::WindowsHostBridgeInner::new(windows_bridge::Win32PipeTransport),
        }
    }
}

#[cfg(target_os = "windows")]
impl Default for WindowsHostBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "windows")]
impl HostBridge for WindowsHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.inner.request(req)
    }
}

#[cfg(any(target_os = "windows", test))]
mod windows_bridge {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use zeroize::Zeroize;

    use super::{HostRequest, HostResponse, MAX_PIPE_FRAME_BYTES};

    const CONNECT_RELOAD_TIMEOUT: Duration = Duration::from_secs(20);
    const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum ServiceProcessState {
        NotInstalled,
        NotRunning,
        Running { pid: u32 },
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum PipeError {
        NotInstalled,
        NotRunning,
        AccessDenied,
        PidMismatch,
        ConnectTimeout,
        IoTimeout,
        RequestTooLarge,
        EmptyResponse,
        ResponseTooLarge,
        Closed,
        InvalidUtf8,
        InvalidJson(String),
        ServiceQueryFailed(u32, String),
        ConnectFailed(u32, String),
        VerifyFailed(u32, String),
        IoFailed(u32, String),
    }

    impl PipeError {
        pub(super) fn is_unavailable(&self) -> bool {
            matches!(self, Self::NotInstalled | Self::NotRunning)
        }

        pub(super) fn message(&self) -> String {
            match self {
                Self::NotInstalled => {
                    "Dingo background service is not installed. Please install or repair Dingo."
                        .to_owned()
                }
                Self::NotRunning => {
                    "Dingo background service is not running. Please start DingoService and try again."
                        .to_owned()
                }
                Self::AccessDenied => {
                    "Access denied while connecting to the Dingo background service.".to_owned()
                }
                Self::PidMismatch => {
                    "Refused to connect to the Dingo background service: server process verification failed."
                        .to_owned()
                }
                Self::ConnectTimeout => {
                    "Timed out waiting for the Dingo background service to accept the connection."
                        .to_owned()
                }
                Self::IoTimeout => {
                    "Timed out communicating with the Dingo background service.".to_owned()
                }
                Self::RequestTooLarge => {
                    "Host bridge request exceeds the maximum allowed message size.".to_owned()
                }
                Self::EmptyResponse => {
                    "Dingo background service returned an empty response.".to_owned()
                }
                Self::ResponseTooLarge => {
                    "Dingo background service returned an oversized response.".to_owned()
                }
                Self::Closed => {
                    "Connection to the Dingo background service closed unexpectedly.".to_owned()
                }
                Self::InvalidUtf8 => {
                    "Dingo background service returned a non-UTF-8 response.".to_owned()
                }
                Self::InvalidJson(detail) => {
                    format!("Dingo background service returned invalid JSON response: {detail}")
                }
                Self::ServiceQueryFailed(code, detail) => {
                    format!(
                        "Failed to query the Dingo background service status (error {code}): {detail}"
                    )
                }
                Self::ConnectFailed(code, detail) => {
                    format!(
                        "Failed to connect to the Dingo background service (error {code}): {detail}"
                    )
                }
                Self::VerifyFailed(code, detail) => {
                    format!(
                        "Failed to verify the Dingo background service process (error {code}): {detail}"
                    )
                }
                Self::IoFailed(code, detail) => {
                    format!(
                        "Failed to communicate with the Dingo background service (error {code}): {detail}"
                    )
                }
            }
        }
    }

    pub(super) fn timeout_for_action(action: &str) -> Duration {
        match action {
            "connect" | "reload" => CONNECT_RELOAD_TIMEOUT,
            "disconnect" => DISCONNECT_TIMEOUT,
            _ => STATUS_TIMEOUT,
        }
    }

    pub(super) fn remaining_ms(deadline: Instant) -> Option<u32> {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let ms = deadline.saturating_duration_since(now).as_millis();
        let clamped = ms.clamp(1, (u32::MAX - 1) as u128);
        Some(clamped as u32)
    }

    pub(super) fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, PipeError> {
        if payload.len() > MAX_PIPE_FRAME_BYTES {
            return Err(PipeError::RequestTooLarge);
        }
        let len = u32::try_from(payload.len()).map_err(|_| PipeError::RequestTooLarge)?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    pub(super) fn validate_response_len(len: u32) -> Result<usize, PipeError> {
        if len == 0 {
            return Err(PipeError::EmptyResponse);
        }
        let len_usize = usize::try_from(len).map_err(|_| PipeError::ResponseTooLarge)?;
        if len_usize > MAX_PIPE_FRAME_BYTES {
            return Err(PipeError::ResponseTooLarge);
        }
        Ok(len_usize)
    }

    pub(super) fn decode_response_payload(bytes: &[u8]) -> Result<HostResponse, PipeError> {
        let text = std::str::from_utf8(bytes).map_err(|_| PipeError::InvalidUtf8)?;
        serde_json::from_str::<HostResponse>(text)
            .map_err(|e| PipeError::InvalidJson(e.to_string()))
    }

    pub(super) fn verify_server_pid(
        pipe_pid: u32,
        current_pid: u32,
        service_state: ServiceProcessState,
    ) -> Result<(), PipeError> {
        if pipe_pid == 0 || pipe_pid == current_pid {
            return Err(PipeError::PidMismatch);
        }
        match service_state {
            ServiceProcessState::Running { pid } if pid != 0 && pid == pipe_pid => Ok(()),
            ServiceProcessState::Running { .. }
            | ServiceProcessState::NotInstalled
            | ServiceProcessState::NotRunning => Err(PipeError::PidMismatch),
        }
    }

    pub(super) trait PipeTransport: Send + Sync {
        fn round_trip(&self, frame: &[u8], deadline: Instant) -> Result<Vec<u8>, PipeError>;
    }

    pub(super) struct WindowsHostBridgeInner<T> {
        transport: T,
        last_error: Mutex<Option<String>>,
    }

    impl<T: PipeTransport> WindowsHostBridgeInner<T> {
        pub(super) fn new(transport: T) -> Self {
            Self {
                transport,
                last_error: Mutex::new(None),
            }
        }

        fn set_last_error(&self, value: Option<String>) {
            if let Ok(mut guard) = self.last_error.lock() {
                *guard = value;
            }
        }

        fn get_last_error(&self) -> Option<String> {
            self.last_error.lock().ok().and_then(|g| g.clone())
        }

        pub(super) fn request(&self, req: &HostRequest) -> HostResponse {
            let mut json_bytes = match serde_json::to_vec(req) {
                Ok(b) => b,
                Err(e) => {
                    return HostResponse::error(format!(
                        "Failed to serialize host bridge request: {e}"
                    ));
                }
            };

            let encoded = encode_frame(&json_bytes);
            json_bytes.zeroize();
            let mut frame = match encoded {
                Ok(f) => f,
                Err(err) => return HostResponse::error(err.message()),
            };

            let deadline = Instant::now() + timeout_for_action(req.action.as_str());
            let round_trip_res = self.transport.round_trip(&frame, deadline);
            frame.zeroize();

            match round_trip_res {
                Ok(resp_bytes) => match decode_response_payload(&resp_bytes) {
                    Ok(resp) => {
                        self.set_last_error(None);
                        resp
                    }
                    Err(err) => HostResponse::error(err.message()),
                },
                Err(err) => match req.action.as_str() {
                    "disconnect" => {
                        self.set_last_error(None);
                        if err.is_unavailable() {
                            HostResponse::default()
                        } else {
                            HostResponse::error(err.message())
                        }
                    }
                    "status" => {
                        if err.is_unavailable() {
                            if let Some(prev) = self.get_last_error() {
                                HostResponse::error(prev)
                            } else {
                                HostResponse::default()
                            }
                        } else {
                            HostResponse::error(err.message())
                        }
                    }
                    _ => {
                        let msg = err.message();
                        if err.is_unavailable() {
                            self.set_last_error(Some(msg.clone()));
                        } else {
                            self.set_last_error(None);
                        }
                        HostResponse::error(msg)
                    }
                },
            }
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) struct Win32PipeTransport;

    #[cfg(target_os = "windows")]
    mod win32 {
        use std::ffi::OsStr;
        use std::mem::{size_of, zeroed};
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        use std::time::Instant;

        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
            ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
            ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT,
            ERROR_SERVICE_DOES_NOT_EXIST, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, WriteFile,
        };
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
        use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS,
        };
        use windows_sys::Win32::System::Threading::{
            CreateEventW, ResetEvent, WaitForSingleObject,
        };

        use super::{
            PipeError, PipeTransport, ServiceProcessState, Win32PipeTransport, remaining_ms,
            validate_response_len, verify_server_pid,
        };
        use crate::host::{WINDOWS_PIPE_NAME, WINDOWS_SERVICE_NAME};

        struct OwnedHandle(HANDLE);

        impl Drop for OwnedHandle {
            fn drop(&mut self) {
                if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                    unsafe {
                        let _ = CloseHandle(self.0);
                    }
                }
            }
        }

        struct OwnedScHandle(SC_HANDLE);

        impl Drop for OwnedScHandle {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        let _ = CloseServiceHandle(self.0);
                    }
                }
            }
        }

        fn to_wide_null(s: &str) -> Vec<u16> {
            OsStr::new(s).encode_wide().chain(Some(0)).collect()
        }

        fn error_detail(code: u32) -> String {
            std::io::Error::from_raw_os_error(code as i32).to_string()
        }

        fn map_io_error(code: u32) -> PipeError {
            match code {
                ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA => PipeError::Closed,
                ERROR_OPERATION_ABORTED | ERROR_SEM_TIMEOUT => PipeError::IoTimeout,
                _ => PipeError::IoFailed(code, error_detail(code)),
            }
        }

        fn query_service_state() -> Result<ServiceProcessState, PipeError> {
            let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
            if scm_raw.is_null() {
                let code = unsafe { GetLastError() };
                return Err(if code == ERROR_ACCESS_DENIED {
                    PipeError::AccessDenied
                } else {
                    PipeError::ServiceQueryFailed(code, error_detail(code))
                });
            }
            let scm = OwnedScHandle(scm_raw);

            let svc_name = to_wide_null(WINDOWS_SERVICE_NAME);
            let svc_raw = unsafe { OpenServiceW(scm.0, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
            if svc_raw.is_null() {
                let code = unsafe { GetLastError() };
                return match code {
                    ERROR_SERVICE_DOES_NOT_EXIST => Ok(ServiceProcessState::NotInstalled),
                    ERROR_ACCESS_DENIED => Err(PipeError::AccessDenied),
                    _ => Err(PipeError::ServiceQueryFailed(code, error_detail(code))),
                };
            }
            let svc = OwnedScHandle(svc_raw);

            let mut ssp: SERVICE_STATUS_PROCESS = unsafe { zeroed() };
            let mut bytes_needed: u32 = 0;
            let ok = unsafe {
                QueryServiceStatusEx(
                    svc.0,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut bytes_needed,
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(if code == ERROR_ACCESS_DENIED {
                    PipeError::AccessDenied
                } else {
                    PipeError::ServiceQueryFailed(code, error_detail(code))
                });
            }

            if ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0 {
                Ok(ServiceProcessState::Running {
                    pid: ssp.dwProcessId,
                })
            } else {
                Ok(ServiceProcessState::NotRunning)
            }
        }

        fn open_pipe(deadline: Instant) -> Result<OwnedHandle, PipeError> {
            let pipe_name = to_wide_null(WINDOWS_PIPE_NAME);
            let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

            loop {
                let handle = unsafe {
                    CreateFileW(
                        pipe_name.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        null(),
                        OPEN_EXISTING,
                        flags,
                        null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Ok(OwnedHandle(handle));
                }

                let code = unsafe { GetLastError() };
                match code {
                    ERROR_PIPE_BUSY => {
                        let Some(rem) = remaining_ms(deadline) else {
                            return Err(PipeError::ConnectTimeout);
                        };
                        let waited = unsafe { WaitNamedPipeW(pipe_name.as_ptr(), rem) };
                        if waited == 0 {
                            let wait_err = unsafe { GetLastError() };
                            match wait_err {
                                ERROR_SEM_TIMEOUT => return Err(PipeError::ConnectTimeout),
                                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => continue,
                                _ => {
                                    return Err(PipeError::ConnectFailed(
                                        wait_err,
                                        error_detail(wait_err),
                                    ));
                                }
                            }
                        }
                    }
                    ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
                        return match query_service_state()? {
                            ServiceProcessState::NotInstalled => Err(PipeError::NotInstalled),
                            ServiceProcessState::NotRunning
                            | ServiceProcessState::Running { .. } => Err(PipeError::NotRunning),
                        };
                    }
                    ERROR_ACCESS_DENIED => return Err(PipeError::AccessDenied),
                    _ => return Err(PipeError::ConnectFailed(code, error_detail(code))),
                }
            }
        }

        fn query_pipe_server_pid(pipe: HANDLE) -> Result<u32, PipeError> {
            let mut pid: u32 = 0;
            let ok = unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(PipeError::VerifyFailed(code, error_detail(code)));
            }
            Ok(pid)
        }

        fn create_manual_reset_event() -> Result<OwnedHandle, PipeError> {
            let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
            if handle.is_null() {
                let code = unsafe { GetLastError() };
                return Err(PipeError::IoFailed(code, error_detail(code)));
            }
            Ok(OwnedHandle(handle))
        }

        fn finish_pending_overlapped(
            pipe: HANDLE,
            event: HANDLE,
            ov: &mut OVERLAPPED,
            deadline: Instant,
            is_read: bool,
        ) -> Result<usize, PipeError> {
            let Some(rem) = remaining_ms(deadline) else {
                unsafe {
                    let _ = CancelIoEx(pipe, ov);
                    let mut ignored: u32 = 0;
                    let _ = GetOverlappedResult(pipe, ov, &mut ignored, 1);
                }
                return Err(PipeError::IoTimeout);
            };

            let wait = unsafe { WaitForSingleObject(event, rem) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 1) };
                if ok != 0 {
                    return Ok(transferred as usize);
                }
                let code = unsafe { GetLastError() };
                if is_read && code == ERROR_MORE_DATA {
                    return Ok(transferred as usize);
                }
                return Err(map_io_error(code));
            }

            let wait_err = if wait == WAIT_TIMEOUT {
                None
            } else {
                Some(unsafe { GetLastError() })
            };
            unsafe {
                let _ = CancelIoEx(pipe, ov);
                let mut ignored: u32 = 0;
                let _ = GetOverlappedResult(pipe, ov, &mut ignored, 1);
            }
            match wait_err {
                None => Err(PipeError::IoTimeout),
                Some(code) => Err(PipeError::IoFailed(code, error_detail(code))),
            }
        }

        fn write_all_overlapped(
            pipe: HANDLE,
            event: HANDLE,
            mut data: &[u8],
            deadline: Instant,
        ) -> Result<(), PipeError> {
            while !data.is_empty() {
                unsafe {
                    let _ = ResetEvent(event);
                }
                let mut ov: OVERLAPPED = unsafe { zeroed() };
                ov.hEvent = event;

                let chunk_len = data.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                let ok = unsafe { WriteFile(pipe, data.as_ptr(), chunk_len, &mut written, &mut ov) };
                let n = if ok != 0 {
                    written as usize
                } else {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_IO_PENDING {
                        finish_pending_overlapped(pipe, event, &mut ov, deadline, false)?
                    } else {
                        return Err(map_io_error(code));
                    }
                };
                if n == 0 {
                    return Err(PipeError::Closed);
                }
                data = &data[n..];
            }
            Ok(())
        }

        fn read_exact_overlapped(
            pipe: HANDLE,
            event: HANDLE,
            mut buf: &mut [u8],
            deadline: Instant,
        ) -> Result<(), PipeError> {
            while !buf.is_empty() {
                unsafe {
                    let _ = ResetEvent(event);
                }
                let mut ov: OVERLAPPED = unsafe { zeroed() };
                ov.hEvent = event;

                let chunk_len = buf.len().min(u32::MAX as usize) as u32;
                let mut read: u32 = 0;
                let ok =
                    unsafe { ReadFile(pipe, buf.as_mut_ptr(), chunk_len, &mut read, &mut ov) };
                let n = if ok != 0 {
                    read as usize
                } else {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_MORE_DATA {
                        read as usize
                    } else if code == ERROR_IO_PENDING {
                        finish_pending_overlapped(pipe, event, &mut ov, deadline, true)?
                    } else {
                        return Err(map_io_error(code));
                    }
                };
                if n == 0 {
                    return Err(PipeError::Closed);
                }
                buf = &mut buf[n..];
            }
            Ok(())
        }

        impl PipeTransport for Win32PipeTransport {
            fn round_trip(&self, frame: &[u8], deadline: Instant) -> Result<Vec<u8>, PipeError> {
                let pipe = open_pipe(deadline)?;

                let pipe_pid = query_pipe_server_pid(pipe.0)?;
                let service_state = query_service_state()?;
                verify_server_pid(pipe_pid, std::process::id(), service_state)?;

                let event = create_manual_reset_event()?;
                write_all_overlapped(pipe.0, event.0, frame, deadline)?;

                let mut len_buf = [0u8; 4];
                read_exact_overlapped(pipe.0, event.0, &mut len_buf, deadline)?;
                let resp_len = validate_response_len(u32::from_le_bytes(len_buf))?;

                let mut resp_buf = vec![0u8; resp_len];
                read_exact_overlapped(pipe.0, event.0, &mut resp_buf, deadline)?;
                Ok(resp_buf)
            }
        }
    }
}

/// Fallback for platforms without a native tunnel host bridge (e.g. Linux, or non-host staticlibs).
#[cfg(not(any(
    all(target_os = "macos", feature = "native-apple-host"),
    all(target_os = "ios", feature = "native-apple-host"),
    target_os = "windows"
)))]
pub struct UnsupportedPlatformHostBridge;

#[cfg(not(any(
    all(target_os = "macos", feature = "native-apple-host"),
    all(target_os = "ios", feature = "native-apple-host"),
    target_os = "windows"
)))]
impl HostBridge for UnsupportedPlatformHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        match req.action.as_str() {
            "status" | "disconnect" => HostResponse::default(),
            _ => HostResponse::error("Dingo tunnel is only supported on macOS and Windows."),
        }
    }
}

/// Construct the default host bridge for the current platform.
pub fn default_host_bridge() -> Box<dyn HostBridge> {
    #[cfg(all(target_os = "macos", feature = "native-apple-host"))]
    {
        Box::new(AppleHostBridge)
    }
    #[cfg(all(target_os = "ios", feature = "native-apple-host"))]
    {
        Box::new(IosHostBridge)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsHostBridge::new())
    }
    #[cfg(not(any(
        all(target_os = "macos", feature = "native-apple-host"),
        all(target_os = "ios", feature = "native-apple-host"),
        target_os = "windows"
    )))]
    {
        Box::new(UnsupportedPlatformHostBridge)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use super::windows_bridge::{
        PipeError, PipeTransport, ServiceProcessState, WindowsHostBridgeInner,
        decode_response_payload, encode_frame, remaining_ms, timeout_for_action,
        validate_response_len, verify_server_pid,
    };
    use super::*;
    use crate::i18n::{Locale, localize_error};
    use crate::types::TunnelState;

    type PipeHandler = dyn FnMut(&[u8], Instant) -> Result<Vec<u8>, PipeError> + Send;

    struct MockTransport {
        handler: Mutex<Box<PipeHandler>>,
    }

    impl MockTransport {
        fn new(f: impl FnMut(&[u8], Instant) -> Result<Vec<u8>, PipeError> + Send + 'static) -> Self {
            Self {
                handler: Mutex::new(Box::new(f)),
            }
        }
    }

    impl PipeTransport for MockTransport {
        fn round_trip(&self, frame: &[u8], deadline: Instant) -> Result<Vec<u8>, PipeError> {
            (self.handler.lock().unwrap())(frame, deadline)
        }
    }

    #[test]
    fn parse_scan_setup_link_reply_validates_ok_link_and_errors() {
        assert_eq!(
            parse_scan_setup_link_reply(r#"{"ok":true,"link":"  dingo://setup?url=a&key=b  "}"#)
                .unwrap(),
            "dingo://setup?url=a&key=b"
        );
        assert!(parse_scan_setup_link_reply(r#"{"ok":true,"link":"  "}"#).is_err());
        assert_eq!(
            parse_scan_setup_link_reply(r#"{"ok":false,"error":"Camera access denied"}"#)
                .unwrap_err(),
            "Camera access denied"
        );
        assert_eq!(
            parse_scan_setup_link_reply(r#"{"ok":false}"#).unwrap_err(),
            "QR scan cancelled."
        );
        assert!(parse_scan_setup_link_reply("not-json").is_err());
    }

    #[test]
    fn frame_encoding_and_response_length_bounds() {
        let frame = encode_frame(b"{\"action\":\"status\"}").unwrap();
        assert_eq!(u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize, frame.len() - 4);
        assert_eq!(&frame[4..], b"{\"action\":\"status\"}");

        let oversized = vec![0u8; MAX_PIPE_FRAME_BYTES + 1];
        assert_eq!(encode_frame(&oversized), Err(PipeError::RequestTooLarge));

        assert_eq!(validate_response_len(0), Err(PipeError::EmptyResponse));
        assert_eq!(validate_response_len(128), Ok(128));
        assert_eq!(
            validate_response_len((MAX_PIPE_FRAME_BYTES + 1) as u32),
            Err(PipeError::ResponseTooLarge)
        );
        assert!(decode_response_payload(b"\xff\xfe").is_err());
        assert!(decode_response_payload(b"{\"state\":\"connected\"}").is_ok());
    }

    #[test]
    fn pid_verification_rejects_mismatched_self_or_stopped_service() {
        assert_eq!(
            verify_server_pid(4200, 1000, ServiceProcessState::Running { pid: 4200 }),
            Ok(())
        );
        assert_eq!(
            verify_server_pid(0, 1000, ServiceProcessState::Running { pid: 0 }),
            Err(PipeError::PidMismatch)
        );
        assert_eq!(
            verify_server_pid(1000, 1000, ServiceProcessState::Running { pid: 1000 }),
            Err(PipeError::PidMismatch)
        );
        assert_eq!(
            verify_server_pid(4200, 1000, ServiceProcessState::Running { pid: 9999 }),
            Err(PipeError::PidMismatch)
        );
        assert_eq!(
            verify_server_pid(4200, 1000, ServiceProcessState::NotRunning),
            Err(PipeError::PidMismatch)
        );
        assert_eq!(
            verify_server_pid(4200, 1000, ServiceProcessState::NotInstalled),
            Err(PipeError::PidMismatch)
        );
    }

    #[test]
    fn windows_bridge_unavailable_error_persistence_and_localization() {
        let state = std::sync::Arc::new(Mutex::new(Result::<Vec<u8>, PipeError>::Err(
            PipeError::NotRunning,
        )));
        let state_c = std::sync::Arc::clone(&state);
        let bridge = WindowsHostBridgeInner::new(MockTransport::new(move |_, _| {
            state_c.lock().unwrap().clone()
        }));

        // Passive status while unavailable before any user connect returns clean disconnected.
        let s0 = bridge.request(&HostRequest::status(false));
        assert_eq!(s0.state, TunnelState::Disconnected);
        assert_eq!(s0.error, None);

        // User connect records sticky error; subsequent status keeps surfacing it until disconnect/recovery.
        let c0 = bridge.request(&HostRequest::connect("x: 1".to_owned(), 1, false, 0));
        assert_eq!(c0.state, TunnelState::Error);
        let err_msg = c0.error.unwrap();
        assert!(localize_error(&err_msg, Locale::Zh).contains("DingoService"));
        assert_eq!(
            bridge.request(&HostRequest::status(false)).error.as_deref(),
            Some(err_msg.as_str())
        );

        // Disconnect clears sticky error cleanly even while service is stopped.
        let d0 = bridge.request(&HostRequest::disconnect());
        assert_eq!(d0.state, TunnelState::Disconnected);
        assert_eq!(d0.error, None);
        assert_eq!(bridge.request(&HostRequest::status(false)).error, None);

        assert_eq!(timeout_for_action("connect"), Duration::from_secs(20));
        assert_eq!(timeout_for_action("disconnect"), Duration::from_secs(10));
        assert_eq!(timeout_for_action("status"), Duration::from_secs(5));
        assert!(remaining_ms(Instant::now() + Duration::from_millis(50)).is_some());
        assert!(remaining_ms(Instant::now()).is_none());
    }
}
