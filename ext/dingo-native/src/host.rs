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

/// Production Windows host bridge communicating with the local SCM service `DingoService`
/// over `\\.\pipe\Dingo.Host.v1` using one request per connection and u32 little-endian
/// length-prefixed UTF-8 JSON framing (up to 4 MiB).
///
/// Before writing any bytes (including YAML), the bridge verifies that the connected pipe
/// server PID matches the running `DingoService` PID reported by the Windows Service Control
/// Manager. All connect, write, and read operations use bounded timeouts.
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
        // Avoid passing INFINITE (u32::MAX) or 0 while time still remains.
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

    /// Require that an already-opened pipe handle belongs to the currently running SCM service.
    ///
    /// If the service is stopped or absent while a pipe exists at the target name, treat it as a
    /// verification failure so we never send credentials/YAML to an unverified listener.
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
                    // SAFETY: `self.0` is an owned valid Win32 kernel handle.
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
                    // SAFETY: `self.0` is an owned valid SCM/service handle.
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
            // SAFETY: Local SCM handle opened with minimal `SC_MANAGER_CONNECT` access.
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
            // SAFETY: `scm.0` is valid and `svc_name` is NUL-terminated UTF-16.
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

            // SAFETY: `SERVICE_STATUS_PROCESS` is a plain Win32 POD struct.
            let mut ssp: SERVICE_STATUS_PROCESS = unsafe { zeroed() };
            let mut bytes_needed: u32 = 0;
            // SAFETY: `ssp` is writable for `size_of::<SERVICE_STATUS_PROCESS>()` bytes.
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
                // SAFETY: `pipe_name` is NUL-terminated UTF-16 pointing to the local named pipe.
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
                        // SAFETY: `pipe_name` is NUL-terminated UTF-16; `rem` is bounded.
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
            // SAFETY: `pipe` is a valid open local named pipe handle.
            let ok = unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(PipeError::VerifyFailed(code, error_detail(code)));
            }
            Ok(pid)
        }

        fn create_manual_reset_event() -> Result<OwnedHandle, PipeError> {
            // SAFETY: Creating an unnamed manual-reset event initialized to nonsignaled.
            let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
            if handle.is_null() {
                let code = unsafe { GetLastError() };
                return Err(PipeError::IoFailed(code, error_detail(code)));
            }
            Ok(OwnedHandle(handle))
        }

        /// Wait for a pending overlapped operation to complete before `ov` or its caller-owned
        /// I/O buffer can be dropped. On timeout or wait failure, cancels the IRP and waits
        /// for completion so the kernel never writes into freed memory.
        fn finish_pending_overlapped(
            pipe: HANDLE,
            event: HANDLE,
            ov: &mut OVERLAPPED,
            deadline: Instant,
            is_read: bool,
        ) -> Result<usize, PipeError> {
            let Some(rem) = remaining_ms(deadline) else {
                // SAFETY: `pipe` and `ov` are valid and belong to the in-flight operation.
                unsafe {
                    let _ = CancelIoEx(pipe, ov);
                    let mut ignored: u32 = 0;
                    let _ = GetOverlappedResult(pipe, ov, &mut ignored, 1);
                }
                return Err(PipeError::IoTimeout);
            };

            // SAFETY: `event` is a valid manual-reset event associated with `ov`.
            let wait = unsafe { WaitForSingleObject(event, rem) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                // SAFETY: `pipe` and `ov` are valid; `event` is already signaled.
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
            // SAFETY: Cancel and drain completion before returning so `ov` and buffer stay valid.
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
                // SAFETY: `event` is a valid manual-reset event.
                unsafe {
                    let _ = ResetEvent(event);
                }
                // SAFETY: `OVERLAPPED` is a plain Win32 POD struct.
                let mut ov: OVERLAPPED = unsafe { zeroed() };
                ov.hEvent = event;

                let chunk_len = data.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                // SAFETY: `data` stays alive and unmodified until `WriteFile` or
                // `finish_pending_overlapped` completes.
                let ok = unsafe {
                    WriteFile(pipe, data.as_ptr(), chunk_len, &mut written, &mut ov)
                };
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
                // SAFETY: `event` is a valid manual-reset event.
                unsafe {
                    let _ = ResetEvent(event);
                }
                // SAFETY: `OVERLAPPED` is a plain Win32 POD struct.
                let mut ov: OVERLAPPED = unsafe { zeroed() };
                ov.hEvent = event;

                let chunk_len = buf.len().min(u32::MAX as usize) as u32;
                let mut read: u32 = 0;
                // SAFETY: `buf` stays alive and uniquely borrowed until `ReadFile` or
                // `finish_pending_overlapped` completes.
                let ok = unsafe {
                    ReadFile(pipe, buf.as_mut_ptr(), chunk_len, &mut read, &mut ov)
                };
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

                // Verify the pipe server PID against the running SCM service BEFORE sending
                // any request bytes (including YAML or credentials).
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

/// Fallback for platforms without a native tunnel host bridge (e.g. Linux).
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub struct UnsupportedPlatformHostBridge;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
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
    #[cfg(target_os = "macos")]
    {
        Box::new(AppleHostBridge)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsHostBridge::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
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
        fn new(
            f: impl FnMut(&[u8], Instant) -> Result<Vec<u8>, PipeError> + Send + 'static,
        ) -> Self {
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
    fn windows_pipe_constants_and_framing_bounds() {
        assert_eq!(WINDOWS_PIPE_NAME, r"\\.\pipe\Dingo.Host.v1");
        assert_eq!(WINDOWS_SERVICE_NAME, "DingoService");
        assert_eq!(MAX_PIPE_FRAME_BYTES, 4 * 1024 * 1024);

        let payload = br#"{"action":"status"}"#;
        let frame = encode_frame(payload).expect("encode valid frame");
        assert_eq!(&frame[..4], &(payload.len() as u32).to_le_bytes());
        assert_eq!(&frame[4..], payload);

        let oversized = vec![b'a'; MAX_PIPE_FRAME_BYTES + 1];
        assert_eq!(encode_frame(&oversized), Err(PipeError::RequestTooLarge));

        let exact_max = vec![b'a'; MAX_PIPE_FRAME_BYTES];
        assert_eq!(encode_frame(&exact_max).unwrap().len(), 4 + MAX_PIPE_FRAME_BYTES);

        assert_eq!(validate_response_len(0), Err(PipeError::EmptyResponse));
        assert_eq!(
            validate_response_len((MAX_PIPE_FRAME_BYTES + 1) as u32),
            Err(PipeError::ResponseTooLarge)
        );
        assert_eq!(
            validate_response_len(MAX_PIPE_FRAME_BYTES as u32),
            Ok(MAX_PIPE_FRAME_BYTES)
        );
    }

    #[test]
    fn windows_pipe_pid_verification_rejects_mismatches_and_unrunning_service() {
        assert_eq!(
            verify_server_pid(4242, 1000, ServiceProcessState::Running { pid: 4242 }),
            Ok(())
        );
        assert_eq!(
            verify_server_pid(4242, 1000, ServiceProcessState::Running { pid: 9999 }),
            Err(PipeError::PidMismatch)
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
            verify_server_pid(4242, 1000, ServiceProcessState::NotRunning),
            Err(PipeError::PidMismatch)
        );
        assert_eq!(
            verify_server_pid(4242, 1000, ServiceProcessState::NotInstalled),
            Err(PipeError::PidMismatch)
        );
    }

    #[test]
    fn windows_pipe_timeouts_and_response_decoding() {
        assert_eq!(timeout_for_action("connect"), Duration::from_secs(20));
        assert_eq!(timeout_for_action("reload"), Duration::from_secs(20));
        assert_eq!(timeout_for_action("disconnect"), Duration::from_secs(10));
        assert_eq!(timeout_for_action("status"), Duration::from_secs(5));

        assert_eq!(remaining_ms(Instant::now() - Duration::from_millis(1)), None);
        let rem = remaining_ms(Instant::now() + Duration::from_millis(500)).unwrap();
        assert!((1..=500).contains(&rem));

        assert_eq!(
            decode_response_payload(&[0xff, 0xfe]),
            Err(PipeError::InvalidUtf8)
        );
        assert!(matches!(
            decode_response_payload(b"{not-json"),
            Err(PipeError::InvalidJson(_))
        ));

        let ok = decode_response_payload(
            br#"{"state":"connected","uploaded":10,"downloaded":20,"connectedAt":1700000000000,"revision":3,"activeTcp":2,"partial":false}"#,
        )
        .expect("valid HostResponse");
        assert_eq!(ok.state, TunnelState::Connected);
        assert_eq!(ok.connected_at, Some(1_700_000_000_000));
        assert_eq!(ok.revision, 3);
    }

    #[test]
    fn windows_bridge_unavailable_status_disconnect_and_sticky_connect_error() {
        let state = std::sync::Arc::new(Mutex::new(Result::<Vec<u8>, PipeError>::Err(
            PipeError::NotRunning,
        )));
        let state_clone = state.clone();
        let bridge = WindowsHostBridgeInner::new(MockTransport::new(move |frame, _| {
            let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            assert_eq!(len + 4, frame.len());
            state_clone.lock().unwrap().clone()
        }));

        // Initial passive status while service is stopped returns disconnected with no error.
        let s0 = bridge.request(&HostRequest::status(false));
        assert_eq!(s0.state, TunnelState::Disconnected);
        assert_eq!(s0.error, None);

        // Explicit connect surfaces actionable error and keeps it across passive status polls.
        let c1 = bridge.request(&HostRequest::connect("secret: 1".to_owned(), 1, false, 100));
        assert_eq!(c1.state, TunnelState::Error);
        assert_eq!(
            c1.error.as_deref(),
            Some("Dingo background service is not running. Please start DingoService and try again.")
        );
        let s1 = bridge.request(&HostRequest::status(false));
        assert_eq!(s1.state, TunnelState::Error);
        assert_eq!(s1.error, c1.error);

        // Disconnect clears sticky error and succeeds cleanly when service is stopped.
        let d1 = bridge.request(&HostRequest::disconnect());
        assert_eq!(d1.state, TunnelState::Disconnected);
        assert_eq!(d1.error, None);
        let s2 = bridge.request(&HostRequest::status(false));
        assert_eq!(s2.state, TunnelState::Disconnected);
        assert_eq!(s2.error, None);

        // Once service comes up, status returns the service payload and clears sticky errors.
        let _ = bridge.request(&HostRequest::connect("secret: 2".to_owned(), 2, false, 200));
        *state.lock().unwrap() = Ok(br#"{"state":"disconnected"}"#.to_vec());
        let s3 = bridge.request(&HostRequest::status(false));
        assert_eq!(s3.state, TunnelState::Disconnected);
        assert_eq!(s3.error, None);
    }

    #[test]
    fn windows_bridge_security_errors_always_surface_and_localize() {
        let bridge = WindowsHostBridgeInner::new(MockTransport::new(|_, _| {
            Err(PipeError::PidMismatch)
        }));
        let resp = bridge.request(&HostRequest::status(false));
        assert_eq!(resp.state, TunnelState::Error);
        let en = resp.error.expect("error message");
        assert_eq!(localize_error(&en, Locale::En), en);
        assert_ne!(localize_error(&en, Locale::Zh), en);

        // All PipeError variants localize to Simplified Chinese (not returned verbatim).
        for err in [
            PipeError::NotInstalled,
            PipeError::NotRunning,
            PipeError::AccessDenied,
            PipeError::PidMismatch,
            PipeError::ConnectTimeout,
            PipeError::IoTimeout,
            PipeError::RequestTooLarge,
            PipeError::EmptyResponse,
            PipeError::ResponseTooLarge,
            PipeError::Closed,
            PipeError::InvalidUtf8,
            PipeError::InvalidJson("eof".to_owned()),
            PipeError::ServiceQueryFailed(5, "denied".to_owned()),
            PipeError::ConnectFailed(2, "missing".to_owned()),
            PipeError::VerifyFailed(6, "bad handle".to_owned()),
            PipeError::IoFailed(109, "broken".to_owned()),
        ] {
            let msg = err.message();
            let zh = localize_error(&msg, Locale::Zh);
            assert_ne!(zh, msg, "missing zh localization for: {msg}");
        }
    }
}
