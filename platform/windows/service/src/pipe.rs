//! Restricted Windows named pipe host (`\\.\pipe\Dingo.Host.v1`).
//!
//! Security & reliability guarantees:
//! - Rejects remote connections (`PIPE_REJECT_REMOTE_CLIENTS`).
//! - Uses restricted SDDL (`security::PIPE_SDDL`) and `FILE_FLAG_FIRST_PIPE_INSTANCE`.
//! - Pre-allocates all `PIPE_MAX_INSTANCES` handles before reporting `SERVICE_RUNNING` and retains
//!   them until shutdown, leaving zero free slots for pipe-instance squatting.
//! - One request per connection: length-prefixed `u32` little-endian UTF-8 JSON (up to 4 MiB).
//! - Authenticates caller BEFORE reading payload body (Stage 1 pre-read PID/path/ownership/token,
//!   Stage 2 post-4-byte-header `ImpersonateNamedPipeClient` token match).
//! - Strictly bounded overlapped I/O with explicit deadlines and `CancelIoEx` on timeout or stop.

/// Number of pre-allocated concurrent pipe instances owned by `DingoService`.
/// Keeping all `PIPE_MAX_INSTANCES` handles alive for the service lifetime prevents external
/// processes from calling `CreateNamedPipeW` to squat on `\\.\pipe\Dingo.Host.v1`, while still
/// allowing concurrent `status` polls during `connect` / `reload`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_MAX_INSTANCES: u32 = 4;

/// Kernel pipe buffer sizes (64 KiB each direction).
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// Maximum time allowed to read a full client request frame (milliseconds).
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_READ_TIMEOUT_MS: u64 = 5_000;

/// Maximum time allowed to write a full response frame (milliseconds).
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_WRITE_TIMEOUT_MS: u64 = 5_000;

/// Maximum time allowed waiting for the client to drain the response and close its handle.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_DRAIN_TIMEOUT_MS: u64 = 2_000;

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, GetLastError,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile,
        WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, INFINITE, ResetEvent, WaitForMultipleObjects,
    };

    use super::{
        PIPE_BUFFER_BYTES, PIPE_DRAIN_TIMEOUT_MS, PIPE_MAX_INSTANCES, PIPE_READ_TIMEOUT_MS,
        PIPE_WRITE_TIMEOUT_MS,
    };
    use crate::logging;
    use crate::manager::{Clock, EngineFactory, RecoveryOps, TunnelManager};
    use crate::protocol::{
        HostResponse, PIPE_NAME, decode_frame_len, encode_frame, encode_response_json,
    };
    use crate::security::{
        ExpectedClient, OwnedHandle, build_restricted_pipe_sd, to_wide_nul,
        verify_client_impersonation, verify_client_pre_read,
    };

    /// Wrapper making a uniquely-owned Win32 `HANDLE` `Send` across the spawn boundary.
    struct SendHandle(OwnedHandle);

    impl SendHandle {
        fn raw(&self) -> HANDLE {
            self.0.raw()
        }
    }

    // SAFETY: Each Win32 pipe / event handle is uniquely owned and moved to a single worker thread.
    unsafe impl Send for SendHandle {}

    /// Shared read-only stop event handle (owned by the service controller, outlives all workers).
    #[derive(Clone, Copy)]
    pub struct StopEventHandle(HANDLE);

    // SAFETY: Win32 manual-reset event handles are thread-safe for concurrent `WaitForMultipleObjects`.
    unsafe impl Send for StopEventHandle {}
    unsafe impl Sync for StopEventHandle {}

    impl StopEventHandle {
        pub fn new(handle: HANDLE) -> Self {
            Self(handle)
        }

        pub fn raw(self) -> HANDLE {
            self.0
        }
    }

    /// Running named-pipe server owning all pre-created pipe worker threads.
    pub struct PipeServer {
        workers: Vec<JoinHandle<()>>,
    }

    impl PipeServer {
        /// Create all `PIPE_MAX_INSTANCES` restricted pipe handles upfront and start worker threads.
        pub fn start<F, R, C>(
            manager: Arc<TunnelManager<F, R, C>>,
            stop_event: StopEventHandle,
        ) -> Result<Self, String>
        where
            F: EngineFactory + 'static,
            R: RecoveryOps + 'static,
            C: Clock + 'static,
        {
            let expected_client = Arc::new(ExpectedClient::from_current_service_exe()?);
            let sd = build_restricted_pipe_sd()?;
            let sa = sd.security_attributes();
            let pipe_name_wide = to_wide_nul(PIPE_NAME);

            let mut handles = Vec::with_capacity(PIPE_MAX_INSTANCES as usize);
            for idx in 0..PIPE_MAX_INSTANCES {
                let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
                if idx == 0 {
                    open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
                }
                let pipe_mode =
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

                // SAFETY: `pipe_name_wide` is NUL-terminated UTF-16 and `sa` points to a live SD.
                let raw = unsafe {
                    CreateNamedPipeW(
                        pipe_name_wide.as_ptr(),
                        open_mode,
                        pipe_mode,
                        PIPE_MAX_INSTANCES,
                        PIPE_BUFFER_BYTES,
                        PIPE_BUFFER_BYTES,
                        PIPE_READ_TIMEOUT_MS as u32,
                        &sa,
                    )
                };
                if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                    let err = unsafe { GetLastError() };
                    return Err(format!(
                        "Failed to create restricted named pipe instance #{idx} (win32={err})"
                    ));
                }
                handles.push(SendHandle(OwnedHandle::new(raw)?));
            }

            let mut workers = Vec::with_capacity(handles.len());
            for (idx, pipe_handle) in handles.into_iter().enumerate() {
                let mgr = Arc::clone(&manager);
                let expected = Arc::clone(&expected_client);
                let worker = thread::Builder::new()
                    .name(format!("dingo-pipe-{idx}"))
                    .spawn(move || {
                        run_pipe_worker(idx, pipe_handle, mgr, expected, stop_event);
                    })
                    .map_err(|e| format!("Failed to spawn pipe worker thread #{idx}: {e}"))?;
                workers.push(worker);
            }

            Ok(Self { workers })
        }

        /// Wait for all pipe worker threads to exit after the stop event has been signaled.
        pub fn join(self) {
            for worker in self.workers {
                let _ = worker.join();
            }
        }
    }

    fn create_manual_reset_event() -> Result<OwnedHandle, String> {
        // SAFETY: Anonymous manual-reset unsignaled event.
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        OwnedHandle::new(raw).map_err(|_| {
            let err = unsafe { GetLastError() };
            format!("CreateEventW failed (win32={err})")
        })
    }

    fn run_pipe_worker<F, R, C>(
        idx: usize,
        pipe: SendHandle,
        manager: Arc<TunnelManager<F, R, C>>,
        expected: Arc<ExpectedClient>,
        stop_event: StopEventHandle,
    ) where
        F: EngineFactory + 'static,
        R: RecoveryOps + 'static,
        C: Clock + 'static,
    {
        let Ok(io_event) = create_manual_reset_event() else {
            logging::error(&format!("Pipe worker #{idx} failed to create I/O event"));
            return;
        };

        loop {
            match wait_for_client(pipe.0.raw(), io_event.raw(), stop_event.raw()) {
                ConnectOutcome::Connected => {
                    serve_one_connection(
                        pipe.0.raw(),
                        io_event.raw(),
                        stop_event.raw(),
                        &manager,
                        &expected,
                    );
                    // SAFETY: Always disconnect pipe instance before recycling it for the next client.
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe.0.raw());
                    }
                }
                ConnectOutcome::Shutdown => return,
                ConnectOutcome::Error(err) => {
                    logging::warn(&format!("Pipe worker #{idx} accept error: {err}"));
                    // Ensure handle is cleanly disconnected before next ConnectNamedPipe.
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe.0.raw());
                    }
                    // Brief yield only if stop is not signaled.
                    if is_signaled(stop_event.raw()) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    enum ConnectOutcome {
        Connected,
        Shutdown,
        Error(String),
    }

    fn is_signaled(event: HANDLE) -> bool {
        let handles = [event];
        // SAFETY: Valid single event handle with 0ms poll timeout.
        unsafe { WaitForMultipleObjects(1, handles.as_ptr(), 0, 0) == WAIT_OBJECT_0 }
    }

    fn wait_for_client(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE) -> ConnectOutcome {
        if is_signaled(stop_event) {
            return ConnectOutcome::Shutdown;
        }
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = io_event;

        // SAFETY: `pipe` is overlapped and `ov` stays pinned on stack until I/O completes or is cancelled.
        let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
        if ok != 0 {
            return ConnectOutcome::Connected;
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return ConnectOutcome::Connected;
        }
        if err != ERROR_IO_PENDING {
            return ConnectOutcome::Error(format!("ConnectNamedPipe failed (win32={err})"));
        }

        let handles = [stop_event, io_event];
        // SAFETY: Both handles are valid event handles.
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            cancel_and_wait(pipe, &mut ov);
            return ConnectOutcome::Shutdown;
        }
        if wait == WAIT_OBJECT_0 + 1 {
            let mut transferred: u32 = 0;
            // SAFETY: Overlapped operation completed on `io_event`.
            if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } != 0 {
                return ConnectOutcome::Connected;
            }
            let ov_err = unsafe { GetLastError() };
            return ConnectOutcome::Error(format!(
                "ConnectNamedPipe overlapped completion failed (win32={ov_err})"
            ));
        }

        cancel_and_wait(pipe, &mut ov);
        ConnectOutcome::Error(format!("WaitForMultipleObjects failed (result={wait})"))
    }

    fn serve_one_connection<F, R, C>(
        pipe: HANDLE,
        io_event: HANDLE,
        stop_event: HANDLE,
        manager: &TunnelManager<F, R, C>,
        expected: &ExpectedClient,
    ) where
        F: EngineFactory + 'static,
        R: RecoveryOps + 'static,
        C: Clock + 'static,
    {
        // Stage 1: Authenticate local client PID, native adjacent `Dingo.exe` path,
        // protected install ownership/ACL, and interactive Medium+ process token BEFORE reading.
        let pre_client = match verify_client_pre_read(pipe, expected) {
            Ok(client) => client,
            Err(reason) => {
                logging::warn(&reason);
                return;
            }
        };

        let read_deadline = Instant::now() + Duration::from_millis(PIPE_READ_TIMEOUT_MS);

        // Read 4-byte little-endian length prefix with bounded deadline.
        let mut header = [0u8; 4];
        if let Err(err) = read_exact_overlapped(pipe, io_event, stop_event, &mut header, read_deadline)
        {
            logging::warn(&format!("Pipe request header read failed: {err}"));
            return;
        }

        // Stage 2: Now that at least 4 bytes have been read (`npfs.sys` requirement), verify
        // pipe client impersonation token matches Stage 1's process token BEFORE reading payload.
        if let Err(reason) = verify_client_impersonation(pipe, &pre_client) {
            logging::warn(&reason);
            return;
        }

        let payload_len = match decode_frame_len(header) {
            Ok(len) => len,
            Err(err) => {
                logging::warn(&format!("Rejected invalid pipe frame header: {err}"));
                let resp = HostResponse::error(err);
                let _ = send_response_and_drain(pipe, io_event, stop_event, &resp);
                return;
            }
        };

        let mut payload = vec![0u8; payload_len];
        if let Err(err) =
            read_exact_overlapped(pipe, io_event, stop_event, &mut payload, read_deadline)
        {
            logging::warn(&format!("Pipe request payload read failed: {err}"));
            return;
        }

        let response = manager.handle_raw_request(pre_client.identity(), &payload);
        // Explicitly zero request payload buffer before dropping (may contain YAML).
        zeroize::Zeroize::zeroize(&mut payload);

        if let Err(err) = send_response_and_drain(pipe, io_event, stop_event, &response) {
            logging::warn(&format!("Pipe response write failed: {err}"));
        }
    }

    fn send_response_and_drain(
        pipe: HANDLE,
        io_event: HANDLE,
        stop_event: HANDLE,
        resp: &HostResponse,
    ) -> Result<(), String> {
        let json_bytes = encode_response_json(resp);
        let framed = encode_frame(&json_bytes)?;
        let write_deadline = Instant::now() + Duration::from_millis(PIPE_WRITE_TIMEOUT_MS);
        write_all_overlapped(pipe, io_event, stop_event, &framed, write_deadline)?;

        // Wait briefly for the client to finish reading the response and close its pipe handle
        // (`ERROR_BROKEN_PIPE` / 0-byte EOF) so `DisconnectNamedPipe` never discards unread bytes,
        // while staying strictly bounded against slow or wedged clients.
        let drain_deadline = Instant::now() + Duration::from_millis(PIPE_DRAIN_TIMEOUT_MS);
        let mut drain_byte = [0u8; 1];
        let _ = read_once_overlapped(pipe, io_event, stop_event, &mut drain_byte, drain_deadline);
        Ok(())
    }

    pub fn read_exact_overlapped(
        pipe: HANDLE,
        io_event: HANDLE,
        stop_event: HANDLE,
        mut buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), String> {
        while !buf.is_empty() {
            let n = read_once_overlapped(pipe, io_event, stop_event, buf, deadline)?;
            if n == 0 {
                return Err("Unexpected EOF while reading from pipe".to_owned());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn read_once_overlapped(
        pipe: HANDLE,
        io_event: HANDLE,
        stop_event: HANDLE,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, String> {
        if is_signaled(stop_event) {
            return Err("Service stopping".to_owned());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("Pipe read timed out".to_owned());
        };
        let timeout_ms = remaining.as_millis().min(u32::MAX as u128).max(1) as u32;

        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = io_event;

        let chunk_len = buf.len().min(u32::MAX as usize) as u32;
        let mut immediate_read: u32 = 0;

        // SAFETY: `buf` and `ov` stay valid until overlapped completion or cancellation completes.
        let ok = unsafe {
            ReadFile(
                pipe,
                buf.as_mut_ptr(),
                chunk_len,
                &mut immediate_read,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(immediate_read as usize);
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
            return Ok(0);
        }
        if err != ERROR_IO_PENDING {
            return Err(format!("ReadFile failed (win32={err})"));
        }

        let handles = [stop_event, io_event];
        // SAFETY: Valid handles.
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
        if wait == WAIT_OBJECT_0 + 1 {
            let mut transferred: u32 = 0;
            if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } != 0 {
                return Ok(transferred as usize);
            }
            let ov_err = unsafe { GetLastError() };
            if ov_err == ERROR_BROKEN_PIPE || ov_err == ERROR_NO_DATA {
                return Ok(0);
            }
            return Err(format!("ReadFile overlapped completion failed (win32={ov_err})"));
        }

        cancel_and_wait(pipe, &mut ov);
        if wait == WAIT_OBJECT_0 {
            Err("Service stopping".to_owned())
        } else if wait == WAIT_TIMEOUT {
            Err("Pipe read timed out".to_owned())
        } else {
            Err(format!("Pipe read wait failed (result={wait})"))
        }
    }

    pub fn write_all_overlapped(
        pipe: HANDLE,
        io_event: HANDLE,
        stop_event: HANDLE,
        mut buf: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        while !buf.is_empty() {
            if is_signaled(stop_event) {
                return Err("Service stopping".to_owned());
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err("Pipe write timed out".to_owned());
            };
            let timeout_ms = remaining.as_millis().min(u32::MAX as u128).max(1) as u32;

            unsafe {
                let _ = ResetEvent(io_event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = io_event;

            let chunk_len = buf.len().min(u32::MAX as usize) as u32;
            let mut immediate_written: u32 = 0;

            // SAFETY: `buf` and `ov` stay valid until overlapped completion or cancellation completes.
            let ok = unsafe {
                WriteFile(
                    pipe,
                    buf.as_ptr(),
                    chunk_len,
                    &mut immediate_written,
                    &mut ov,
                )
            };
            let written = if ok != 0 {
                immediate_written as usize
            } else {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(format!("WriteFile failed (win32={err})"));
                }
                let handles = [stop_event, io_event];
                let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
                if wait == WAIT_OBJECT_0 + 1 {
                    let mut transferred: u32 = 0;
                    if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } != 0 {
                        transferred as usize
                    } else {
                        let ov_err = unsafe { GetLastError() };
                        return Err(format!(
                            "WriteFile overlapped completion failed (win32={ov_err})"
                        ));
                    }
                } else {
                    cancel_and_wait(pipe, &mut ov);
                    if wait == WAIT_OBJECT_0 {
                        return Err("Service stopping".to_owned());
                    } else if wait == WAIT_TIMEOUT {
                        return Err("Pipe write timed out".to_owned());
                    } else {
                        return Err(format!("Pipe write wait failed (result={wait})"));
                    }
                }
            };

            if written == 0 {
                return Err("Pipe write made zero progress".to_owned());
            }
            buf = &buf[written..];
        }
        Ok(())
    }

    fn cancel_and_wait(pipe: HANDLE, ov: &mut OVERLAPPED) {
        // SAFETY: Always wait for the kernel to finish referencing `ov` and any associated stack
        // buffer before returning from the function!
        unsafe {
            let _ = CancelIoEx(pipe, ov);
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(pipe, ov, &mut transferred, 1);
        }
    }

    /// Run an offline Windows-only ephemeral loopback named pipe check for `--self-test`.
    /// Never touches `\\.\pipe\Dingo.Host.v1`, never modifies networking, and works in both
    /// interactive desktop sessions and non-interactive CI (Session 0).
    pub fn run_ephemeral_pipe_self_test() -> Result<(), String> {
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;

        let pid = unsafe { GetCurrentProcessId() };
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let test_pipe_name = format!(r"\\.\pipe\Dingo.SelfTest.{pid}.{nonce}");
        let wide_name = to_wide_nul(&test_pipe_name);

        let raw_server = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                1_000,
                ptr::null(),
            )
        };
        let server_pipe = OwnedHandle::new(raw_server).map_err(|_| {
            let err = unsafe { GetLastError() };
            format!("Self-test CreateNamedPipeW failed (win32={err})")
        })?;
        let server_io = create_manual_reset_event()?;
        let stop_ev = create_manual_reset_event()?;
        let server_send = SendHandle(server_pipe);
        let io_send = SendHandle(server_io);
        let stop_send = SendHandle(stop_ev);

        let srv_thread = thread::spawn(move || -> Result<(), String> {
            match wait_for_client(server_send.raw(), io_send.raw(), stop_send.raw()) {
                ConnectOutcome::Connected => {}
                ConnectOutcome::Shutdown => return Err("Unexpected shutdown".to_owned()),
                ConnectOutcome::Error(e) => return Err(e),
            }
            let mut client_pid = 0u32;
            if unsafe { GetNamedPipeClientProcessId(server_send.raw(), &mut client_pid) } == 0
                || client_pid != pid
            {
                return Err("Self-test GetNamedPipeClientProcessId mismatch".to_owned());
            }

            let deadline = Instant::now() + Duration::from_secs(3);
            let mut hdr = [0u8; 4];
            read_exact_overlapped(
                server_send.raw(),
                io_send.raw(),
                stop_send.raw(),
                &mut hdr,
                deadline,
            )?;
            let len = decode_frame_len(hdr)?;
            let mut body = vec![0u8; len];
            read_exact_overlapped(
                server_send.raw(),
                io_send.raw(),
                stop_send.raw(),
                &mut body,
                deadline,
            )?;
            let reply = encode_frame(&body)?;
            write_all_overlapped(
                server_send.raw(),
                io_send.raw(),
                stop_send.raw(),
                &reply,
                deadline,
            )?;
            let mut drain = [0u8; 1];
            let _ = read_once_overlapped(
                server_send.raw(),
                io_send.raw(),
                stop_send.raw(),
                &mut drain,
                Instant::now() + Duration::from_secs(1),
            );
            unsafe {
                let _ = DisconnectNamedPipe(server_send.raw());
            }
            Ok(())
        });

        // Give server thread a tiny window to arm ConnectNamedPipe, then connect as client.
        let mut raw_client = INVALID_HANDLE_VALUE;
        for _ in 0..20 {
            raw_client = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if raw_client != INVALID_HANDLE_VALUE && !raw_client.is_null() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let client_pipe = OwnedHandle::new(raw_client).map_err(|_| {
            let err = unsafe { GetLastError() };
            format!("Self-test client CreateFileW failed (win32={err})")
        })?;
        let client_io = create_manual_reset_event()?;
        let client_stop = create_manual_reset_event()?;

        let sample = br#"{"action":"status","diagnostics":false}"#;
        let framed = encode_frame(sample)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        write_all_overlapped(
            client_pipe.raw(),
            client_io.raw(),
            client_stop.raw(),
            &framed,
            deadline,
        )?;
        let mut resp_hdr = [0u8; 4];
        read_exact_overlapped(
            client_pipe.raw(),
            client_io.raw(),
            client_stop.raw(),
            &mut resp_hdr,
            deadline,
        )?;
        let resp_len = decode_frame_len(resp_hdr)?;
        let mut resp_body = vec![0u8; resp_len];
        read_exact_overlapped(
            client_pipe.raw(),
            client_io.raw(),
            client_stop.raw(),
            &mut resp_body,
            deadline,
        )?;
        drop(client_pipe);

        let srv_res = srv_thread
            .join()
            .map_err(|_| "Self-test pipe server thread panicked".to_owned())?;
        srv_res?;

        if resp_body != sample {
            return Err("Self-test pipe echo mismatch".to_owned());
        }
        Ok(())
    }

    // Keep unused import check clean when `c_void` is referenced indirectly.
    const _: *const c_void = ptr::null();
}

#[cfg(windows)]
pub use win::*;
