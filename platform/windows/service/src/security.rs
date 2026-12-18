//! Windows service security enforcement:
//! - Restricted named pipe SDDL (SYSTEM full control, Interactive Users read/write,
//!   explicit deny for Network/Anonymous, Medium integrity mandatory label).
//! - Local caller PID verification against adjacent `Dingo.exe` via native NT device path.
//! - Interactive user session & Medium+ integrity verification on both process and pipe tokens.
//! - File & install directory ownership, non-reparse-point, and protected DACL verification.
//! - Process elevation check for `--repair`.

/// Restricted SDDL applied to `\\.\pipe\Dingo.Host.v1`:
/// - `D:P` — Protected DACL (blocks inheritance).
/// - `(D;;GA;;;NU)` — Explicitly deny Network Logon (`S-1-5-2`).
/// - `(D;;GA;;;AN)` — Explicitly deny Anonymous Logon (`S-1-5-7`).
/// - `(A;;GA;;;SY)` — Allow LocalSystem full control.
/// - `(A;;GRGW;;;IU)` — Allow Interactive Users (`S-1-5-4`) read/write (`CreateFileW` client I/O).
///   Pipe-instance squatting is separately prevented by `FILE_FLAG_FIRST_PIPE_INSTANCE` and
///   pre-allocating all `PIPE_MAX_INSTANCES` handles for the full lifetime of the service.
/// - `S:(ML;;NW;;;ME)` — Mandatory Integrity Label: Medium Integrity No-Write-Up, blocking
///   Low Integrity / AppContainer / Untrusted processes from writing to the pipe.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_SDDL: &str = "D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)";

/// Expected adjacent GUI executable filename installed alongside `DingoService.exe`.
pub const ADJACENT_CLIENT_EXE_NAME: &str = "Dingo.exe";

/// Well-known privileged Windows owner SIDs permitted to own or write `Program Files\Dingo`.
const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
const SID_BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";
const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Well-known `NT AUTHORITY\INTERACTIVE` SID (`S-1-5-4`).
#[cfg_attr(not(windows), allow(dead_code))]
pub const SID_INTERACTIVE: &str = "S-1-5-4";

/// File/directory access bits considered write/modify/take-ownership on protected install paths.
pub const PROTECTED_PATH_WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Returns true iff `sid` is `LocalSystem`, `BUILTIN\Administrators`, or `TrustedInstaller`.
pub fn is_privileged_owner_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case(SID_LOCAL_SYSTEM)
        || sid.eq_ignore_ascii_case(SID_BUILTIN_ADMINISTRATORS)
        || sid.eq_ignore_ascii_case(SID_TRUSTED_INSTALLER)
}

/// Derive `(parent_dir, adjacent_client_path)` from a Windows executable path (`\`-delimited).
pub fn derive_adjacent_client_path(service_exe_path: &str) -> Result<(String, String), String> {
    let trimmed = service_exe_path.trim_end_matches('\0');
    let Some((parent, file_name)) = trimmed.rsplit_once('\\') else {
        return Err("Service executable path has no parent directory".to_owned());
    };
    if parent.is_empty() || file_name.is_empty() {
        return Err("Service executable path is malformed".to_owned());
    }
    Ok((
        parent.to_owned(),
        format!("{parent}\\{ADJACENT_CLIENT_EXE_NAME}"),
    ))
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;

    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
        TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenGroups,
        TokenIntegrityLevel, TokenSessionId, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING, READ_CONTROL,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY,
        SECURITY_MANDATORY_MEDIUM_RID,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetProcessTimes, OpenProcess,
        OpenProcessToken, OpenThreadToken, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
    };

    use super::{
        PIPE_SDDL, PROTECTED_PATH_WRITE_MASK, SID_INTERACTIVE, derive_adjacent_client_path,
        is_privileged_owner_sid,
    };
    use crate::manager::{CallerIdentity, OwnerProcess, ProcessInstanceId};

    pub struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        pub fn new(handle: HANDLE) -> Result<Self, String> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                Err("Invalid Win32 handle".to_owned())
            } else {
                Ok(Self(handle))
            }
        }

        pub fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Handle is uniquely owned by this wrapper.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII wrapper around a Win32 security descriptor allocated by `LocalAlloc`.
    pub struct OwnedSecurityDescriptor {
        sd: PSECURITY_DESCRIPTOR,
    }

    impl OwnedSecurityDescriptor {
        pub fn from_sddl(sddl: &str) -> Result<Self, String> {
            let wide = to_wide_nul(sddl);
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let mut sd_size: u32 = 0;
            // SAFETY: `wide` is NUL-terminated UTF-16; `sd` receives a LocalAlloc pointer on success.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    &mut sd_size,
                )
            };
            if ok == 0 || sd.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!("Failed to build pipe security descriptor (win32={err})"));
            }
            Ok(Self { sd })
        }

        pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd,
                bInheritHandle: 0,
            }
        }
    }

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
                // or `GetSecurityInfo` and must be freed via `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.sd);
                }
            }
        }
    }

    pub fn build_restricted_pipe_sd() -> Result<OwnedSecurityDescriptor, String> {
        OwnedSecurityDescriptor::from_sddl(PIPE_SDDL)
    }

    /// Expected installed sibling `Dingo.exe` location derived from `DingoService.exe`.
    #[derive(Clone)]
    pub struct ExpectedClient {
        pub expected_client_native_wide: Vec<u16>,
        pub expected_client_win32_wide: Vec<u16>,
        pub install_dir_win32_wide: Vec<u16>,
    }

    impl ExpectedClient {
        /// Resolve the current `DingoService.exe` native and Win32 paths and derive
        /// the expected adjacent `Dingo.exe` path in the same directory.
        pub fn from_current_service_exe() -> Result<Self, String> {
            let native_self = query_process_image_native(unsafe { GetCurrentProcess() })?;
            let (_, client_native) = derive_adjacent_client_path(&native_self)?;

            let win32_self = query_current_module_win32()?;
            let (install_dir_win32, client_win32) = derive_adjacent_client_path(&win32_self)?;

            Ok(Self {
                expected_client_native_wide: to_wide_nul(&client_native),
                expected_client_win32_wide: to_wide_nul(&client_win32),
                install_dir_win32_wide: to_wide_nul(&install_dir_win32),
            })
        }
    }

    /// Thread-safe RAII wrapper around a verified Win32 process handle opened with
    /// `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE`.
    ///
    /// Keeping this handle open pins the kernel process object so Windows cannot recycle `pid`
    /// while the session is active, and enables zero-polling exit waits via
    /// `WaitForMultipleObjects` without granting terminate, memory, or write rights.
    pub struct VerifiedProcess {
        handle: OwnedHandle,
        instance: ProcessInstanceId,
    }

    // SAFETY: A Win32 process handle opened with `PROCESS_QUERY_LIMITED_INFORMATION |
    // PROCESS_SYNCHRONIZE` is safe to share across threads for concurrent wait/query calls and
    // is closed exactly once when the final `Arc` clone drops (after all waits return).
    unsafe impl Send for VerifiedProcess {}
    unsafe impl Sync for VerifiedProcess {}

    impl VerifiedProcess {
        fn open_for_pid(pid: u32) -> Result<Self, String> {
            // SAFETY: Minimal query + wait rights only (no terminate/VM/write access).
            let raw_proc =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
            let handle = OwnedHandle::new(raw_proc).map_err(|_| {
                let err = unsafe { GetLastError() };
                format!("Rejected pipe connection: cannot open client process (win32={err})")
            })?;
            let creation_time = query_process_creation_time(handle.raw())?;
            Ok(Self {
                handle,
                instance: ProcessInstanceId { pid, creation_time },
            })
        }

        pub fn raw_handle(&self) -> HANDLE {
            self.handle.raw()
        }

        /// Offline self-test verifying `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION |
        /// PROCESS_SYNCHRONIZE)`, `GetProcessTimes`, and non-blocking `WaitForSingleObject`
        /// against the current process (no child processes or network side effects).
        pub fn verify_current_process_self_test() -> Result<(), String> {
            let pid = unsafe { GetCurrentProcessId() };
            let proc = Self::open_for_pid(pid)?;
            if proc.instance.creation_time == 0 {
                return Err("Self-test GetProcessTimes returned zero creation time".to_owned());
            }
            // SAFETY: `proc` holds a valid handle with `PROCESS_SYNCHRONIZE`.
            let wait = unsafe { WaitForSingleObject(proc.raw_handle(), 0) };
            if wait != WAIT_TIMEOUT || proc.has_exited() {
                return Err(format!(
                    "Self-test current process handle unexpectedly signaled (wait={wait})"
                ));
            }
            Ok(())
        }
    }

    impl OwnerProcess for VerifiedProcess {
        fn instance_id(&self) -> ProcessInstanceId {
            self.instance
        }

        fn has_exited(&self) -> bool {
            // SAFETY: `self.handle` is a valid process handle with `PROCESS_SYNCHRONIZE`.
            unsafe { WaitForSingleObject(self.handle.raw(), 0) == WAIT_OBJECT_0 }
        }

        fn wait_handle(&self) -> Option<HANDLE> {
            Some(self.handle.raw())
        }
    }

    /// Pre-read verification state holding the verified client identity (including its open
    /// `VerifiedProcess` handle) to prevent PID reuse between Stage 1 and Stage 2, and to let
    /// the tunnel manager retain the handle when the caller becomes the active session owner.
    pub struct PreVerifiedClient {
        identity: CallerIdentity,
    }

    impl PreVerifiedClient {
        pub fn identity(&self) -> &CallerIdentity {
            &self.identity
        }
    }

    /// Stage 1 caller authentication (executed immediately after `ConnectNamedPipe`, BEFORE
    /// reading any bytes from the pipe):
    /// 1. Extracts local client PID and rejects 0 / self PID.
    /// 2. Verifies non-zero interactive Windows session ID.
    /// 3. Verifies client image native NT device path equals adjacent `Dingo.exe`.
    /// 4. Verifies install directory & adjacent `Dingo.exe` are not symlinks/reparse points,
    ///    are owned by SYSTEM / Administrators / TrustedInstaller, and grant no write/modify
    ///    rights to non-privileged accounts.
    /// 5. Verifies client process token has matching non-zero session ID, enabled
    ///    `NT AUTHORITY\INTERACTIVE` (`S-1-5-4`), and integrity level >= Medium.
    pub fn verify_client_pre_read(
        pipe: HANDLE,
        expected: &ExpectedClient,
    ) -> Result<PreVerifiedClient, String> {
        let mut client_pid: u32 = 0;
        // SAFETY: `pipe` is a valid connected named pipe handle.
        let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
        if ok == 0 || client_pid == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: unable to verify local client PID (win32={err})"
            ));
        }

        let self_pid = unsafe { GetCurrentProcessId() };
        if client_pid == self_pid {
            return Err("Rejected pipe connection from service own PID".to_owned());
        }

        let mut proc_session_id: u32 = 0;
        // SAFETY: Valid pointer to `proc_session_id`.
        if unsafe { ProcessIdToSessionId(client_pid, &mut proc_session_id) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: unable to determine client session ID (win32={err})"
            ));
        }
        if proc_session_id == 0 {
            return Err(
                "Rejected pipe connection: caller is in non-interactive Session 0".to_owned(),
            );
        }

        // Keep process handle open (with minimal query + synchronize rights) across Stage 2 and
        // for the lifetime of an owned tunnel session so the OS cannot recycle the PID.
        let verified_proc = VerifiedProcess::open_for_pid(client_pid)?;

        // Verify caller executable path matches exact adjacent `Dingo.exe` via NT native device path
        // (immune to per-session DOS drive letter mappings or `subst`).
        let client_native_wide = query_process_image_native_wide(verified_proc.raw_handle())?;
        if !wide_eq_ignore_case(&client_native_wide, &expected.expected_client_native_wide) {
            return Err(
                "Rejected pipe connection: caller executable is not the installed adjacent Dingo.exe"
                    .to_owned(),
            );
        }

        // Verify protected installation directory & adjacent `Dingo.exe` ownership/ACL and reject symlinks.
        verify_protected_install_path(&expected.install_dir_win32_wide, true)?;
        verify_protected_install_path(&expected.expected_client_win32_wide, false)?;

        // Verify caller process token: interactive SID, Medium+ integrity, matching session ID.
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: Valid process handle and output pointer.
        if unsafe { OpenProcessToken(verified_proc.raw_handle(), TOKEN_QUERY, &mut raw_token) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: cannot query client process token (win32={err})"
            ));
        }
        let proc_token = OwnedHandle::new(raw_token)?;
        let token_info = inspect_interactive_token(proc_token.raw())?;
        if token_info.session_id != proc_session_id {
            return Err("Rejected pipe connection: client token session mismatch".to_owned());
        }

        Ok(PreVerifiedClient {
            identity: CallerIdentity {
                pid: client_pid,
                session_id: proc_session_id,
                user_sid: token_info.user_sid,
                process: Some(Arc::new(verified_proc)),
            },
        })
    }

    /// Stage 2 caller authentication (executed immediately after reading the 4-byte frame header,
    /// BEFORE reading the JSON payload body):
    /// Impersonates the named pipe client briefly (`npfs.sys` captures client security context on
    /// first read), extracts the pipe client thread token, immediately reverts via RAII guard,
    /// and verifies the pipe token's user SID, session ID, interactive group, and Medium+ integrity
    /// match Stage 1's process token (blocking anonymous or cross-user duplicated handles).
    pub fn verify_client_impersonation(
        pipe: HANDLE,
        pre: &PreVerifiedClient,
    ) -> Result<(), String> {
        struct RevertGuard;
        impl Drop for RevertGuard {
            fn drop(&mut self) {
                // SAFETY: Reverts thread impersonation back to LocalSystem.
                // If `RevertToSelf` ever failed, continuing execution on an impersonated
                // service thread would be a critical security failure, so abort immediately.
                unsafe {
                    if RevertToSelf() == 0 {
                        std::process::abort();
                    }
                }
            }
        }

        // SAFETY: `pipe` is connected and at least 4 bytes have been read from it.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: client impersonation check failed (win32={err})"
            ));
        }
        let _revert = RevertGuard;

        let mut raw_thread_token: HANDLE = ptr::null_mut();
        // SAFETY: `OpenAsSelf = 1` opens the impersonation token using the service's own security context.
        let ok = unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY,
                1,
                &mut raw_thread_token,
            )
        };
        // Drop impersonation BEFORE inspecting the token so we never hold impersonation longer than needed.
        drop(_revert);

        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: unable to open pipe client token (win32={err})"
            ));
        }
        let pipe_token = OwnedHandle::new(raw_thread_token)?;
        let pipe_info = inspect_interactive_token(pipe_token.raw())?;

        if pipe_info.session_id != pre.identity.session_id {
            return Err(
                "Rejected pipe connection: pipe client session does not match process session"
                    .to_owned(),
            );
        }
        if !pipe_info
            .user_sid
            .eq_ignore_ascii_case(&pre.identity.user_sid)
        {
            return Err(
                "Rejected pipe connection: pipe client user SID does not match process owner"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Check whether the current process is running elevated (Administrator or LocalSystem).
    /// Used to guard the `--repair` CLI command.
    pub fn is_current_process_elevated() -> Result<bool, String> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: Current process pseudo-handle is always valid.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("Failed to open current process token (win32={err})"));
        }
        let token = OwnedHandle::new(raw_token)?;
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        // SAFETY: Buffer matches `TOKEN_ELEVATION`.
        let ok = unsafe {
            GetTokenInformation(
                token.raw(),
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("Failed to query TokenElevation (win32={err})"));
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    struct TokenInspection {
        user_sid: String,
        session_id: u32,
    }

    fn inspect_interactive_token(token: HANDLE) -> Result<TokenInspection, String> {
        // 1. Session ID must be non-zero (interactive user session, never Session 0).
        let mut session_id: u32 = 0;
        let mut ret_len: u32 = 0;
        // SAFETY: `session_id` is a `u32` buffer matching `TokenSessionId`.
        if unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                (&mut session_id as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: failed to query TokenSessionId (win32={err})"
            ));
        }
        if session_id == 0 {
            return Err(
                "Rejected pipe connection: client token belongs to non-interactive Session 0"
                    .to_owned(),
            );
        }

        // 2. TokenUser SID.
        let user_buf = query_token_info_bytes(token, TokenUser)?;
        if user_buf.len() < std::mem::size_of::<TOKEN_USER>() {
            return Err("Rejected pipe connection: truncated TokenUser buffer".to_owned());
        }
        // SAFETY: `user_buf` was populated by `GetTokenInformation(TokenUser)`.
        let token_user = unsafe { &*(user_buf.as_ptr().cast::<TOKEN_USER>()) };
        let user_sid = sid_to_string(token_user.User.Sid)?;

        // 3. TokenGroups must contain an enabled, non-deny-only `NT AUTHORITY\INTERACTIVE` (`S-1-5-4`).
        let groups_buf = query_token_info_bytes(token, TokenGroups)?;
        if groups_buf.len() < std::mem::size_of::<TOKEN_GROUPS>() {
            return Err("Rejected pipe connection: truncated TokenGroups buffer".to_owned());
        }
        // SAFETY: `groups_buf` was populated by `GetTokenInformation(TokenGroups)`.
        let groups_hdr = unsafe { &*(groups_buf.as_ptr().cast::<TOKEN_GROUPS>()) };
        let group_count = groups_hdr.GroupCount as usize;
        let groups_ptr = groups_hdr.Groups.as_ptr();
        let mut has_interactive = false;
        for idx in 0..group_count {
            // SAFETY: `idx < GroupCount` lies within the variable-length `TOKEN_GROUPS` buffer.
            let entry = unsafe { &*groups_ptr.add(idx) };
            let enabled = (entry.Attributes & (SE_GROUP_ENABLED as u32)) != 0;
            let deny_only = (entry.Attributes & (SE_GROUP_USE_FOR_DENY_ONLY as u32)) != 0;
            if enabled
                && !deny_only
                && let Ok(sid_str) = sid_to_string(entry.Sid)
                && sid_str.eq_ignore_ascii_case(SID_INTERACTIVE)
            {
                has_interactive = true;
                break;
            }
        }
        if !has_interactive {
            return Err(
                "Rejected pipe connection: caller token is not an interactive user session"
                    .to_owned(),
            );
        }

        // 4. TokenIntegrityLevel must be >= Medium (`0x2000`), blocking Low/AppContainer/Untrusted.
        let il_buf = query_token_info_bytes(token, TokenIntegrityLevel)?;
        if il_buf.len() < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
            return Err(
                "Rejected pipe connection: truncated TokenIntegrityLevel buffer".to_owned(),
            );
        }
        // SAFETY: `il_buf` was populated by `GetTokenInformation(TokenIntegrityLevel)`.
        let label = unsafe { &*(il_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
        let il_rid = sid_last_sub_authority(label.Label.Sid)?;
        if il_rid < (SECURITY_MANDATORY_MEDIUM_RID as u32) {
            return Err(
                "Rejected pipe connection: caller integrity level is below Medium".to_owned(),
            );
        }

        Ok(TokenInspection {
            user_sid,
            session_id,
        })
    }

    fn verify_protected_install_path(path_wide: &[u16], is_dir: bool) -> Result<(), String> {
        let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
        if is_dir {
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        }
        // SAFETY: `path_wide` is NUL-terminated UTF-16; opens metadata-only handle without following reparse points.
        let raw_handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        let handle = OwnedHandle::new(raw_handle).map_err(|_| {
            let err = unsafe { GetLastError() };
            format!("Rejected pipe connection: adjacent installation path missing or inaccessible (win32={err})")
        })?;

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: Valid open file/directory handle.
        if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: unable to inspect installation path attributes (win32={err})"
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(
                "Rejected pipe connection: installation path is a symlink or reparse point"
                    .to_owned(),
            );
        }

        let mut owner_sid: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `GetSecurityInfo` populates `sd` (freed via `OwnedSecurityDescriptor`) along with
        // interior pointers `owner_sid` and `dacl`.
        let status = unsafe {
            GetSecurityInfo(
                handle.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(format!(
                "Rejected pipe connection: failed to query installation security info (win32={status})"
            ));
        }
        let _sd_guard = OwnedSecurityDescriptor { sd };

        let owner_str = sid_to_string(owner_sid)?;
        if !is_privileged_owner_sid(&owner_str) {
            return Err(
                "Rejected pipe connection: adjacent Dingo installation is not owned by SYSTEM, Administrators, or TrustedInstaller"
                    .to_owned(),
            );
        }

        // NULL DACL grants Everyone full control: reject immediately.
        if dacl.is_null() {
            return Err(
                "Rejected pipe connection: installation path has an unprotected NULL DACL"
                    .to_owned(),
            );
        }

        let mut acl_size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `dacl` is a valid non-null ACL inside `_sd_guard`.
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: failed to read installation DACL size (win32={err})"
            ));
        }

        for idx in 0..acl_size.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `idx < AceCount` on valid `dacl`.
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(
                    "Rejected pipe connection: failed to inspect installation DACL entry"
                        .to_owned(),
                );
            }
            // SAFETY: Every ACE begins with `ACE_HEADER`.
            let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
            if ((header.AceFlags as u32) & INHERIT_ONLY_ACE) != 0 {
                continue;
            }
            if (header.AceType as u32) == ACCESS_ALLOWED_ACE_TYPE {
                // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` guarantees `ACCESS_ALLOWED_ACE` layout.
                let allow = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                if (allow.Mask & PROTECTED_PATH_WRITE_MASK) != 0 {
                    let ace_sid = (&raw const allow.SidStart) as PSID;
                    let sid_str = sid_to_string(ace_sid)?;
                    if !is_privileged_owner_sid(&sid_str) {
                        return Err(
                            "Rejected pipe connection: adjacent Dingo installation is writable by a non-privileged account"
                                .to_owned(),
                        );
                    }
                }
            }
        }

        Ok(())
    }

    fn query_token_info_bytes(token: HANDLE, class: i32) -> Result<Vec<u8>, String> {
        let mut needed: u32 = 0;
        // SAFETY: Size probe call with null buffer.
        unsafe {
            let _ = GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Failed to query token information length (win32={err})"
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` has length `needed`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                class,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("Failed to query token information (win32={err})"));
        }
        buf.truncate(needed as usize);
        Ok(buf)
    }

    fn sid_to_string(sid: PSID) -> Result<String, String> {
        if sid.is_null() {
            return Err("Encountered null SID".to_owned());
        }
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` is a valid Win32 SID; `wide_ptr` is freed via `LocalFree` below.
        if unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!("Failed to format Windows SID (win32={err})"));
        }
        let result = unsafe {
            let mut len = 0usize;
            while *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            let s = String::from_utf16_lossy(slice);
            let _ = LocalFree(wide_ptr.cast::<c_void>());
            s
        };
        Ok(result)
    }

    fn sid_last_sub_authority(sid: PSID) -> Result<u32, String> {
        if sid.is_null() {
            return Err("Integrity label SID is null".to_owned());
        }
        // SAFETY: `sid` is a valid SID from `TokenIntegrityLevel`.
        unsafe {
            let count_ptr = GetSidSubAuthorityCount(sid);
            if count_ptr.is_null() || *count_ptr == 0 {
                return Err("Integrity label SID has no sub-authorities".to_owned());
            }
            let last_idx = (*count_ptr - 1) as u32;
            let rid_ptr = GetSidSubAuthority(sid, last_idx);
            if rid_ptr.is_null() {
                return Err("Failed to read integrity RID".to_owned());
            }
            Ok(*rid_ptr)
        }
    }

    fn query_process_creation_time(proc_handle: HANDLE) -> Result<u64, String> {
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut user = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: `proc_handle` is a valid process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe { GetProcessTimes(proc_handle, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Rejected pipe connection: cannot query client process creation time (win32={err})"
            ));
        }
        Ok(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
    }

    pub fn query_process_image_native(proc_handle: HANDLE) -> Result<String, String> {
        let wide = query_process_image_native_wide(proc_handle)?;
        let trimmed = wide.strip_suffix(&[0]).unwrap_or(&wide);
        Ok(String::from_utf16_lossy(trimmed))
    }

    fn query_process_image_native_wide(proc_handle: HANDLE) -> Result<Vec<u16>, String> {
        let mut cap = 512usize;
        loop {
            let mut buf = vec![0u16; cap];
            let mut size = cap as u32;
            // SAFETY: `buf` has capacity `size` UTF-16 code units.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    proc_handle,
                    PROCESS_NAME_NATIVE,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            };
            if ok != 0 {
                buf.truncate(size as usize);
                buf.push(0);
                return Ok(buf);
            }
            let err = unsafe { GetLastError() };
            // ERROR_INSUFFICIENT_BUFFER = 122
            if err == 122 && cap < 32_768 {
                cap *= 2;
                continue;
            }
            return Err(format!(
                "Failed to query native process image path (win32={err})"
            ));
        }
    }

    fn query_current_module_win32() -> Result<String, String> {
        let mut cap = 512usize;
        loop {
            let mut buf = vec![0u16; cap];
            // SAFETY: `buf` has capacity `cap` UTF-16 code units.
            let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), cap as u32) };
            if len == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "Failed to query service executable path (win32={err})"
                ));
            }
            if (len as usize) < cap - 1 {
                return Ok(String::from_utf16_lossy(&buf[..len as usize]));
            }
            if cap >= 32_768 {
                return Err("Service executable path exceeds 32768 characters".to_owned());
            }
            cap *= 2;
        }
    }

    fn wide_eq_ignore_case(a_nul: &[u16], b_nul: &[u16]) -> bool {
        let a = a_nul.strip_suffix(&[0]).unwrap_or(a_nul);
        let b = b_nul.strip_suffix(&[0]).unwrap_or(b_nul);
        if a.len() != b.len() {
            return false;
        }
        // SAFETY: Both slices have valid pointers and explicit lengths.
        unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) == CSTR_EQUAL }
    }

    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
pub use win::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_client_path_derivation_works_for_win32_and_native_paths() {
        let (dir, client) =
            derive_adjacent_client_path(r"C:\Program Files\Dingo\DingoService.exe").unwrap();
        assert_eq!(dir, r"C:\Program Files\Dingo");
        assert_eq!(client, r"C:\Program Files\Dingo\Dingo.exe");

        let (native_dir, native_client) = derive_adjacent_client_path(
            r"\Device\HarddiskVolume3\Program Files\Dingo\DingoService.exe",
        )
        .unwrap();
        assert_eq!(native_dir, r"\Device\HarddiskVolume3\Program Files\Dingo");
        assert_eq!(
            native_client,
            r"\Device\HarddiskVolume3\Program Files\Dingo\Dingo.exe"
        );

        assert!(derive_adjacent_client_path("DingoService.exe").is_err());
    }

    #[test]
    fn privileged_owner_and_write_mask_invariants_hold() {
        assert!(is_privileged_owner_sid("S-1-5-18"));
        assert!(is_privileged_owner_sid("S-1-5-32-544"));
        assert!(is_privileged_owner_sid(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        ));
        assert!(!is_privileged_owner_sid("S-1-5-32-545")); // BUILTIN\Users
        assert!(!is_privileged_owner_sid("S-1-5-11")); // Authenticated Users
        assert!(!is_privileged_owner_sid("S-1-1-0")); // Everyone
        assert!(!is_privileged_owner_sid("S-1-5-21-1234-5678-9012-1001"));

        // Standard Program Files Read & Execute mask (0x001200A9) has zero overlap with write mask.
        const READ_AND_EXECUTE: u32 = 0x0012_00A9;
        assert_eq!(READ_AND_EXECUTE & PROTECTED_PATH_WRITE_MASK, 0);
        // Any write/modify/delete/take-ownership bit is caught.
        assert_ne!(0x0000_0002 & PROTECTED_PATH_WRITE_MASK, 0); // FILE_WRITE_DATA
        assert_ne!(0x0001_0000 & PROTECTED_PATH_WRITE_MASK, 0); // DELETE
        assert_ne!(0x0004_0000 & PROTECTED_PATH_WRITE_MASK, 0); // WRITE_DAC
    }
}
