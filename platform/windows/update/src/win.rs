//! Windows-native security checks, protected directory management, and installer launch.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, CreateDirectoryW, CreateFileW, DeleteFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CreateProcessW, GetCurrentProcess, GetCurrentProcessId,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL};
use windows_sys::core::GUID;

use crate::shared_update::{
    MAX_CONFIG_BYTES, STAGED_MANIFEST_NAME, STAGED_PACKAGE_NAME, STAGED_SIGNATURE_NAME, read_bounded,
};
use crate::workflow::{
    UpdateEnv, WORK_DIR_PREFIX, build_inno_command_line, is_expected_install_dir,
    strip_win_drive_verbatim,
};

/// Protected DACL allowing full control ONLY to `NT AUTHORITY\SYSTEM` and
/// `BUILTIN\Administrators`, blocking inherited ACEs from `ProgramData`.
const PROTECTED_ADMIN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const HELPER_EXE_NAME: &str = "DingoUpdate.exe";
const GUI_EXE_NAME: &str = "Dingo.exe";
const CONFIG_REL_COMPONENTS: &[&str] = &["nsh", "assets", "nsh-updater.json"];
const STAGING_DIR_COMPONENTS: &[&str] = &["Dingo", "updates"];
const INSTALL_LOCK_NAME: &str = "install.lock";
const LAST_ERROR_LOG_NAME: &str = "last-error.log";
const MAX_ERROR_LOG_BYTES: usize = 4096;

pub struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct LocalSd(PSECURITY_DESCRIPTOR);

impl LocalSd {
    fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = to_wide_str(sddl)?;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc buffer freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(format!(
                "Failed to build security descriptor (Win32 error {}).",
                last_err()
            ));
        }
        Ok(Self(sd))
    }

    fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    fn dacl(&self) -> Result<*mut ACL, String> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `self.0` is a valid security descriptor.
        let ok =
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 {
            return Err(format!(
                "Failed to read security descriptor DACL (Win32 error {}).",
                last_err()
            ));
        }
        Ok(dacl)
    }
}

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // or `GetSecurityInfo` and must be freed via `LocalFree`.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// Restrict implicit DLL loading to System32 (defense in depth against DLL hijacking).
pub fn harden_process_dll_search() {
    // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` is a documented flag for `SetDefaultDllDirectories`.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

/// Ensure this process is running in an interactive session (not Session 0) as an elevated
/// member of `BUILTIN\Administrators`, and NOT as `SYSTEM`, `LOCAL SERVICE`, or `NETWORK SERVICE`.
pub fn verify_elevated_interactive_admin() -> Result<(), String> {
    let mut session_id: u32 = 0;
    // SAFETY: `GetCurrentProcessId` always succeeds; `session_id` is a valid out pointer.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    if ok == 0 {
        return Err(format!(
            "Failed to inspect caller session (Win32 error {}).",
            last_err()
        ));
    }
    if session_id == 0 {
        return Err(
            "DingoUpdate.exe requires an interactive user-approved elevated session.".to_owned(),
        );
    }

    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_token` is closed by `OwnedHandle`.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 || raw_token.is_null() {
        return Err(format!(
            "Failed to open process token (Win32 error {}).",
            last_err()
        ));
    }
    let token = OwnedHandle(raw_token);

    // Reject non-interactive service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE).
    let user_buf = query_token_info(&token, TokenUser)?;
    if user_buf.len() < size_of::<TOKEN_USER>() {
        return Err("TokenUser buffer was unexpectedly small.".to_owned());
    }
    // SAFETY: `user_buf` holds the `TOKEN_USER` returned by `GetTokenInformation`.
    let user_sid = unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    if user_sid.is_null() {
        return Err("Process token is missing a user SID.".to_owned());
    }
    // SAFETY: `user_sid` points into `user_buf` for the duration of this check.
    let is_service_account = unsafe {
        IsWellKnownSid(user_sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(user_sid, WinLocalServiceSid) != 0
            || IsWellKnownSid(user_sid, WinNetworkServiceSid) != 0
    };
    if is_service_account {
        return Err("DingoUpdate.exe must not run as a Windows service account.".to_owned());
    }

    // Require an elevated token (reject limited/unelevated tokens).
    let elev_buf = query_token_info(&token, TokenElevation)?;
    if elev_buf.len() < size_of::<TOKEN_ELEVATION>() {
        return Err("TokenElevation buffer was unexpectedly small.".to_owned());
    }
    // SAFETY: `elev_buf` holds `TOKEN_ELEVATION`.
    let elevation = unsafe { *(elev_buf.as_ptr() as *const TOKEN_ELEVATION) };
    if elevation.TokenIsElevated == 0 {
        return Err("Elevated administrator privileges are required to install updates.".to_owned());
    }

    // Require enabled membership in BUILTIN\Administrators.
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_len = sid_buf.len() as u32;
    // SAFETY: `sid_buf` is sized to `SECURITY_MAX_SID_SIZE`.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut sid_len,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Failed to construct Administrators SID (Win32 error {}).",
            last_err()
        ));
    }
    let mut is_member: i32 = 0;
    // SAFETY: passing null token checks the calling thread's effective impersonation/process token.
    let ok = unsafe {
        CheckTokenMembership(
            ptr::null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut is_member,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Failed to verify Administrators membership (Win32 error {}).",
            last_err()
        ));
    }
    if is_member == 0 {
        return Err("Elevated administrator membership is required to install updates.".to_owned());
    }

    Ok(())
}

/// Resolve and verify `<ProgramFiles>\Dingo` from `current_exe()`.
///
/// Rejects reparse points, UNC/device paths, non-admin ownership, unexpected executable names,
/// and missing/tampered sibling `Dingo.exe`.
pub fn resolve_protected_install_dir() -> Result<PathBuf, String> {
    let raw_exe = std::env::current_exe()
        .map_err(|e| format!("Failed to resolve current executable path: {e}"))?;
    let exe_name = raw_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Current executable path has an invalid filename.".to_owned())?;
    if !exe_name.eq_ignore_ascii_case(HELPER_EXE_NAME) {
        return Err(format!(
            "Refusing to run from unexpected executable name (expected {HELPER_EXE_NAME})."
        ));
    }
    verify_admin_regular_file(&raw_exe)?;

    let raw_dir = raw_exe
        .parent()
        .ok_or_else(|| "Current executable has no parent directory.".to_owned())?;
    verify_admin_dir(raw_dir)?;

    let canon_dir = fs::canonicalize(raw_dir)
        .map_err(|e| format!("Failed to canonicalize install directory: {e}"))?;
    let canon_dir_str = canon_dir
        .to_str()
        .ok_or_else(|| "Install directory contains non-UTF-8 characters.".to_owned())?;
    let norm_dir = strip_win_drive_verbatim(canon_dir_str)?;

    let program_files = known_folder(&FOLDERID_ProgramFiles, "Program Files")?;
    let canon_pf = fs::canonicalize(&program_files)
        .map_err(|e| format!("Failed to canonicalize Program Files directory: {e}"))?;
    let canon_pf_str = canon_pf
        .to_str()
        .ok_or_else(|| "Program Files directory contains non-UTF-8 characters.".to_owned())?;
    let norm_pf = strip_win_drive_verbatim(canon_pf_str)?;

    if !is_expected_install_dir(&norm_pf, &norm_dir) {
        return Err(
            "DingoUpdate.exe may only run from the protected Program Files\\Dingo directory."
                .to_owned(),
        );
    }

    // Verify Program Files itself and the canonical install dir are not reparse points.
    verify_non_reparse_dir(&PathBuf::from(&norm_pf))?;
    let install_dir = PathBuf::from(&norm_dir);
    verify_admin_dir(&install_dir)?;

    // Confirm sibling Dingo.exe is present, non-reparse, regular, and admin-owned.
    let gui_exe = install_dir.join(GUI_EXE_NAME);
    verify_admin_regular_file(&gui_exe)?;

    Ok(install_dir)
}

/// Read `nsh\assets\nsh-updater.json` from the verified `install_dir` without following reparse
/// points on any path component, requiring `SYSTEM` or `Administrators` ownership on each.
pub fn read_protected_config(install_dir: &Path) -> Result<Vec<u8>, String> {
    let mut cursor = install_dir.to_path_buf();
    for (idx, part) in CONFIG_REL_COMPONENTS.iter().enumerate() {
        cursor.push(part);
        let is_last = idx + 1 == CONFIG_REL_COMPONENTS.len();
        if !is_last {
            verify_admin_dir(&cursor)?;
        } else {
            let handle = open_verified_file(&cursor, true)?;
            let info = file_info(&handle)?;
            let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
            if size > MAX_CONFIG_BYTES {
                return Err("Update configuration exceeds maximum allowed size.".to_owned());
            }
            let mut file = handle_into_file(handle);
            let mut bytes = Vec::with_capacity(size as usize);
            read_bounded(&mut file, MAX_CONFIG_BYTES, |chunk| {
                bytes.extend_from_slice(chunk);
                Ok(())
            })?;
            return Ok(bytes);
        }
    }
    Err("Update configuration path is invalid.".to_owned())
}

pub struct WindowsUpdateEnv;

impl UpdateEnv for WindowsUpdateEnv {
    type Lock = OwnedHandle;

    fn prepare_updates_dir(&self) -> Result<PathBuf, String> {
        let program_data = known_folder(&FOLDERID_ProgramData, "ProgramData")?;
        let canon_pd = fs::canonicalize(&program_data)
            .map_err(|e| format!("Failed to canonicalize ProgramData: {e}"))?;
        let canon_pd_str = canon_pd
            .to_str()
            .ok_or_else(|| "ProgramData contains non-UTF-8 characters.".to_owned())?;
        let norm_pd = PathBuf::from(strip_win_drive_verbatim(canon_pd_str)?);
        verify_non_reparse_dir(&norm_pd)?;

        // Match `platform/windows/recovery`: preserve existing `Dingo` ACL if already admin-owned,
        // create with protected admin-only DACL if absent, and always refuse user-owned/reparse dirs.
        let base_dir = norm_pd.join("Dingo");
        ensure_protected_dir(&base_dir, false)?;

        let updates_dir = base_dir.join("updates");
        ensure_protected_dir(&updates_dir, true)?;
        Ok(updates_dir)
    }

    fn acquire_lock(&self, updates_dir: &Path) -> Result<Self::Lock, String> {
        let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
        let sa = sd.as_security_attributes();
        let lock_path = updates_dir.join(INSTALL_LOCK_NAME);
        let wide = path_to_wide(&lock_path)?;

        // SAFETY: `wide` is NUL-terminated; `sa` is valid for the duration of `CreateFileW`.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                0, // exclusive cross-process lock
                &sa,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let err = last_err();
            if err == ERROR_SHARING_VIOLATION {
                return Err("Another update installation is already in progress.".to_owned());
            }
            return Err(format!("Failed to acquire update lock (Win32 error {err})."));
        }
        let handle = OwnedHandle(raw);
        let info = file_info(&handle)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err("Update lock path is invalid.".to_owned());
        }
        verify_admin_owner(&handle, &lock_path)?;
        Ok(handle)
    }

    fn create_work_dir(&self, updates_dir: &Path) -> Result<PathBuf, String> {
        let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
        let sa = sd.as_security_attributes();
        let work_dir = updates_dir.join(format!("{WORK_DIR_PREFIX}{}", Uuid::new_v4()));
        let wide = path_to_wide(&work_dir)?;

        // SAFETY: `wide` is NUL-terminated; `sa` is valid.
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        if ok == 0 {
            let err = last_err();
            if err == ERROR_ALREADY_EXISTS {
                return Err("Update staging directory already exists.".to_owned());
            }
            return Err(format!(
                "Failed to create protected staging directory (Win32 error {err})."
            ));
        }

        // Open by handle with FILE_FLAG_OPEN_REPARSE_POINT to verify no link swap occurred.
        let handle = open_handle(
            &wide,
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .map_err(|e| format!("Failed to verify protected staging directory: {e}"))?;
        let info = file_info(&handle)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err("Protected staging directory is invalid.".to_owned());
        }
        verify_admin_owner(&handle, &work_dir)?;
        let dacl = sd.dacl()?;
        // SAFETY: `handle` is open with `WRITE_DAC`; `dacl` lives inside `sd`.
        let rc = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "Failed to lock down staging directory ACL (Win32 error {rc})."
            ));
        }
        Ok(work_dir)
    }

    fn open_staged_file(&self, name: &str, max_bytes: u64) -> Result<Option<Box<dyn Read>>, String> {
        // Only the three fixed names of a staged update: the helper never opens a caller-chosen file.
        if ![STAGED_MANIFEST_NAME, STAGED_SIGNATURE_NAME, STAGED_PACKAGE_NAME].contains(&name) {
            return Err("Refusing to open an unexpected staged update file.".to_owned());
        }
        // Resolve the elevated caller's own LocalAppData via known-folder API (not env vars).
        // When a standard user approves UAC with a separate admin account, this points to the
        // admin profile where nothing is staged, safely returning Ok(None): the update is then
        // reported as not downloaded, and nothing is fetched to make up for it.
        let Ok(local_app_data) = known_folder(&FOLDERID_LocalAppData, "LocalAppData") else {
            return Ok(None);
        };
        let mut cursor = local_app_data;
        if verify_non_reparse_dir(&cursor).is_err() {
            return Ok(None);
        }
        for part in STAGING_DIR_COMPONENTS {
            cursor.push(part);
            if verify_non_reparse_dir(&cursor).is_err() {
                return Ok(None);
            }
        }
        cursor.push(name);
        let wide = match path_to_wide(&cursor) {
            Ok(w) => w,
            Err(_) => return Ok(None),
        };
        // SAFETY: `wide` is NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following links.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Ok(None);
        }
        let handle = OwnedHandle(raw);
        let Ok(info) = file_info(&handle) else {
            return Ok(None);
        };
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Ok(None);
        }
        // Reject hardlinked files from the untrusted user staging directory.
        if info.nNumberOfLinks != 1 {
            return Ok(None);
        }
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if size == 0 || size > max_bytes {
            return Ok(None);
        }
        Ok(Some(Box::new(handle_into_file(handle))))
    }

    fn verify_extracted_installer(
        &self,
        work_dir: &Path,
        installer_path: &Path,
    ) -> Result<(), String> {
        if installer_path.parent() != Some(work_dir) {
            return Err("Extracted installer path is outside the staging directory.".to_owned());
        }
        let handle = open_verified_file(installer_path, true)?;
        let info = file_info(&handle)?;
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if size == 0 {
            return Err("Extracted installer is empty.".to_owned());
        }
        Ok(())
    }

    fn launch_installer(&self, work_dir: &Path, installer_path: &Path) -> Result<(), String> {
        let app_wide = path_to_wide(installer_path)?;
        let cmd_str = build_inno_command_line(installer_path)?;
        let mut cmd_wide = to_wide_str(&cmd_str)?;
        let dir_wide = path_to_wide(work_dir)?;

        // SAFETY: zero-initializing plain Win32 C structs.
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL as u16;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // SAFETY: explicit `lpApplicationName` (no search-path ambiguity), mutable NUL-terminated
        // `lpCommandLine`, no inherited handles, working directory inside our protected `work_dir`.
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0, // bInheritHandles = FALSE
                CREATE_NEW_PROCESS_GROUP,
                ptr::null(),
                dir_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(format!(
                "Failed to launch installer (Win32 error {}).",
                last_err()
            ));
        }

        // Close handles immediately without waiting so DingoUpdate.exe can exit and Inno Setup
        // can replace Dingo.exe, DingoService.exe, and DingoUpdate.exe in Program Files\Dingo.
        if !pi.hThread.is_null() {
            // SAFETY: valid handle returned by `CreateProcessW`.
            unsafe { CloseHandle(pi.hThread) };
        }
        if !pi.hProcess.is_null() {
            // SAFETY: valid handle returned by `CreateProcessW`.
            unsafe { CloseHandle(pi.hProcess) };
        }
        Ok(())
    }

    fn schedule_cleanup(&self, work_dir: &Path, installer_path: &Path) {
        // Queue the extracted executable first, then its containing work directory, so Windows
        // removes any leftover staging directory on the next reboot if not already swept.
        // Because `work_dir` sits inside the protected admin-only `updates` directory, standard
        // users cannot substitute a symlink or junction at these paths before reboot.
        for path in [installer_path, work_dir] {
            if let Ok(wide) = path_to_wide(path) {
                // SAFETY: `wide` is NUL-terminated; null destination requests deletion on reboot.
                unsafe {
                    let _ = MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }
        }
    }
}

/// Best-effort write a bounded error message into `%ProgramData%\Dingo\updates\last-error.log`
/// only when the directory already exists and is verified non-reparse and admin-owned.
pub fn record_last_error(message: &str) {
    let Ok(program_data) = known_folder(&FOLDERID_ProgramData, "ProgramData") else {
        return;
    };
    let updates_dir = program_data.join("Dingo").join("updates");
    if verify_admin_dir(&updates_dir).is_err() {
        return;
    }
    let log_path = updates_dir.join(LAST_ERROR_LOG_NAME);
    let Ok(wide) = path_to_wide(&log_path) else {
        return;
    };
    // Remove any existing entry first without following reparse points.
    if let Ok(meta) = fs::symlink_metadata(&log_path) {
        if crate::workflow::is_symlink_or_reparse(&meta) || meta.is_dir() {
            // SAFETY: `wide` is NUL-terminated.
            unsafe {
                let _ = DeleteFileW(wide.as_ptr());
            }
            return;
        }
    }
    let Ok(sd) = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL) else {
        return;
    };
    let sa = sd.as_security_attributes();
    // SAFETY: `wide` is NUL-terminated; `sa` is valid.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            &sa,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return;
    }
    let mut file = handle_into_file(OwnedHandle(raw));
    let mut bytes = message.as_bytes();
    if bytes.len() > MAX_ERROR_LOG_BYTES {
        bytes = &bytes[..MAX_ERROR_LOG_BYTES];
    }
    let _ = file.write_all(bytes);
    let _ = file.write_all(b"\r\n");
}

/// Show a concise modal error dialog for an interactive user-approved update failure.
pub fn show_error_dialog(message: &str) {
    let Ok(text) = to_wide_str(message) else {
        return;
    };
    let Ok(title) = to_wide_str("Dingo Update") else {
        return;
    };
    // SAFETY: `text` and `title` are NUL-terminated UTF-16 strings.
    unsafe {
        MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn known_folder(id: &GUID, label: &str) -> Result<PathBuf, String> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `id` is a valid known-folder GUID; `raw` is freed via `CoTaskMemFree`.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return Err(format!(
            "Failed to resolve {label} folder (HRESULT 0x{:08x}).",
            hr as u32
        ));
    }
    // SAFETY: `raw` is non-null and NUL-terminated per `SHGetKnownFolderPath`.
    let path = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let os = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw as *const c_void);
        PathBuf::from(os)
    };
    Ok(path)
}

fn ensure_protected_dir(path: &Path, enforce_dacl: bool) -> Result<(), String> {
    let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
    let sa = sd.as_security_attributes();
    let wide = path_to_wide(path)?;

    // SAFETY: `wide` is NUL-terminated; `sa` is valid.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created == 0 {
        let err = last_err();
        if err != ERROR_ALREADY_EXISTS {
            return Err(format!(
                "Failed to create protected directory {} (Win32 error {err}).",
                path.display()
            ));
        }
    }

    let access = if enforce_dacl {
        FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC
    } else {
        FILE_READ_ATTRIBUTES | READ_CONTROL
    };
    let handle = open_handle(
        &wide,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|e| format!("Failed to open directory {}: {e}", path.display()))?;

    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing to use reparse point directory: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("Expected directory: {}", path.display()));
    }
    verify_admin_owner(&handle, path)?;

    if enforce_dacl {
        let dacl = sd.dacl()?;
        // SAFETY: `handle` is open with `WRITE_DAC`; `dacl` is valid while `sd` is alive.
        let rc = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "Failed to enforce ACL on {} (Win32 error {rc}).",
                path.display()
            ));
        }
    }
    Ok(())
}

fn verify_non_reparse_dir(path: &Path) -> Result<(), String> {
    let wide = path_to_wide(path)?;
    let handle = open_handle(
        &wide,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|e| format!("Failed to inspect directory {}: {e}", path.display()))?;
    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing to use reparse point directory: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("Expected directory: {}", path.display()));
    }
    Ok(())
}

fn verify_admin_dir(path: &Path) -> Result<(), String> {
    let wide = path_to_wide(path)?;
    let handle = open_handle(
        &wide,
        FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|e| format!("Failed to inspect directory {}: {e}", path.display()))?;
    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing to use reparse point directory: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("Expected directory: {}", path.display()));
    }
    verify_admin_owner(&handle, path)
}

fn verify_admin_regular_file(path: &Path) -> Result<(), String> {
    let _ = open_verified_file(path, true)?;
    Ok(())
}

fn open_verified_file(path: &Path, require_admin_owner: bool) -> Result<OwnedHandle, String> {
    let wide = path_to_wide(path)?;
    let access = if require_admin_owner {
        GENERIC_READ | READ_CONTROL
    } else {
        GENERIC_READ
    };
    let handle = open_handle(
        &wide,
        access,
        FILE_SHARE_READ,
        ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing to trust reparse point file: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!("Expected regular file: {}", path.display()));
    }
    if require_admin_owner {
        verify_admin_owner(&handle, path)?;
    }
    Ok(handle)
}

fn verify_admin_owner(handle: &OwnedHandle, path: &Path) -> Result<(), String> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle.0` is open with `READ_CONTROL`; `sd` is freed by `LocalSd`.
    let rc = unsafe {
        GetSecurityInfo(
            handle.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "Failed to read owner of {} (Win32 error {rc}).",
            path.display()
        ));
    }
    let _guard = LocalSd(sd);
    if owner.is_null() {
        return Err(format!("Missing owner SID on {}.", path.display()));
    }
    // SAFETY: `owner` points into `sd` held alive by `_guard`.
    let is_system = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) != 0 };
    let is_admin = unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 };
    if !is_system && !is_admin {
        return Err(format!(
            "Refusing to trust path not owned by SYSTEM or Administrators: {}",
            path.display()
        ));
    }
    Ok(())
}

fn query_token_info(token: &OwnedHandle, class: i32) -> Result<Vec<u8>, String> {
    let mut needed: u32 = 0;
    // SAFETY: querying required buffer size first.
    let ok = unsafe { GetTokenInformation(token.0, class, ptr::null_mut(), 0, &mut needed) };
    if ok == 0 {
        let err = last_err();
        if err != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!(
                "GetTokenInformation({class}) failed (Win32 error {err})."
            ));
        }
    }
    if needed == 0 || needed > 64 * 1024 {
        return Err(format!(
            "GetTokenInformation({class}) returned unexpected size {needed}."
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has `needed` writable bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            class,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation({class}) failed (Win32 error {}).",
            last_err()
        ));
    }
    buf.truncate(needed as usize);
    Ok(buf)
}

fn open_handle(
    wide: &[u16],
    access: u32,
    share: u32,
    sa: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
) -> Result<OwnedHandle, String> {
    // SAFETY: `wide` is NUL-terminated; `sa` is either null or valid.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            sa,
            disposition,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = last_err();
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Err("not found".to_owned());
        }
        return Err(format!("Win32 error {err}"));
    }
    Ok(OwnedHandle(raw))
}

fn file_info(handle: &OwnedHandle) -> Result<BY_HANDLE_FILE_INFORMATION, String> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 C struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle.0` is a valid file/directory handle.
    let ok = unsafe { GetFileInformationByHandle(handle.0, &mut info) };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandle failed (Win32 error {}).",
            last_err()
        ));
    }
    Ok(info)
}

fn handle_into_file(handle: OwnedHandle) -> File {
    let raw = handle.0;
    std::mem::forget(handle);
    // SAFETY: `raw` is a valid, exclusively owned Win32 file handle.
    unsafe { File::from_raw_handle(raw as *mut c_void) }
}

fn path_to_wide(path: &Path) -> Result<Vec<u16>, String> {
    os_to_wide(path.as_os_str())
}

fn to_wide_str(value: &str) -> Result<Vec<u16>, String> {
    os_to_wide(OsStr::new(value))
}

fn os_to_wide(value: &OsStr) -> Result<Vec<u16>, String> {
    let mut wide: Vec<u16> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err("String contains an embedded NUL character.".to_owned());
    }
    wide.push(0);
    Ok(wide)
}

fn last_err() -> u32 {
    // SAFETY: returns the calling thread's last-error code.
    unsafe { GetLastError() }
}
