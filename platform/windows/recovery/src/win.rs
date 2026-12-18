//! Windows-native IP Helper, Registry, DNS cache, and security-descriptor
//! bindings for `dingo-recovery`.
//!
//! No PowerShell or external subprocesses are spawned.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND,
    ERROR_KEY_DELETED, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
    ERROR_SUCCESS, FreeLibrary, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeMibTable,
    GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIpForwardTable2,
    GetIpInterfaceEntry, IP_ADAPTER_ADDRESSES_LH, InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_LOCAL, NlroManual, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DeleteFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
    GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
use windows_sys::core::GUID;

use crate::model::{
    AdapterInfo, AddressFamily, DnsConfig, InterfaceMetric, MAX_JOURNAL_BYTES, RouteEntry,
    RouteRecord, canonical_guid,
};
use crate::ops::{BackendError, NetworkBackend};

/// Protected DACL allowing full control ONLY to `NT AUTHORITY\SYSTEM` and
/// `BUILTIN\Administrators`, blocking inherited ACEs from `ProgramData`.
const PROTECTED_ADMIN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned valid Win32 handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct LocalSd(PSECURITY_DESCRIPTOR);

impl LocalSd {
    fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = to_wide(sddl);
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
            return Err(format!("ConvertStringSecurityDescriptor failed: {}", last_err()));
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
            return Err(format!("GetSecurityDescriptorDacl failed: {}", last_err()));
        }
        Ok(dacl)
    }
}

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
            // and must be released with `LocalFree`.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open HKEY returned by `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

pub fn program_data_dir() -> Result<PathBuf, String> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `FOLDERID_ProgramData` is valid; `raw` is freed via `CoTaskMemFree`.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return Err(format!("SHGetKnownFolderPath(ProgramData) failed: 0x{hr:08x}"));
    }
    let path = unsafe {
        let len = wide_len(raw);
        let os = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw as *const c_void);
        PathBuf::from(os)
    };
    Ok(path)
}

pub fn ensure_protected_dir(path: &Path, enforce_dacl: bool) -> Result<(), String> {
    let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
    let sa = sd.as_security_attributes();
    let wide = path_to_wide(path);

    // SAFETY: `wide` is NUL-terminated; `sa` points to a valid security descriptor.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created == 0 {
        let err = last_err();
        if err != ERROR_ALREADY_EXISTS {
            return Err(format!("CreateDirectoryW({}) failed: {err}", path.display()));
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
    .map_err(|e| format!("open dir {}: {e}", path.display()))?;

    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "refusing to use reparse point directory: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("expected directory: {}", path.display()));
    }
    verify_admin_owner(&handle, path)?;

    if enforce_dacl {
        let dacl = sd.dacl()?;
        // SAFETY: `handle` is open with `WRITE_DAC`; `dacl` is valid for the lifetime of `sd`.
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
                "SetSecurityInfo({}) failed: {rc}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Verify an existing directory is not a reparse point and is owned by `SYSTEM`
/// or `Administrators`. Returns `Ok(false)` if the directory does not exist.
pub fn verify_existing_protected_dir(path: &Path) -> Result<bool, String> {
    let wide = path_to_wide(path);
    // SAFETY: `wide` is NUL-terminated.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = last_err();
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(false);
        }
        return Err(format!("open dir {}: {err}", path.display()));
    }
    let handle = OwnedHandle(raw);
    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "refusing to use reparse point directory: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(format!("expected directory: {}", path.display()));
    }
    verify_admin_owner(&handle, path)?;
    Ok(true)
}

pub fn acquire_exclusive_lock_file(path: &Path) -> Result<OwnedHandle, String> {
    let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
    let sa = sd.as_security_attributes();
    let wide = path_to_wide(path);

    let mut attempts = 0u32;
    let handle = loop {
        // SAFETY: `wide` is NUL-terminated; `sa` is valid.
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
        if raw != INVALID_HANDLE_VALUE {
            break OwnedHandle(raw);
        }
        let err = last_err();
        if err == ERROR_SHARING_VIOLATION && attempts < 50 {
            attempts += 1;
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        return Err(format!(
            "acquire recovery lock {}: {err}",
            path.display()
        ));
    };

    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(format!("invalid recovery lock path: {}", path.display()));
    }
    verify_admin_owner(&handle, path)?;
    Ok(handle)
}

pub fn read_protected_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let wide = path_to_wide(path);
    // SAFETY: `wide` is NUL-terminated.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = last_err();
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        return Err(format!("open {}: {err}", path.display()));
    }
    let handle = OwnedHandle(raw);
    let info = file_info(&handle)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!("refusing to read reparse point: {}", path.display()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!("journal path is a directory: {}", path.display()));
    }
    verify_admin_owner(&handle, path)?;

    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size > MAX_JOURNAL_BYTES {
        return Err(format!(
            "journal exceeds maximum size ({size} > {MAX_JOURNAL_BYTES} bytes)"
        ));
    }

    // Transfer ownership of the handle to `File`.
    let raw_for_file = handle.0;
    std::mem::forget(handle);
    // SAFETY: `raw_for_file` is a valid, exclusively owned file handle.
    let mut file = unsafe { File::from_raw_handle(raw_for_file as *mut c_void) };
    let mut buf = Vec::with_capacity(size as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(Some(buf))
}

pub fn write_protected_file_atomic(dir: &Path, dst: &Path, bytes: &[u8]) -> Result<(), String> {
    let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
    let sa = sd.as_security_attributes();

    // SAFETY: `GetCurrentProcessId` takes no arguments and cannot fail.
    let pid = unsafe { GetCurrentProcessId() };
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("journal.tmp.{pid}.{seq}"));
    let tmp_wide = path_to_wide(&tmp);
    let dst_wide = path_to_wide(dst);

    let handle = open_handle(
        &tmp_wide,
        GENERIC_WRITE,
        0,
        &sa,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(|e| format!("create temp journal {}: {e}", tmp.display()))?;

    let raw_for_file = handle.0;
    std::mem::forget(handle);
    // SAFETY: `raw_for_file` is a valid, exclusively owned file handle.
    let mut file = unsafe { File::from_raw_handle(raw_for_file as *mut c_void) };
    let write_res = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|e| format!("write temp journal: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp journal: {e}"))?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        // SAFETY: `tmp_wide` is NUL-terminated.
        unsafe {
            DeleteFileW(tmp_wide.as_ptr());
        }
        return Err(err);
    }

    // Reject a pre-existing reparse point at the destination before replacing.
    // SAFETY: `dst_wide` is NUL-terminated.
    let dst_attrs = unsafe { GetFileAttributesW(dst_wide.as_ptr()) };
    if dst_attrs != INVALID_FILE_ATTRIBUTES && (dst_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        unsafe {
            DeleteFileW(tmp_wide.as_ptr());
        }
        return Err(format!(
            "refusing to replace reparse point: {}",
            dst.display()
        ));
    }

    // SAFETY: both wide paths are NUL-terminated.
    let moved = unsafe {
        MoveFileExW(
            tmp_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = last_err();
        unsafe {
            DeleteFileW(tmp_wide.as_ptr());
        }
        return Err(format!("MoveFileExW to {} failed: {err}", dst.display()));
    }
    Ok(())
}

pub fn remove_protected_file(path: &Path) -> Result<(), String> {
    let wide = path_to_wide(path);
    // SAFETY: `wide` is NUL-terminated.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = last_err();
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        return Err(format!("GetFileAttributesW({}) failed: {err}", path.display()));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "refusing to delete reparse point: {}",
            path.display()
        ));
    }
    // SAFETY: `wide` is NUL-terminated.
    if unsafe { DeleteFileW(wide.as_ptr()) } == 0 {
        let err = last_err();
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        return Err(format!("DeleteFileW({}) failed: {err}", path.display()));
    }
    Ok(())
}

fn open_handle(
    wide: &[u16],
    access: u32,
    share: u32,
    sa: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
) -> Result<OwnedHandle, u32> {
    // SAFETY: caller provides a NUL-terminated wide path and optional valid `SECURITY_ATTRIBUTES`.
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
        Err(last_err())
    } else {
        Ok(OwnedHandle(raw))
    }
}

fn file_info(handle: &OwnedHandle) -> Result<BY_HANDLE_FILE_INFORMATION, String> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle.0` is valid and `info` is properly initialized memory.
    if unsafe { GetFileInformationByHandle(handle.0, &mut info) } == 0 {
        return Err(format!("GetFileInformationByHandle failed: {}", last_err()));
    }
    Ok(info)
}

fn verify_admin_owner(handle: &OwnedHandle, path: &Path) -> Result<(), String> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle.0` is open with `READ_CONTROL`; `sd` is freed with `LocalFree` below.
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
        return Err(format!("GetSecurityInfo({}) failed: {rc}", path.display()));
    }
    let _guard = LocalSd(sd);
    if owner.is_null() {
        return Err(format!("missing owner SID on {}", path.display()));
    }
    // SAFETY: `owner` points into the security descriptor held alive by `_guard`.
    let is_system = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) != 0 };
    let is_admin = unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 };
    if !is_system && !is_admin {
        return Err(format!(
            "refusing to trust path not owned by SYSTEM or Administrators: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Real Windows network backend backed by IP Helper (`iphlpapi.dll`),
/// Registry (`advapi32.dll`), and DNS Client cache flush (`dnsapi.dll`).
pub struct WindowsNetworkBackend;

impl NetworkBackend for WindowsNetworkBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_INCLUDE_ALL_INTERFACES;
        let mut size: u32 = 32 * 1024;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            buf.resize(size as usize, 0);
            // SAFETY: `buf` is sized to `size` bytes; `GetAdaptersAddresses` writes
            // an `IP_ADAPTER_ADDRESSES_LH` linked list into it or returns `ERROR_BUFFER_OVERFLOW`.
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    ptr::null_mut(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            if rc == ERROR_SUCCESS {
                break;
            }
            if rc != ERROR_BUFFER_OVERFLOW {
                return Err(BackendError::Other(format!(
                    "GetAdaptersAddresses failed: {rc}"
                )));
            }
        }

        let mut adapters = Vec::new();
        if size == 0 || buf.is_empty() {
            return Ok(adapters);
        }

        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            // SAFETY: pointer traverses the valid linked list inside `buf`.
            let row = unsafe { &*cur };
            let raw_name = if row.AdapterName.is_null() {
                String::new()
            } else {
                unsafe { std::ffi::CStr::from_ptr(row.AdapterName as *const i8) }
                    .to_string_lossy()
                    .into_owned()
            };
            let Some(guid) = canonical_guid(&raw_name) else {
                cur = row.Next;
                continue;
            };
            let alias = if row.FriendlyName.is_null() {
                String::new()
            } else {
                unsafe {
                    let len = wide_len(row.FriendlyName);
                    OsString::from_wide(std::slice::from_raw_parts(row.FriendlyName, len))
                        .to_string_lossy()
                        .into_owned()
                }
            };
            let luid = unsafe { row.Luid.Value };
            let oper_up = row.OperStatus == IfOperStatusUp;

            let mut ipv4_addrs = Vec::new();
            let mut ipv6_addrs = Vec::new();
            let mut ua = row.FirstUnicastAddress;
            while !ua.is_null() {
                // SAFETY: `ua` traverses the valid unicast address list inside `buf`.
                let u = unsafe { &*ua };
                if !u.Address.lpSockaddr.is_null() {
                    let family = unsafe { (*u.Address.lpSockaddr).sa_family };
                    if family == AF_INET {
                        let sin = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_IN) };
                        let octets = unsafe { sin.sin_addr.S_un.S_un_b };
                        ipv4_addrs.push((
                            Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4),
                            u.OnLinkPrefixLength,
                        ));
                    } else if family == AF_INET6 {
                        let sin6 = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_IN6) };
                        let bytes = unsafe { sin6.sin6_addr.u.Byte };
                        ipv6_addrs.push((Ipv6Addr::from(bytes), u.OnLinkPrefixLength));
                    }
                }
                ua = u.Next;
            }

            adapters.push(AdapterInfo {
                guid,
                luid,
                alias,
                if_type: row.IfType,
                oper_up,
                ipv4_addrs,
                ipv6_addrs,
            });
            cur = row.Next;
        }
        Ok(adapters)
    }

    fn list_routes(&self) -> Result<Vec<RouteEntry>, BackendError> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: `GetIpForwardTable2` allocates a table freed by `FreeMibTable`.
        let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "GetIpForwardTable2 failed: {rc}"
            )));
        }
        if table.is_null() {
            return Ok(Vec::new());
        }
        let rows = unsafe {
            let count = (*table).NumEntries as usize;
            let slice = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            let mut out = Vec::with_capacity(count);
            for row in slice {
                let Some(destination) = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) else {
                    continue;
                };
                let Some(next_hop) = sockaddr_inet_to_ip(&row.NextHop) else {
                    continue;
                };
                let is_local_or_auto =
                    row.AutoconfigureAddress || row.Protocol == MIB_IPPROTO_LOCAL || row.Origin != NlroManual;
                out.push(RouteEntry {
                    interface_luid: row.InterfaceLuid.Value,
                    destination,
                    prefix_len: row.DestinationPrefix.PrefixLength,
                    next_hop,
                    metric: row.Metric,
                    is_loopback: row.Loopback,
                    is_local_or_auto,
                });
            }
            FreeMibTable(table as *const c_void);
            out
        };
        Ok(rows)
    }

    fn ip_interface_exists(
        &self,
        guid: &str,
        luid: u64,
        family: AddressFamily,
    ) -> Result<bool, BackendError> {
        if !luid_matches_guid(luid, guid)? {
            return Ok(false);
        }
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        // SAFETY: initializes defaults before querying.
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
        }
        row.Family = match family {
            AddressFamily::Ipv4 => AF_INET,
            AddressFamily::Ipv6 => AF_INET6,
        };
        row.InterfaceLuid.Value = luid;
        // SAFETY: `row` is initialized with `Family` and `InterfaceLuid`.
        let rc = unsafe { GetIpInterfaceEntry(&mut row) };
        if rc == ERROR_SUCCESS {
            Ok(true)
        } else if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND {
            Ok(false)
        } else {
            Err(BackendError::Other(format!(
                "GetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )))
        }
    }

    fn read_dns(&self, guid: &str, family: AddressFamily) -> Result<DnsConfig, BackendError> {
        let guid = canonical_guid(guid)
            .ok_or_else(|| BackendError::Other(format!("invalid GUID: {guid}")))?;
        let service = match family {
            AddressFamily::Ipv4 => "Tcpip",
            AddressFamily::Ipv6 => "Tcpip6",
        };
        let subkey = to_wide(&format!(
            "SYSTEM\\CurrentControlSet\\Services\\{service}\\Parameters\\Interfaces\\{guid}"
        ));
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: `subkey` is NUL-terminated; handle is closed by `RegKeyGuard`.
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Ok(DnsConfig::Dhcp);
        }
        if rc == ERROR_KEY_DELETED {
            return Err(BackendError::NotFound(format!(
                "RegOpenKeyExW({service}/{guid}) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "RegOpenKeyExW({service}/{guid}) failed: {rc}"
            )));
        }
        let _guard = RegKeyGuard(hkey);

        let value_name = to_wide("NameServer");
        let mut value_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: querying required buffer size first.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut value_type,
                ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(DnsConfig::Dhcp);
        }
        if rc == ERROR_KEY_DELETED {
            return Err(BackendError::NotFound(format!(
                "RegQueryValueExW(NameServer) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "RegQueryValueExW(NameServer) failed: {rc}"
            )));
        }
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return Ok(DnsConfig::Dhcp);
        }
        if byte_len == 0 {
            return Ok(DnsConfig::Dhcp);
        }

        let mut raw_bytes = vec![0u8; byte_len as usize];
        // SAFETY: `raw_bytes` has at least `byte_len` writable bytes.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                ptr::null_mut(),
                &mut value_type,
                raw_bytes.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if rc == ERROR_KEY_DELETED {
            return Err(BackendError::NotFound(format!(
                "RegQueryValueExW(NameServer data) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "RegQueryValueExW(NameServer data) failed: {rc}"
            )));
        }

        let wide: Vec<u16> = raw_bytes[..byte_len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&ch| ch != 0)
            .collect();
        let text = OsString::from_wide(&wide).to_string_lossy().into_owned();
        Ok(DnsConfig::parse_registry(&text))
    }

    fn write_dns(
        &self,
        guid: &str,
        family: AddressFamily,
        cfg: &DnsConfig,
    ) -> Result<(), BackendError> {
        let win_guid = parse_guid(guid).map_err(BackendError::Other)?;
        let formatted = cfg.format_nameserver();
        let mut wide = to_wide(&formatted);

        let mut flags = u64::from(DNS_SETTING_NAMESERVER);
        if family == AddressFamily::Ipv6 {
            flags |= u64::from(DNS_SETTING_IPV6);
        }
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags,
            NameServer: wide.as_mut_ptr(),
            ..Default::default()
        };

        // SAFETY: `settings` and `wide` stay alive for the duration of the call.
        let rc = unsafe { SetInterfaceDnsSettings(win_guid, &settings) };
        if rc == ERROR_SUCCESS {
            return Ok(());
        }
        if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Err(BackendError::NotFound(format!(
                "SetInterfaceDnsSettings({guid}) failed: {rc}"
            )));
        }
        Err(BackendError::Other(format!(
            "SetInterfaceDnsSettings({guid}) failed: {rc}"
        )))
    }

    fn read_metric(&self, luid: u64, family: AddressFamily) -> Result<InterfaceMetric, BackendError> {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        // SAFETY: initializes defaults before querying.
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
        }
        row.Family = match family {
            AddressFamily::Ipv4 => AF_INET,
            AddressFamily::Ipv6 => AF_INET6,
        };
        row.InterfaceLuid.Value = luid;
        // SAFETY: `row` is initialized with `Family` and `InterfaceLuid`.
        let rc = unsafe { GetIpInterfaceEntry(&mut row) };
        if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND {
            return Err(BackendError::NotFound(format!(
                "GetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "GetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        Ok(InterfaceMetric {
            use_automatic: row.UseAutomaticMetric,
            metric: row.Metric,
        })
    }

    fn write_metric(
        &self,
        luid: u64,
        family: AddressFamily,
        metric: InterfaceMetric,
    ) -> Result<(), BackendError> {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        // SAFETY: read existing row first so unrelated fields stay intact.
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
        }
        row.Family = match family {
            AddressFamily::Ipv4 => AF_INET,
            AddressFamily::Ipv6 => AF_INET6,
        };
        row.InterfaceLuid.Value = luid;
        let rc = unsafe { GetIpInterfaceEntry(&mut row) };
        if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND {
            return Err(BackendError::NotFound(format!(
                "GetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "GetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        // Per Microsoft docs, `SitePrefixLength` must be 0 for IPv4 calls to `SetIpInterfaceEntry`.
        if family == AddressFamily::Ipv4 {
            row.SitePrefixLength = 0;
        }
        row.UseAutomaticMetric = metric.use_automatic;
        row.Metric = if metric.use_automatic { 0 } else { metric.metric };
        // SAFETY: `row` was populated by `GetIpInterfaceEntry`.
        let rc = unsafe { SetIpInterfaceEntry(&mut row) };
        if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND {
            return Err(BackendError::NotFound(format!(
                "SetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "SetIpInterfaceEntry(luid={luid}) failed: {rc}"
            )));
        }
        Ok(())
    }

    fn delete_route(&self, route: &RouteRecord) -> Result<(), BackendError> {
        // Re-verify the live LUID -> GUID binding right before mutating to guard
        // against TOCTOU LUID reuse between `list_adapters()` and deletion.
        if !luid_matches_guid(route.interface_luid, &route.interface_guid)? {
            return Ok(());
        }
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: `GetIpForwardTable2` allocates a table freed by `FreeMibTable`.
        let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "GetIpForwardTable2 failed: {rc}"
            )));
        }
        if table.is_null() {
            return Ok(());
        }
        let target_dest: IpAddr = route.destination.parse().map_err(|_| {
            BackendError::Other(format!("invalid route destination: {}", route.destination))
        })?;
        let target_hop: IpAddr = route.next_hop.parse().map_err(|_| {
            BackendError::Other(format!("invalid route next_hop: {}", route.next_hop))
        })?;

        let mut matching: Option<MIB_IPFORWARD_ROW2> = None;
        unsafe {
            let count = (*table).NumEntries as usize;
            let slice = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            for row in slice {
                if row.InterfaceLuid.Value == route.interface_luid
                    && row.DestinationPrefix.PrefixLength == route.prefix_len
                    && sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) == Some(target_dest)
                    && sockaddr_inet_to_ip(&row.NextHop) == Some(target_hop)
                {
                    matching = Some(*row);
                    break;
                }
            }
            FreeMibTable(table as *const c_void);
        }

        let Some(row) = matching else {
            return Ok(());
        };
        // SAFETY: `row` is an exact copy of a live `MIB_IPFORWARD_ROW2`.
        let rc = unsafe { DeleteIpForwardEntry2(&row) };
        if rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND {
            return Err(BackendError::NotFound(format!(
                "DeleteIpForwardEntry2 failed: {rc}"
            )));
        }
        if rc != ERROR_SUCCESS {
            return Err(BackendError::Other(format!(
                "DeleteIpForwardEntry2 failed: {rc}"
            )));
        }
        Ok(())
    }

    fn flush_dns_cache(&self) {
        let dll = to_wide("dnsapi.dll");
        // SAFETY: restricts DLL search strictly to System32.
        let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return;
        }
        // SAFETY: `DnsFlushResolverCache` is `extern "system" fn() -> i32` in `dnsapi.dll`.
        unsafe {
            if let Some(proc) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr() as *const u8)
            {
                let flush: extern "system" fn() -> i32 = std::mem::transmute(proc);
                let _ = flush();
            }
            FreeLibrary(module);
        }
    }
}

fn sockaddr_inet_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` is the active discriminator of `SOCKADDR_INET`.
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        let octets = unsafe { sa.Ipv4.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(
            octets.s_b1,
            octets.s_b2,
            octets.s_b3,
            octets.s_b4,
        )))
    } else if family == AF_INET6 {
        let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn luid_matches_guid(luid: u64, expected_guid: &str) -> Result<bool, BackendError> {
    let expected = canonical_guid(expected_guid)
        .ok_or_else(|| BackendError::Other(format!("invalid GUID: {expected_guid}")))?;
    let net_luid = NET_LUID_LH { Value: luid };
    let mut win_guid: GUID = unsafe { std::mem::zeroed() };
    // SAFETY: `net_luid` is initialized by value; `win_guid` receives the interface GUID.
    let rc = unsafe { ConvertInterfaceLuidToGuid(&net_luid, &mut win_guid) };
    if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_NOT_FOUND {
        return Ok(false);
    }
    if rc != ERROR_SUCCESS {
        return Err(BackendError::Other(format!(
            "ConvertInterfaceLuidToGuid(luid={luid}) failed: {rc}"
        )));
    }
    Ok(format_guid(&win_guid) == expected)
}

fn format_guid(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

fn parse_guid(raw: &str) -> Result<GUID, String> {
    let canon = canonical_guid(raw).ok_or_else(|| format!("invalid GUID: {raw}"))?;
    let hex: String = canon.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return Err(format!("invalid GUID: {raw}"));
    }
    let data1 = u32::from_str_radix(&hex[0..8], 16).map_err(|e| e.to_string())?;
    let data2 = u16::from_str_radix(&hex[8..12], 16).map_err(|e| e.to_string())?;
    let data3 = u16::from_str_radix(&hex[12..16], 16).map_err(|e| e.to_string())?;
    let mut data4 = [0u8; 8];
    for (i, slot) in data4.iter_mut().enumerate() {
        let start = 16 + i * 2;
        *slot = u8::from_str_radix(&hex[start..start + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn path_to_wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn wide_len(ptr: *const u16) -> usize {
    let mut len = 0;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    len
}

fn last_err() -> u32 {
    // SAFETY: `GetLastError` reads the calling thread's last-error code.
    unsafe { GetLastError() }
}
