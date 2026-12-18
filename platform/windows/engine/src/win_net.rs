//! Windows-specific Wintun DLL resolution, SYSTEM-protected home directory,
//! IP Helper adapter address setup, physical default-route detection, and RAII
//! split-default `RouteGuard`.
//!
//! No PowerShell or external subprocesses are ever invoked, and OS DNS settings
//! are never modified here (coordinated with `dingo-recovery`).

use std::io;
use std::path::{Path, PathBuf};

/// Expected filename of the signed WireGuard Wintun DLL installed beside
/// `DingoService.exe` under `Program Files\Dingo\`.
pub const WINTUN_DLL: &str = "wintun.dll";

/// Resolve `wintun.dll` strictly from the directory containing the running
/// executable. Never consults CWD, `PATH`, `%LOCALAPPDATA%`, or `%TEMP%`.
pub fn resolve_wintun_dll_from(
    exe: Option<&Path>,
    is_trusted_regular_file: impl Fn(&Path) -> bool,
) -> io::Result<PathBuf> {
    let dir = exe.and_then(Path::parent).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "cannot determine executable directory to locate wintun.dll",
        )
    })?;
    let candidate = dir.join(WINTUN_DLL);
    if is_trusted_regular_file(&candidate) {
        Ok(candidate)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{WINTUN_DLL} must be installed as a regular non-reparse file beside the service executable ({})",
                candidate.display()
            ),
        ))
    }
}

#[cfg(target_os = "windows")]
pub use windows_impl::{
    RouteGuard, adapter_exists, configure_addresses, detect_physical_default_interface,
    ensure_engine_home_dir, resolve_wintun_dll,
};

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::ffi::{OsStr, OsString};
    use std::fmt;
    use std::io;
    use std::net::IpAddr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use ipnet::{IpNet, Ipv4Net, Ipv6Net};
    use route_manager::{Route, RouteManager};
    use tracing::{debug, warn};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND,
        ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, HLOCAL, INVALID_HANDLE_VALUE,
        LocalFree, WIN32_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, FreeMibTable,
        GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetIpInterfaceEntry,
        GetUnicastIpAddressTable, IP_ADAPTER_ADDRESSES_LH, InitializeUnicastIpAddressEntry,
        MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        SetIpInterfaceEntry,
    };
    use windows_sys::Win32::Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
        INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    use crate::routing::{
        DefaultRouteCandidate, ipv4_split_routes, ipv6_split_routes,
        pick_physical_default_interface,
    };

    /// Protected DACL allowing full control ONLY to `NT AUTHORITY\SYSTEM` and
    /// `BUILTIN\Administrators`.
    const PROTECTED_ADMIN_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn is_non_reparse_regular_file(path: &Path) -> bool {
        let wide = to_wide(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return false;
        }
        (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }

    fn is_non_reparse_dir(path: &Path) -> bool {
        let wide = to_wide(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return false;
        }
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    }

    /// Resolve `wintun.dll` strictly next to `current_exe()`, verifying neither
    /// the executable directory nor `wintun.dll` is a reparse point.
    pub fn resolve_wintun_dll() -> io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        let parent = exe.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "executable has no parent directory")
        })?;
        if !is_non_reparse_dir(parent) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable installation directory is missing or a reparse point",
            ));
        }
        super::resolve_wintun_dll_from(Some(&exe), is_non_reparse_regular_file)
    }

    struct LocalSd(PSECURITY_DESCRIPTOR);

    impl LocalSd {
        fn from_sddl(sddl: &str) -> io::Result<Self> {
            let wide = to_wide(OsStr::new(sddl));
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc descriptor freed in Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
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

        fn dacl(&self) -> io::Result<*mut ACL> {
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl: *mut ACL = ptr::null_mut();
            // SAFETY: `self.0` is a valid security descriptor.
            let ok = unsafe {
                GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted)
            };
            if ok == 0 || present == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(dacl)
        }
    }

    impl Drop for LocalSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    fn program_data_dir() -> io::Result<PathBuf> {
        let mut raw: *mut u16 = ptr::null_mut();
        // SAFETY: `FOLDERID_ProgramData` is a valid KNOWNFOLDERID; `raw` is freed via CoTaskMemFree.
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, ptr::null_mut(), &mut raw) };
        if hr != 0 || raw.is_null() {
            return Err(io::Error::other(format!(
                "SHGetKnownFolderPath(FOLDERID_ProgramData) failed: HRESULT 0x{:08x}",
                hr as u32
            )));
        }
        let mut len = 0usize;
        // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by the Shell.
        unsafe {
            while *raw.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw, len);
            let os = OsString::from_wide(slice);
            CoTaskMemFree(raw.cast());
            Ok(PathBuf::from(os))
        }
    }

    fn ensure_protected_dir(path: &Path, enforce_dacl: bool) -> io::Result<()> {
        let sd = LocalSd::from_sddl(PROTECTED_ADMIN_SDDL)?;
        let sa = sd.as_security_attributes();
        let wide = to_wide(path.as_os_str());

        // SAFETY: `wide` is NUL-terminated; `sa` points to a live SECURITY_ATTRIBUTES.
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        if created == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_ALREADY_EXISTS {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }

        // Open without following reparse points and verify owner + non-reparse.
        let access = FILE_READ_ATTRIBUTES | READ_CONTROL | if enforce_dacl { WRITE_DAC } else { 0 };
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }

        let res = (|| -> io::Result<()> {
            if !is_non_reparse_dir(path) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "engine data directory is missing or a reparse point",
                ));
            }

            let mut owner: PSID = ptr::null_mut();
            let mut sd_out: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: `handle` is open; `sd_out` is freed with LocalFree.
            let sec_err = unsafe {
                GetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut sd_out,
                )
            };
            if sec_err != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(sec_err as i32));
            }
            let owner_ok = unsafe {
                !owner.is_null()
                    && (IsWellKnownSid(owner, WinLocalSystemSid) != 0
                        || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)
            };
            if !sd_out.is_null() {
                unsafe {
                    LocalFree(sd_out as HLOCAL);
                }
            }
            if !owner_ok {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "engine data directory is not owned by SYSTEM or Administrators",
                ));
            }

            if enforce_dacl {
                let dacl = sd.dacl()?;
                // SAFETY: `handle` has WRITE_DAC and `dacl` lives inside `sd`.
                let set_err = unsafe {
                    SetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    )
                };
                if set_err != ERROR_SUCCESS {
                    return Err(io::Error::from_raw_os_error(set_err as i32));
                }
            }
            Ok(())
        })();

        // SAFETY: `handle` is valid.
        unsafe {
            CloseHandle(handle);
        }
        res
    }

    /// Ensure `%ProgramData%\Dingo\engine` exists with SYSTEM/Administrators-only
    /// ownership and DACL, rejecting symlinks/junctions.
    pub fn ensure_engine_home_dir() -> io::Result<PathBuf> {
        let base = program_data_dir()?.join("Dingo");
        let dir = base.join("engine");
        ensure_protected_dir(&base, false)?;
        ensure_protected_dir(&dir, true)?;
        Ok(dir)
    }

    /// Auto-detect the physical IPv4 default-route interface alias (`Ethernet`,
    /// `Wi-Fi`, …), skipping `"Dingo"`, loopback, and `/1` split defaults.
    pub fn detect_physical_default_interface() -> io::Result<String> {
        let routes = RouteManager::new()?.list()?;
        let candidates = routes.iter().map(|route| {
            let interface_metric = route
                .if_index()
                .and_then(meow_common::outbound_iface::interface_metric_v4)
                .unwrap_or(0);
            DefaultRouteCandidate {
                destination: route.destination(),
                prefix: route.prefix(),
                if_name: route.if_name().cloned(),
                metric: route.metric().unwrap_or(0).saturating_add(interface_metric),
            }
        });
        pick_physical_default_interface(candidates).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no physical IPv4 default route (0.0.0.0/0) found in routing table",
            )
        })
    }

    /// RAII manager for `"Dingo"` split-default routes.
    ///
    /// Supports dynamic IPv6 toggle during `Engine::reload` and explicit
    /// `clear_all()` called in `TunDevice::drop` *before* closing Wintun.
    pub struct RouteGuard {
        if_index: u32,
        manager: RouteManager,
        installed_v4: Vec<Route>,
        installed_v6: Vec<Route>,
    }

    impl RouteGuard {
        pub fn setup(if_index: u32, ipv6: bool) -> io::Result<Self> {
            let mut guard = Self {
                if_index,
                manager: RouteManager::new()?,
                installed_v4: Vec::with_capacity(2),
                installed_v6: Vec::with_capacity(2),
            };
            if let Err(e) = guard.install_nets(&ipv4_split_routes(), false) {
                guard.clear_all();
                return Err(e);
            }
            if ipv6 {
                if let Err(e) = guard.install_nets(&ipv6_split_routes(), true) {
                    guard.clear_all();
                    return Err(e);
                }
            }
            Ok(guard)
        }

        pub fn set_ipv6_routes(&mut self, enable: bool) -> io::Result<()> {
            if enable {
                if self.installed_v6.is_empty() {
                    self.install_nets(&ipv6_split_routes(), true)?;
                }
            } else {
                for route in self.installed_v6.drain(..) {
                    if let Err(e) = self.manager.delete(&route) {
                        warn!("dingo route cleanup failed for {route}: {e}");
                    }
                }
            }
            Ok(())
        }

        pub fn clear_all(&mut self) {
            for route in self
                .installed_v6
                .drain(..)
                .chain(self.installed_v4.drain(..))
            {
                if let Err(e) = self.manager.delete(&route) {
                    warn!("dingo route cleanup failed for {route}: {e}");
                }
            }
        }

        fn install_nets(&mut self, nets: &[IpNet], is_v6: bool) -> io::Result<()> {
            let target = if is_v6 {
                &mut self.installed_v6
            } else {
                &mut self.installed_v4
            };
            for net in nets {
                let route = Route::new(net.network(), net.prefix_len()).with_if_index(self.if_index);
                match self.manager.add(&route) {
                    Ok(()) => {
                        debug!("installed Dingo split route {net} via if_index {}", self.if_index);
                        target.push(route);
                    }
                    Err(e)
                        if e.raw_os_error() == Some(ERROR_OBJECT_ALREADY_EXISTS as i32)
                            || e.kind() == io::ErrorKind::AlreadyExists =>
                    {
                        debug!(
                            "Dingo split route {net} already existed on if_index {}; adopting for cleanup",
                            self.if_index
                        );
                        target.push(route);
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!(
                                "failed to install split route {net} on Dingo if_index {}: {e}",
                                self.if_index
                            ),
                        ));
                    }
                }
            }
            Ok(())
        }
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            self.clear_all();
        }
    }

    /// Assign exactly `ipv4` and optional `ipv6` onto `"Dingo"` (`index`) with
    /// `DadTransmits = 0` so addresses become `IpDadStatePreferred` immediately,
    /// removing any stale non-link-local addresses of both families.
    pub fn configure_addresses(index: u32, ipv4: Ipv4Net, ipv6: Option<Ipv6Net>) -> io::Result<()> {
        let mut undo = Vec::new();
        for (family, network) in [
            (AF_INET, Some(IpNet::V4(ipv4))),
            (AF_INET6, ipv6.map(IpNet::V6)),
        ] {
            if let Err(e) = configure_family(index, family, network, &mut undo) {
                warn!("failed to configure interface {index}: {e}; rolling back");
                rollback(index, &undo);
                return Err(e);
            }
        }
        Ok(())
    }

    struct FamilyUndo {
        family: ADDRESS_FAMILY,
        previous: Vec<MIB_UNICASTIPADDRESS_ROW>,
        old_transmits: Option<u32>,
        added: Option<IpAddr>,
    }

    fn configure_family(
        index: u32,
        family: ADDRESS_FAMILY,
        network: Option<IpNet>,
        undo: &mut Vec<FamilyUndo>,
    ) -> io::Result<()> {
        let previous = interface_addresses(index, family)
            .map_err(|e| step_error("failed to read addresses".to_string(), index, e))?;
        let old_transmits = match network {
            Some(net) => Some(set_dad_transmits(index, family, 0).map_err(|e| {
                step_error(format!("failed to disable DAD for {net}"), index, e)
            })?),
            None => None,
        };
        let undo_slot = undo.len();
        undo.push(FamilyUndo {
            family,
            previous,
            old_transmits,
            added: None,
        });

        let Some(network) = network else {
            let removed = clear_stale(&undo[undo_slot].previous, None)
                .map_err(|e| step_error("failed to delete stale addresses".to_string(), index, e))?;
            debug!(
                "no {} address configured on Dingo interface {index}; removed {removed} stale address(es)",
                family_name(family),
            );
            return Ok(());
        };

        for row in &undo[undo_slot].previous {
            if row_ip(row) == Some(network.addr()) {
                delete_row(row).map_err(|e| {
                    step_error(format!("failed to replace existing {network}"), index, e)
                })?;
            }
        }
        add_address(index, network)
            .map_err(|e| step_error(format!("failed to assign {network}"), index, e))?;
        undo[undo_slot].added = Some(network.addr());
        let removed = clear_stale(&undo[undo_slot].previous, Some(network.addr()))
            .map_err(|e| step_error("failed to delete stale addresses".to_string(), index, e))?;
        debug!(
            "Dingo interface {index} carries {network} as Preferred; removed {removed} stale address(es)"
        );
        Ok(())
    }

    fn rollback(index: u32, undo: &[FamilyUndo]) {
        for entry in undo {
            if let Some(ip) = entry.added {
                if let Err(e) = delete_added(index, ip) {
                    warn!("rollback failed removing {ip} on interface {index}: {e}");
                }
            }
            for row in &entry.previous {
                let Some(ip) = row_ip(row) else { continue };
                if let Err(e) = restore_row(row) {
                    if e.raw_os_error() != Some(ERROR_OBJECT_ALREADY_EXISTS as i32) {
                        warn!("rollback failed restoring {ip} on interface {index}: {e}");
                    }
                }
            }
            if let Some(transmits) = entry.old_transmits {
                if let Err(e) = set_dad_transmits(index, entry.family, transmits) {
                    warn!("rollback failed restoring DAD on interface {index}: {e}");
                }
            }
        }
    }

    fn set_dad_transmits(index: u32, family: ADDRESS_FAMILY, transmits: u32) -> io::Result<u32> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceIndex: index,
            ..Default::default()
        };
        // SAFETY: `row` is a valid exclusively borrowed IP Helper row.
        check(unsafe { GetIpInterfaceEntry(&raw mut row) })?;
        let previous = row.DadTransmits;
        row.DadTransmits = transmits;
        row.SitePrefixLength = 0;
        // SAFETY: `row` was populated by GetIpInterfaceEntry above.
        check(unsafe { SetIpInterfaceEntry(&raw mut row) })?;
        Ok(previous)
    }

    fn clear_stale(previous: &[MIB_UNICASTIPADDRESS_ROW], keep: Option<IpAddr>) -> io::Result<usize> {
        let mut removed = 0;
        for row in previous {
            let Some(ip) = row_ip(row) else { continue };
            if Some(ip) == keep || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
                continue;
            }
            delete_row(row)?;
            removed += 1;
        }
        Ok(removed)
    }

    fn delete_row(row: &MIB_UNICASTIPADDRESS_ROW) -> io::Result<()> {
        // SAFETY: `row` came from GetUnicastIpAddressTable.
        let result = unsafe { DeleteUnicastIpAddressEntry(&raw const *row) };
        if result != ERROR_NOT_FOUND {
            check(result)?;
        }
        Ok(())
    }

    fn delete_added(index: u32, ip: IpAddr) -> io::Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is valid.
        unsafe { InitializeUnicastIpAddressEntry(&raw mut row) };
        row.InterfaceIndex = index;
        match ip {
            IpAddr::V4(ip) => {
                row.Address.Ipv4.sin_family = AF_INET;
                row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            }
            IpAddr::V6(ip) => {
                row.Address.Ipv6.sin_family = AF_INET6;
                row.Address.Ipv6.sin_addr.u.Byte = ip.octets();
            }
        }
        // SAFETY: `row` carries InterfaceIndex and Address.
        let result = unsafe { DeleteUnicastIpAddressEntry(&raw const row) };
        if result != ERROR_NOT_FOUND {
            check(result)?;
        }
        Ok(())
    }

    fn add_address(index: u32, network: IpNet) -> io::Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is valid.
        unsafe { InitializeUnicastIpAddressEntry(&raw mut row) };
        row.InterfaceIndex = index;
        row.OnLinkPrefixLength = network.prefix_len();
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        match network.addr() {
            IpAddr::V4(ip) => {
                row.Address.Ipv4.sin_family = AF_INET;
                row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            }
            IpAddr::V6(ip) => {
                row.Address.Ipv6.sin_family = AF_INET6;
                row.Address.Ipv6.sin_addr.u.Byte = ip.octets();
            }
        }
        // SAFETY: `row` is initialized above.
        check(unsafe { CreateUnicastIpAddressEntry(&raw const row) })
    }

    fn restore_row(row: &MIB_UNICASTIPADDRESS_ROW) -> io::Result<()> {
        let mut fresh = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `fresh` is valid.
        unsafe { InitializeUnicastIpAddressEntry(&raw mut fresh) };
        fresh.Address = row.Address;
        fresh.InterfaceIndex = row.InterfaceIndex;
        fresh.OnLinkPrefixLength = row.OnLinkPrefixLength;
        fresh.DadState = IpDadStatePreferred;
        fresh.ValidLifetime = row.ValidLifetime;
        fresh.PreferredLifetime = row.PreferredLifetime;
        fresh.SkipAsSource = row.SkipAsSource;
        // SAFETY: `fresh` is initialized above.
        check(unsafe { CreateUnicastIpAddressEntry(&raw const fresh) })
    }

    pub fn adapter_exists(name: &str) -> io::Result<bool> {
        const FLAGS: u32 = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_INCLUDE_ALL_INTERFACES;
        let mut size: u32 = 15000;
        let mut buf = vec![0u64; size as usize / 8 + 1];
        for _ in 0..4 {
            // SAFETY: `buf` is 8-aligned and holds at least `size` bytes.
            let result = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    FLAGS,
                    ptr::null(),
                    buf.as_mut_ptr().cast(),
                    &raw mut size,
                )
            };
            if result == ERROR_BUFFER_OVERFLOW {
                buf.resize(size as usize / 8 + 1, 0);
                continue;
            }
            check(result)?;
            let mut next = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !next.is_null() {
                // SAFETY: `next` points within `buf`.
                let adapter = unsafe { &*next };
                if !adapter.FriendlyName.is_null() {
                    let mut len = 0usize;
                    // SAFETY: `FriendlyName` is NUL-terminated inside `buf`.
                    let friendly = unsafe {
                        while *adapter.FriendlyName.add(len) != 0 {
                            len += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(
                            adapter.FriendlyName,
                            len,
                        ))
                    };
                    if friendly.eq_ignore_ascii_case(name) {
                        return Ok(true);
                    }
                }
                next = adapter.Next;
            }
            return Ok(false);
        }
        Err(io::Error::other(
            "GetAdaptersAddresses overflowed four buffers",
        ))
    }

    fn interface_addresses(
        index: u32,
        family: ADDRESS_FAMILY,
    ) -> io::Result<Vec<MIB_UNICASTIPADDRESS_ROW>> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        // SAFETY: `table` receives an IP Helper table freed via FreeMibTable.
        let result = unsafe { GetUnicastIpAddressTable(family, &raw mut table) };
        if result == ERROR_NOT_FOUND {
            return Ok(Vec::new());
        }
        check(result)?;
        // SAFETY: `table` is valid until `FreeMibTable`.
        let rows = unsafe {
            let first = (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
            let rows: Vec<_> = std::slice::from_raw_parts(first, (*table).NumEntries as usize)
                .iter()
                .filter(|row| row.InterfaceIndex == index)
                .copied()
                .collect();
            FreeMibTable(table.cast());
            rows
        };
        Ok(rows)
    }

    fn row_ip(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<IpAddr> {
        // SAFETY: `si_family` identifies the active SOCKADDR_INET union variant.
        unsafe {
            match row.Address.si_family {
                AF_INET => Some(IpAddr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => Some(IpAddr::from(row.Address.Ipv6.sin_addr.u.Byte)),
                _ => None,
            }
        }
    }

    #[derive(Debug)]
    struct StepError {
        step: String,
        index: u32,
        source: io::Error,
    }

    impl fmt::Display for StepError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{} on interface {}: {}", self.step, self.index, self.source)
        }
    }

    impl std::error::Error for StepError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.source)
        }
    }

    fn step_error(step: String, index: u32, e: io::Error) -> io::Error {
        io::Error::new(
            e.kind(),
            StepError {
                step,
                index,
                source: e,
            },
        )
    }

    fn check(result: WIN32_ERROR) -> io::Result<()> {
        if result == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(result as i32))
        }
    }

    fn family_name(family: ADDRESS_FAMILY) -> &'static str {
        if family == AF_INET { "IPv4" } else { "IPv6" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wintun_dll_only_resolves_beside_service_exe() {
        let exe = PathBuf::from("/Program Files/Dingo/DingoService.exe");
        let expected = PathBuf::from("/Program Files/Dingo/wintun.dll");
        let found = resolve_wintun_dll_from(Some(&exe), |p| p == expected).unwrap();
        assert_eq!(found, expected);

        let err = resolve_wintun_dll_from(Some(&exe), |_| false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("wintun.dll"));

        let no_exe = resolve_wintun_dll_from(None, |_| true).unwrap_err();
        assert_eq!(no_exe.kind(), io::ErrorKind::NotFound);
    }
}
