//! Optional, privacy-minimal runtime device metadata for `POST /v1/login` and the first
//! authenticated `/v1/events` `heartbeat` on each connection/reconnect.
//!
//! Only non-identifying display/platform attributes are collected (never serial numbers,
//! hardware UUIDs, usernames, or logs). Mobile clients never report the device name or a hardware
//! model identifier (`name: None`, `model_id: None`). `model` is only the generic class on iOS
//! (`iPhone`, `iPad`, `iPod touch`) and the public manufacturer and product model on Android.
//! Collection uses fast native
//! APIs with no external commands and is cached once per process in a `OnceLock` so heartbeats
//! never repeat system calls. Other targets return `None`.

use std::sync::OnceLock;

use crate::types::DeviceInfo;

/// Maximum Unicode scalar characters for `deviceInfo.name` and `deviceInfo.model`.
pub const MAX_DEVICE_LABEL_CHARS: usize = 128;
/// Maximum Unicode scalar characters for `modelId`, `os`, `osVersion`, `arch`, and `appVersion`.
pub const MAX_DEVICE_FIELD_CHARS: usize = 64;

static DEVICE_INFO: OnceLock<Option<DeviceInfo>> = OnceLock::new();

/// Return the cached runtime `DeviceInfo` for the current host, initializing it at most once.
///
/// Returns `None` on unsupported targets or when every field is unavailable/empty after sanitization.
pub fn current() -> Option<&'static DeviceInfo> {
    DEVICE_INFO
        .get_or_init(collect_platform_device_info)
        .as_ref()
}

/// Return the already-initialized cached `DeviceInfo` without triggering collection.
///
/// Returns `None` if `current()` has not yet run; `Some(None)` if it ran and produced no fields.
pub(crate) fn cached_if_initialized() -> Option<Option<&'static DeviceInfo>> {
    DEVICE_INFO.get().map(Option::as_ref)
}

/// Strip Unicode control characters, trim surrounding whitespace, cap at `max_chars` Unicode
/// scalar values, and drop empty results.
pub fn sanitize_field(raw: Option<&str>, max_chars: usize) -> Option<String> {
    let raw = raw?;
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || max_chars == 0 {
        return None;
    }
    let truncated: String = trimmed.chars().take(max_chars).collect();
    let final_str = truncated.trim_end();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str.to_owned())
    }
}

fn collect_platform_device_info() -> Option<DeviceInfo> {
    #[cfg(target_os = "macos")]
    {
        macos::collect()
    }
    #[cfg(target_os = "ios")]
    {
        ios::collect()
    }
    #[cfg(target_os = "android")]
    {
        android::collect()
    }
    #[cfg(target_os = "windows")]
    {
        windows::collect()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        target_os = "windows"
    )))]
    {
        None
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "windows",
    test
))]
fn build_device_info(
    name: Option<String>,
    model: Option<String>,
    model_id: Option<String>,
    os: Option<String>,
    os_version: Option<String>,
    arch: Option<String>,
    app_version: Option<String>,
) -> Option<DeviceInfo> {
    DeviceInfo {
        name,
        model,
        model_id,
        os,
        os_version,
        arch,
        app_version,
    }
    .sanitize()
}

/// Reduce an Apple hardware identifier (e.g. `iPad13,4`) to its generic device class. The
/// identifier itself is never reported. Unrecognized values (including a simulator's host
/// architecture) return `None`.
#[cfg(any(target_os = "ios", test))]
fn ios_device_class(identifier: &str) -> Option<&'static str> {
    [
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("iPod", "iPod touch"),
    ]
    .into_iter()
    .find_map(|(prefix, class)| identifier.starts_with(prefix).then_some(class))
}

/// Accept a simulator runtime version (e.g. `26.3.1`) only when it is one to three dot-separated
/// decimal numbers, so that a missing or malformed value falls back to the native query.
#[cfg(any(all(target_os = "ios", target_abi = "sim"), test))]
fn simulator_runtime_version(raw: Option<&str>) -> Option<String> {
    let version = raw?.trim();
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    (version.len() <= MAX_DEVICE_FIELD_CHARS
        && version.split('.').count() <= 3
        && version.split('.').all(numeric))
    .then(|| version.to_owned())
}

/// Build privacy-minimal iOS `DeviceInfo`: `model` is the generic device class only; device name
/// and modelId are strictly omitted.
#[cfg(any(target_os = "ios", test))]
pub(crate) fn build_ios_device_info(
    device_class: Option<&str>,
    os_version: Option<String>,
    arch: Option<String>,
    app_version: Option<String>,
) -> Option<DeviceInfo> {
    build_device_info(
        None,
        device_class.map(str::to_owned),
        None,
        Some("iOS".to_owned()),
        os_version,
        arch,
        app_version,
    )
}

/// Build privacy-minimal Android `DeviceInfo`: `model` is the public manufacturer and product
/// model; device name and modelId are strictly omitted.
#[cfg(any(target_os = "android", test))]
pub(crate) fn build_android_device_info(
    manufacturer: Option<&str>,
    product: Option<&str>,
    os_version: Option<String>,
    arch: Option<String>,
    app_version: Option<String>,
) -> Option<DeviceInfo> {
    build_device_info(
        None,
        combine_hardware_model(manufacturer, product),
        None,
        Some("Android".to_owned()),
        os_version,
        arch,
        app_version,
    )
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "windows",
    test
))]
fn normalize_arch(raw: &str) -> &str {
    match raw {
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn strip_local_suffix(host: &str) -> &str {
    let bytes = host.as_bytes();
    if bytes.len() > 6 && bytes[bytes.len() - 6..].eq_ignore_ascii_case(b".local") {
        &host[..host.len() - 6]
    } else {
        host
    }
}

#[cfg(any(target_os = "macos", test))]
fn decode_ioreg_product_bytes(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Conservative fallback mapping from legacy/Intel `hw.model` prefixes (e.g. `MacBookPro18,2`)
/// when the Apple Silicon `IODeviceTree:/product` `product-name` property is unavailable.
///
/// Ambiguous `Mac<major>,<minor>` identifiers intentionally return `None` rather than guessing.
#[cfg(any(target_os = "macos", test))]
fn model_name_from_id(model_id: &str) -> Option<&'static str> {
    const PREFIXES: &[(&str, &str)] = &[
        ("MacBookPro", "MacBook Pro"),
        ("MacBookAir", "MacBook Air"),
        ("MacBook", "MacBook"),
        ("iMacPro", "iMac Pro"),
        ("iMac", "iMac"),
        ("MacStudio", "Mac Studio"),
        ("Macmini", "Mac mini"),
        ("MacPro", "Mac Pro"),
        ("Xserve", "Xserve"),
    ];
    for &(prefix, label) in PREFIXES {
        if let Some(rest) = model_id.strip_prefix(prefix)
            && (rest.is_empty() || rest.as_bytes()[0].is_ascii_digit())
        {
            return Some(label);
        }
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn apple_sysctl_string(name: &std::ffi::CStr) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr;

    const MAX_SYSCTL_BYTES: usize = 512;

    let mut len: libc::size_t = 0;
    // SAFETY: Querying required byte length with NULL `oldp` and valid `oldlenp`.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            ptr::null_mut(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > MAX_SYSCTL_BYTES {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is writable for `len` bytes; `sysctlbyname` updates `len` to bytes written.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(target_os = "android")]
mod android {
    use std::ffi::{CStr, c_char};

    use super::{build_android_device_info, normalize_arch};
    use crate::types::DeviceInfo;

    pub(super) fn collect() -> Option<DeviceInfo> {
        // Public build properties shared by every unit of a product; never the user-assigned name.
        let manufacturer = system_property(c"ro.product.manufacturer");
        let product = system_property(c"ro.product.model");
        let os_version = system_property(c"ro.build.version.release");
        let arch = Some(normalize_arch(std::env::consts::ARCH).to_owned());
        let app_version = crate::runtime_bundle_short_version();
        build_android_device_info(
            manufacturer.as_deref(),
            product.as_deref(),
            os_version,
            arch,
            app_version,
        )
    }

    fn system_property(name: &CStr) -> Option<String> {
        let mut buf = [0 as c_char; libc::PROP_VALUE_MAX as usize];
        // SAFETY: `name` is NUL-terminated and `buf` holds `PROP_VALUE_MAX` bytes, the most
        // `__system_property_get` writes, including the terminating NUL.
        let len = unsafe { libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr()) };
        if len <= 0 {
            return None;
        }
        // SAFETY: a successful call leaves a NUL-terminated string in `buf`.
        let value = unsafe { CStr::from_ptr(buf.as_ptr()) };
        value.to_str().ok().map(str::to_owned)
    }
}

#[cfg(target_os = "ios")]
mod ios {
    use super::{apple_sysctl_string, build_ios_device_info, ios_device_class, normalize_arch};
    use crate::types::DeviceInfo;

    /// The simulator's `kern.osproductversion` is the host macOS version; the simulated iOS
    /// version is in the environment. Devices only use the native query.
    fn os_version() -> Option<String> {
        #[cfg(target_abi = "sim")]
        if let Some(version) = super::simulator_runtime_version(
            std::env::var("SIMULATOR_RUNTIME_VERSION").ok().as_deref(),
        ) {
            return Some(version);
        }
        apple_sysctl_string(c"kern.osproductversion")
    }

    pub(super) fn collect() -> Option<DeviceInfo> {
        // The simulator's `hw.machine` is the host architecture; it names the simulated device in
        // the environment instead. Only the generic class leaves this function.
        let identifier = std::env::var("SIMULATOR_MODEL_IDENTIFIER")
            .ok()
            .or_else(|| apple_sysctl_string(c"hw.machine"));
        let device_class = identifier.as_deref().and_then(ios_device_class);
        let os_version = os_version();
        let arch = Some(normalize_arch(std::env::consts::ARCH).to_owned());
        let app_version = crate::runtime_bundle_short_version();
        build_ios_device_info(device_class, os_version, arch, app_version)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_char, c_void};
    use std::ptr;

    use core_foundation::base::{CFAllocatorRef, CFType, CFTypeRef, TCFType, kCFAllocatorDefault};
    use core_foundation::data::CFData;
    use core_foundation::string::{CFString, CFStringRef};

    use super::{
        apple_sysctl_string, build_device_info, decode_ioreg_product_bytes, model_name_from_id,
        normalize_arch, strip_local_suffix,
    };
    use crate::types::DeviceInfo;

    const MAX_SYSCTL_BYTES: usize = 512;
    const MAX_CFSTRING_UTF16_UNITS: usize = 4096;
    const MAX_HOSTNAME_BYTES: usize = 512;
    const IO_MAIN_PORT_DEFAULT: u32 = 0;

    unsafe extern "C" {
        fn SCDynamicStoreCopyComputerName(
            store: *const c_void,
            name_encoding: *mut u32,
        ) -> CFStringRef;

        fn IORegistryEntryFromPath(main_port: u32, path: *const c_char) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: CFStringRef,
            allocator: CFAllocatorRef,
            options: u32,
        ) -> CFTypeRef;
        fn IOObjectRelease(object: u32) -> i32;
    }

    pub(super) fn collect() -> Option<DeviceInfo> {
        let name = computer_name().or_else(hostname_fallback);
        let model_id = apple_sysctl_string(c"hw.model");
        let model = ioreg_product_name()
            .or_else(|| model_id.as_deref().and_then(model_name_from_id).map(str::to_owned));
        let os = Some("macOS".to_owned());
        let os_version = apple_sysctl_string(c"kern.osproductversion");
        let arch = apple_sysctl_string(c"hw.machine")
            .or_else(|| Some(normalize_arch(std::env::consts::ARCH).to_owned()));
        let app_version = crate::runtime_bundle_short_version();

        build_device_info(name, model, model_id, os, os_version, arch, app_version)
    }

    fn computer_name() -> Option<String> {
        // SAFETY: Passing NULL store and NULL encoding is explicitly supported by
        // SystemConfiguration; the returned CFStringRef follows the Copy Rule and must be released.
        let raw = unsafe { SCDynamicStoreCopyComputerName(ptr::null(), ptr::null_mut()) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a non-null owned CFStringRef from `SCDynamicStoreCopyComputerName`.
        let cf_str = unsafe { CFString::wrap_under_create_rule(raw) };
        let utf16_len = usize::try_from(cf_str.char_len()).ok()?;
        if utf16_len == 0 || utf16_len > MAX_CFSTRING_UTF16_UNITS {
            return None;
        }
        Some(cf_str.to_string())
    }

    fn hostname_fallback() -> Option<String> {
        let mut buf = [0u8; MAX_HOSTNAME_BYTES];
        // SAFETY: `buf` is a valid writable buffer of `MAX_HOSTNAME_BYTES` bytes.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<c_char>(), buf.len() - 1) };
        if rc != 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len() - 1);
        let raw = std::str::from_utf8(&buf[..end]).ok()?;
        let stripped = strip_local_suffix(raw.trim());
        if stripped.is_empty() {
            None
        } else {
            Some(stripped.to_owned())
        }
    }

    fn ioreg_product_name() -> Option<String> {
        struct IoObjectGuard(u32);
        impl Drop for IoObjectGuard {
            fn drop(&mut self) {
                if self.0 != 0 {
                    // SAFETY: `self.0` is an owned IOKit registry entry handle.
                    unsafe {
                        let _ = IOObjectRelease(self.0);
                    }
                }
            }
        }

        // SAFETY: `c"IODeviceTree:/product"` is a valid NUL-terminated path; returns 0 on failure
        // or an owned `io_registry_entry_t` released via `IoObjectGuard`.
        let entry = unsafe {
            IORegistryEntryFromPath(IO_MAIN_PORT_DEFAULT, c"IODeviceTree:/product".as_ptr())
        };
        if entry == 0 {
            return None;
        }
        let _guard = IoObjectGuard(entry);

        let key = CFString::from_static_string("product-name");
        // SAFETY: `entry` and `key` are valid; returns NULL or an owned CFTypeRef (Create Rule).
        let prop_ref = unsafe {
            IORegistryEntryCreateCFProperty(
                entry,
                key.as_concrete_TypeRef(),
                kCFAllocatorDefault,
                0,
            )
        };
        if prop_ref.is_null() {
            return None;
        }
        // SAFETY: `prop_ref` is a non-null owned CFTypeRef.
        let prop = unsafe { CFType::wrap_under_create_rule(prop_ref) };
        if let Some(data) = prop.downcast::<CFData>() {
            let bytes = data.bytes();
            if bytes.len() > MAX_SYSCTL_BYTES {
                return None;
            }
            return decode_ioreg_product_bytes(bytes);
        }
        if let Some(cf_str) = prop.downcast::<CFString>() {
            let utf16_len = usize::try_from(cf_str.char_len()).ok()?;
            if utf16_len == 0 || utf16_len > MAX_CFSTRING_UTF16_UNITS {
                return None;
            }
            return Some(cf_str.to_string());
        }
        None
    }
}

#[cfg(any(target_os = "windows", target_os = "android", test))]
fn is_placeholder_hardware_value(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase();
    normalized.is_empty()
        || matches!(
            normalized.as_str(),
            "to be filled by o.e.m."
                | "to be filled by oem"
                | "system product name"
                | "system manufacturer"
                | "base board product name"
                | "default string"
                | "not specified"
                | "not available"
                | "n/a"
                | "none"
                | "unknown"
                | "invalid"
                | "o.e.m."
                | "oem"
        )
}

#[cfg(any(target_os = "windows", target_os = "android", test))]
fn combine_hardware_model(manufacturer: Option<&str>, product: Option<&str>) -> Option<String> {
    let prod = product
        .map(str::trim)
        .filter(|s| !is_placeholder_hardware_value(s))?;
    let mfg = manufacturer
        .map(str::trim)
        .filter(|s| !is_placeholder_hardware_value(s));
    match mfg {
        Some(m) if !prod.to_ascii_lowercase().contains(&m.to_ascii_lowercase()) => {
            Some(format!("{m} {prod}"))
        }
        _ => Some(prod.to_owned()),
    }
}

#[cfg(any(target_os = "windows", test))]
fn format_windows_os_version(
    major: Option<u32>,
    minor: Option<u32>,
    build: Option<u32>,
    ubr: Option<u32>,
    display_version: Option<&str>,
) -> Option<String> {
    let build = build?;
    let release = if build >= 22_000 {
        "11".to_owned()
    } else if major.unwrap_or(10) == 10 {
        "10".to_owned()
    } else {
        format!("{}.{}", major.unwrap_or(0), minor.unwrap_or(0))
    };
    let build_str = match ubr {
        Some(rev) => format!("{build}.{rev}"),
        None => build.to_string(),
    };
    match display_version.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dv) => Some(format!("{release} {dv} ({build_str})")),
        None => Some(format!("{release} ({build_str})")),
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
    };
    use windows_sys::Win32::System::SystemInformation::{
        COMPUTER_NAME_FORMAT, ComputerNameDnsHostname, ComputerNamePhysicalDnsHostname,
        GetComputerNameExW,
    };

    use super::{
        build_device_info, combine_hardware_model, format_windows_os_version, normalize_arch,
        strip_local_suffix,
    };
    use crate::types::DeviceInfo;

    const MAX_COMPUTER_NAME_UNITS: usize = 512;
    const MAX_REG_STRING_BYTES: usize = 1024;

    pub(super) fn collect() -> Option<DeviceInfo> {
        let name = computer_name(ComputerNamePhysicalDnsHostname)
            .or_else(|| computer_name(ComputerNameDnsHostname));

        let bios_subkey = r"HARDWARE\DESCRIPTION\System\BIOS";
        let manufacturer = reg_sz(bios_subkey, "SystemManufacturer");
        let product = reg_sz(bios_subkey, "SystemProductName");
        let model = combine_hardware_model(manufacturer.as_deref(), product.as_deref());

        let cv_subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let major = reg_dword(cv_subkey, "CurrentMajorVersionNumber");
        let minor = reg_dword(cv_subkey, "CurrentMinorVersionNumber");
        let build = reg_sz(cv_subkey, "CurrentBuildNumber")
            .and_then(|s| s.trim().parse::<u32>().ok());
        let ubr = reg_dword(cv_subkey, "UBR");
        let display_version = reg_sz(cv_subkey, "DisplayVersion");
        let os_version =
            format_windows_os_version(major, minor, build, ubr, display_version.as_deref());

        let os = Some("Windows".to_owned());
        let arch = Some(normalize_arch(std::env::consts::ARCH).to_owned());
        let app_version = crate::runtime_bundle_short_version();

        build_device_info(name, model, None, os, os_version, arch, app_version)
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn computer_name(format: COMPUTER_NAME_FORMAT) -> Option<String> {
        let mut len: u32 = 0;
        let _ = unsafe { GetComputerNameExW(format, null_mut(), &mut len) };
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if err != ERROR_MORE_DATA || len == 0 || (len as usize) > MAX_COMPUTER_NAME_UNITS {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let ok = unsafe { GetComputerNameExW(format, buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return None;
        }
        let used = (len as usize).min(buf.len());
        let end = buf[..used].iter().position(|&c| c == 0).unwrap_or(used);
        let text = String::from_utf16(&buf[..end]).ok()?;
        let stripped = strip_local_suffix(text.trim());
        if stripped.is_empty() {
            None
        } else {
            Some(stripped.to_owned())
        }
    }

    fn reg_sz(subkey: &str, value: &str) -> Option<String> {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value);
        let mut byte_len: u32 = 0;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut byte_len,
            )
        };
        if status != ERROR_SUCCESS || byte_len == 0 || (byte_len as usize) > MAX_REG_STRING_BYTES {
            return None;
        }
        let units = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; units];
        let mut cap_bytes = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut cap_bytes,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let used_units = ((cap_bytes as usize) / 2).min(buf.len());
        let end = buf[..used_units]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(used_units);
        let text = String::from_utf16(&buf[..end]).ok()?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn reg_dword(subkey: &str, value: &str) -> Option<u32> {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value);
        let mut data: u32 = 0;
        let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut data as *mut u32).cast::<c_void>(),
                &mut byte_len,
            )
        };
        if status == ERROR_SUCCESS && byte_len == std::mem::size_of::<u32>() as u32 {
            Some(data)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn android_device_info_reports_product_model_without_name_or_model_id() {
        let info = build_android_device_info(
            Some("Google"),
            Some("Pixel 8"),
            Some("15".to_owned()),
            Some("arm64".to_owned()),
            Some("1.6.5".to_owned()),
        )
        .expect("android device info");
        assert_eq!(info.name, None);
        assert_eq!(info.model.as_deref(), Some("Google Pixel 8"));
        assert_eq!(info.model_id, None);
        assert_eq!(info.os.as_deref(), Some("Android"));
        assert_eq!(info.os_version.as_deref(), Some("15"));
        assert_eq!(info.arch.as_deref(), Some("arm64"));
        assert_eq!(info.app_version.as_deref(), Some("1.6.5"));

        let unknown = build_android_device_info(Some("unknown"), Some(""), None, None, None)
            .expect("android device info");
        assert_eq!(unknown.model, None);
        assert_eq!(unknown.os_version, None);
    }

    #[test]
    fn ios_device_info_reports_only_the_generic_device_class() {
        assert_eq!(ios_device_class("iPhone17,1"), Some("iPhone"));
        assert_eq!(ios_device_class("iPad13,4"), Some("iPad"));
        assert_eq!(ios_device_class("iPod9,1"), Some("iPod touch"));
        assert_eq!(ios_device_class("arm64"), None);
        assert_eq!(ios_device_class(""), None);

        let info = build_ios_device_info(
            ios_device_class("iPad13,4"),
            Some("18.2".to_owned()),
            Some("arm64".to_owned()),
            Some("1.6.1".to_owned()),
        )
        .expect("ios device info");
        assert_eq!(info.name, None);
        assert_eq!(info.model.as_deref(), Some("iPad"));
        assert_eq!(info.model_id, None);
        assert_eq!(info.os.as_deref(), Some("iOS"));
        assert_eq!(info.os_version.as_deref(), Some("18.2"));
        assert_eq!(info.arch.as_deref(), Some("arm64"));
        assert_eq!(info.app_version.as_deref(), Some("1.6.1"));
    }

    #[test]
    fn simulator_runtime_version_accepts_only_dotted_numbers() {
        for valid in ["26", "26.3", "26.3.1"] {
            assert_eq!(
                simulator_runtime_version(Some(valid)).as_deref(),
                Some(valid)
            );
        }
        assert_eq!(
            simulator_runtime_version(Some(" 18.2\n")).as_deref(),
            Some("18.2")
        );
        let oversized = "1".repeat(MAX_DEVICE_FIELD_CHARS + 1);
        for invalid in [
            "", "  ", ".", "26.", ".3", "26..1", "26.3.1.2", "iOS 26.3", "26.3b", "-1", &oversized,
        ] {
            assert_eq!(
                simulator_runtime_version(Some(invalid)),
                None,
                "{invalid:?}"
            );
        }
        assert_eq!(simulator_runtime_version(None), None);
    }

    #[test]
    fn sanitize_field_strips_controls_trims_and_truncates_by_char() {
        assert_eq!(sanitize_field(None, 64), None);
        assert_eq!(sanitize_field(Some(""), 64), None);
        assert_eq!(sanitize_field(Some("   \t\r\n\0\x1f\x7f\u{0085}  "), 64), None);
        assert_eq!(
            sanitize_field(Some("  Alice\u{2019}s\tMacBook\r\nPro\x00\x7f  "), 128).as_deref(),
            Some("Alice\u{2019}sMacBookPro")
        );

        let cjk = "测试设备".repeat(40);
        let label = sanitize_field(Some(&cjk), MAX_DEVICE_LABEL_CHARS).unwrap();
        assert_eq!(label.chars().count(), MAX_DEVICE_LABEL_CHARS);

        let short = sanitize_field(Some(&cjk), MAX_DEVICE_FIELD_CHARS).unwrap();
        assert_eq!(short.chars().count(), MAX_DEVICE_FIELD_CHARS);

        let padded = format!("{}   extra", "a".repeat(63));
        assert_eq!(
            sanitize_field(Some(&padded), 64).as_deref(),
            Some("a".repeat(63).as_str())
        );
    }

    #[test]
    fn device_info_sanitize_and_serialization_shape() {
        let raw = build_device_info(
            Some(format!("  {}  ", "名".repeat(140))),
            Some(format!("MacBook Pro\n{}", "x".repeat(140))),
            Some(format!("Mac15,7{}", "9".repeat(70))),
            Some("macOS\r\n".to_owned()),
            Some("15.3.1\t".to_owned()),
            Some("arm64\x00".to_owned()),
            Some("1.4.3\x7f".to_owned()),
        )
        .expect("non-empty device info");

        assert_eq!(raw.name.as_ref().unwrap().chars().count(), 128);
        assert_eq!(raw.model.as_ref().unwrap().chars().count(), 128);
        assert_eq!(raw.model_id.as_ref().unwrap().chars().count(), 64);
        assert_eq!(raw.os.as_deref(), Some("macOS"));
        assert_eq!(raw.os_version.as_deref(), Some("15.3.1"));
        assert_eq!(raw.arch.as_deref(), Some("arm64"));
        assert_eq!(raw.app_version.as_deref(), Some("1.4.3"));

        let json = serde_json::to_value(&raw).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 7);
        for key in [
            "name",
            "model",
            "modelId",
            "os",
            "osVersion",
            "arch",
            "appVersion",
        ] {
            assert!(
                obj.get(key).and_then(serde_json::Value::as_str).is_some(),
                "missing {key}"
            );
        }

        let partial = DeviceInfo {
            os: Some("macOS".to_owned()),
            name: Some("\x00\n  ".to_owned()),
            ..DeviceInfo::default()
        }
        .sanitize()
        .unwrap();
        assert_eq!(
            serde_json::to_value(&partial).unwrap(),
            serde_json::json!({ "os": "macOS" })
        );

        let empty = DeviceInfo {
            name: Some("  \t\n ".to_owned()),
            model: Some("\0".to_owned()),
            ..DeviceInfo::default()
        };
        assert_eq!(empty.sanitize(), None);
    }

    #[test]
    fn helpers_handle_model_id_arch_hostname_and_ioreg_bytes() {
        assert_eq!(model_name_from_id("MacBookPro18,2"), Some("MacBook Pro"));
        assert_eq!(model_name_from_id("MacBookAir10,1"), Some("MacBook Air"));
        assert_eq!(model_name_from_id("MacBook10,1"), Some("MacBook"));
        assert_eq!(model_name_from_id("iMacPro1,1"), Some("iMac Pro"));
        assert_eq!(model_name_from_id("iMac21,1"), Some("iMac"));
        assert_eq!(model_name_from_id("MacStudio13,1"), Some("Mac Studio"));
        assert_eq!(model_name_from_id("Macmini9,1"), Some("Mac mini"));
        assert_eq!(model_name_from_id("MacPro7,1"), Some("Mac Pro"));
        assert_eq!(model_name_from_id("Xserve3,1"), Some("Xserve"));
        assert_eq!(model_name_from_id("Mac15,7"), None);
        assert_eq!(model_name_from_id("MacBookProMax"), None);
        assert_eq!(model_name_from_id("Unknown1,1"), None);

        assert_eq!(normalize_arch("aarch64"), "arm64");
        assert_eq!(normalize_arch("x86_64"), "x86_64");

        assert_eq!(strip_local_suffix("studio-mac.local"), "studio-mac");
        assert_eq!(strip_local_suffix("studio-mac.LOCAL"), "studio-mac");
        assert_eq!(strip_local_suffix(".local"), ".local");
        assert_eq!(strip_local_suffix("studio-mac.lan"), "studio-mac.lan");

        assert_eq!(
            decode_ioreg_product_bytes(b"MacBook Pro (16-inch, 2021)\0\0").as_deref(),
            Some("MacBook Pro (16-inch, 2021)")
        );
        assert_eq!(decode_ioreg_product_bytes(b"\0"), None);
        assert_eq!(decode_ioreg_product_bytes(b"\xff\xfe\0"), None);
    }

    #[test]
    fn once_lock_caches_both_some_and_none_without_recomputing() {
        let calls_some = AtomicUsize::new(0);
        let cell_some: OnceLock<Option<DeviceInfo>> = OnceLock::new();
        let a = cell_some.get_or_init(|| {
            calls_some.fetch_add(1, Ordering::SeqCst);
            Some(DeviceInfo {
                os: Some("macOS".to_owned()),
                ..DeviceInfo::default()
            })
        });
        let b = cell_some.get_or_init(|| {
            calls_some.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert_eq!(calls_some.load(Ordering::SeqCst), 1);
        assert!(std::ptr::eq(a.as_ref().unwrap(), b.as_ref().unwrap()));

        let calls_none = AtomicUsize::new(0);
        let cell_none: OnceLock<Option<DeviceInfo>> = OnceLock::new();
        assert!(cell_none
            .get_or_init(|| {
                calls_none.fetch_add(1, Ordering::SeqCst);
                None
            })
            .is_none());
        assert!(cell_none
            .get_or_init(|| {
                calls_none.fetch_add(1, Ordering::SeqCst);
                None
            })
            .is_none());
        assert_eq!(calls_none.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_runtime_device_info_is_populated_bounded_and_cached() {
        let first = current().expect("macOS device_info should be present");
        let second = current().expect("macOS device_info should remain cached");
        assert!(std::ptr::eq(first, second));
        assert!(cached_if_initialized().is_some());

        assert_eq!(first.os.as_deref(), Some("macOS"));
        assert!(first.model_id.as_deref().is_some_and(|v| !v.is_empty()));
        assert!(first.os_version.as_deref().is_some_and(|v| !v.is_empty()));
        assert!(first.arch.as_deref().is_some_and(|v| !v.is_empty()));
        assert_eq!(first.app_version, None);
    }

    #[test]
    fn windows_device_info_helpers_format_and_filter_placeholders() {
        assert_eq!(
            combine_hardware_model(Some("Dell Inc."), Some("XPS 13 9320")).as_deref(),
            Some("Dell Inc. XPS 13 9320")
        );
        assert_eq!(
            combine_hardware_model(Some("Lenovo"), Some("Lenovo ThinkPad X1")).as_deref(),
            Some("Lenovo ThinkPad X1")
        );
        assert_eq!(
            combine_hardware_model(Some("To Be Filled By O.E.M."), Some("Custom PC")).as_deref(),
            Some("Custom PC")
        );
        assert_eq!(
            combine_hardware_model(Some("ASUS"), Some("System Product Name")),
            None
        );
        assert_eq!(combine_hardware_model(None, Some("Default string")), None);

        assert_eq!(
            format_windows_os_version(Some(10), Some(0), Some(26100), Some(2605), Some("24H2"))
                .as_deref(),
            Some("11 24H2 (26100.2605)")
        );
        assert_eq!(
            format_windows_os_version(Some(10), Some(0), Some(22000), None, None).as_deref(),
            Some("11 (22000)")
        );
        assert_eq!(
            format_windows_os_version(Some(10), Some(0), Some(19045), Some(5011), Some("22H2"))
                .as_deref(),
            Some("10 22H2 (19045.5011)")
        );
        assert_eq!(
            format_windows_os_version(Some(10), Some(0), None, Some(1), Some("24H2")),
            None
        );
    }
}
