//! Optional, privacy-minimal runtime device metadata for `POST /v1/login` and the first
//! authenticated `/v1/events` `heartbeat` on each connection/reconnect.
//!
//! Only non-identifying display/platform attributes are collected (never serial numbers,
//! hardware UUIDs, usernames, or logs). Collection uses fast native macOS APIs with no
//! external commands and is cached once per process in a `OnceLock` so heartbeats never
//! repeat system calls. Non-macOS targets return `None`.

use std::sync::OnceLock;

use crate::types::DeviceInfo;

/// Maximum Unicode scalar characters for `deviceInfo.name` and `deviceInfo.model`.
pub const MAX_DEVICE_LABEL_CHARS: usize = 128;
/// Maximum Unicode scalar characters for `modelId`, `os`, `osVersion`, `arch`, and `appVersion`.
pub const MAX_DEVICE_FIELD_CHARS: usize = 64;

static DEVICE_INFO: OnceLock<Option<DeviceInfo>> = OnceLock::new();

/// Return the cached runtime `DeviceInfo` for the current host, initializing it at most once.
///
/// Returns `None` on non-macOS targets or when every field is unavailable/empty after sanitization.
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
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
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

#[cfg(any(target_os = "macos", test))]
fn normalize_arch(raw: &str) -> &str {
    match raw {
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(any(target_os = "macos", test))]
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

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, c_char, c_void};
    use std::ptr;

    use core_foundation::base::{CFAllocatorRef, CFType, CFTypeRef, TCFType, kCFAllocatorDefault};
    use core_foundation::data::CFData;
    use core_foundation::string::{CFString, CFStringRef};

    use super::{
        build_device_info, decode_ioreg_product_bytes, model_name_from_id, normalize_arch,
        strip_local_suffix,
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
        let model_id = sysctl_string(c"hw.model");
        let model = ioreg_product_name()
            .or_else(|| model_id.as_deref().and_then(model_name_from_id).map(str::to_owned));
        let os = Some("macOS".to_owned());
        let os_version = sysctl_string(c"kern.osproductversion");
        let arch = sysctl_string(c"hw.machine")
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

    fn sysctl_string(name: &CStr) -> Option<String> {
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
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn sanitize_field_strips_controls_trims_and_truncates_by_char() {
        assert_eq!(sanitize_field(None, 64), None);
        assert_eq!(sanitize_field(Some(""), 64), None);
        assert_eq!(sanitize_field(Some("   \t\r\n\0\x1f\x7f\u{0085}  "), 64), None);
        assert_eq!(
            sanitize_field(Some("  Alice\u{2019}s\tMacBook\r\nPro\x00\x7f  "), 128).as_deref(),
            Some("Alice\u{2019}sMacBookPro")
        );

        // Truncates multibyte Unicode characters safely without splitting code points.
        let cjk = "测试设备".repeat(40); // 160 chars
        let label = sanitize_field(Some(&cjk), MAX_DEVICE_LABEL_CHARS).unwrap();
        assert_eq!(label.chars().count(), MAX_DEVICE_LABEL_CHARS);

        let short = sanitize_field(Some(&cjk), MAX_DEVICE_FIELD_CHARS).unwrap();
        assert_eq!(short.chars().count(), MAX_DEVICE_FIELD_CHARS);

        // Trailing space after truncation is trimmed.
        let padded = format!("{}   extra", "a".repeat(63));
        assert_eq!(sanitize_field(Some(&padded), 64).as_deref(), Some("a".repeat(63).as_str()));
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
        for key in ["name", "model", "modelId", "os", "osVersion", "arch", "appVersion"] {
            assert!(obj.get(key).and_then(serde_json::Value::as_str).is_some(), "missing {key}");
        }

        // Absent / empty fields are omitted from JSON; all-empty collapses to None.
        let partial = DeviceInfo {
            os: Some("macOS".to_owned()),
            name: Some("\x00\n  ".to_owned()),
            ..DeviceInfo::default()
        }
        .sanitize()
        .unwrap();
        assert_eq!(serde_json::to_value(&partial).unwrap(), serde_json::json!({ "os": "macOS" }));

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
        assert!(cell_none.get_or_init(|| {
            calls_none.fetch_add(1, Ordering::SeqCst);
            None
        }).is_none());
        assert!(cell_none.get_or_init(|| {
            calls_none.fetch_add(1, Ordering::SeqCst);
            None
        }).is_none());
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
        // Unbundled cargo test binary has no CFBundleShortVersionString.
        assert_eq!(first.app_version, None);

        for (val, max) in [
            (&first.name, MAX_DEVICE_LABEL_CHARS),
            (&first.model, MAX_DEVICE_LABEL_CHARS),
            (&first.model_id, MAX_DEVICE_FIELD_CHARS),
            (&first.os, MAX_DEVICE_FIELD_CHARS),
            (&first.os_version, MAX_DEVICE_FIELD_CHARS),
            (&first.arch, MAX_DEVICE_FIELD_CHARS),
            (&first.app_version, MAX_DEVICE_FIELD_CHARS),
        ] {
            if let Some(s) = val {
                assert!(!s.is_empty());
                assert!(s.chars().count() <= max);
                assert!(!s.chars().any(char::is_control));
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_runtime_device_info_is_none() {
        assert_eq!(current(), None);
        assert_eq!(cached_if_initialized(), Some(None));
    }
}
