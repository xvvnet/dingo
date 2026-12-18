//! Dingo NSH native module (`dingo-native`).
//!
//! Exports `Dingo.request(json: string): Promise<string>` to TSX, bridging
//! cloud-managed account auth, signed Ed25519 config sync, Keychain device
//! credentials, opt-in aggregate traffic reporting, opt-in session TCP diagnostics,
//! and macOS Network Extension tunnel control via `platform/macos/DingoHost.m`.

pub mod api;
pub mod config;
pub mod device_info;
pub mod host;
pub mod i18n;
pub mod operator;
pub mod service;
pub mod storage;
pub mod telemetry;
pub mod types;
pub mod windows_update;

use std::path::PathBuf;
use std::sync::OnceLock;

use nsh_core::prelude::*;

use crate::operator::{OperatorManager, attach_server_meta};
use crate::types::Snapshot;

const DEFAULT_USER_AGENT: &str = "Dingo/dev";
const MAX_SHORT_VERSION_BYTES: usize = 256;

static USER_AGENT: OnceLock<String> = OnceLock::new();
static MANAGER: OnceLock<OperatorManager> = OnceLock::new();

/// Shared HTTP / WebSocket `User-Agent` resolved once at runtime from the platform app metadata
/// (Apple main bundle `CFBundleShortVersionString` or Windows executable `VS_VERSION_INFO`
/// `ProductVersion`/`FileVersion`), falling back to `Dingo/dev` when unbundled, unsupported, or
/// invalid.
///
/// The returned string is guaranteed to contain only printable ASCII characters without whitespace,
/// so it is always a valid HTTP header value.
pub fn user_agent() -> &'static str {
    USER_AGENT
        .get_or_init(|| format_user_agent(runtime_bundle_short_version().as_deref()))
        .as_str()
}

fn sanitize_short_version(raw_version: Option<&str>) -> Option<String> {
    let version = raw_version.map(str::trim).filter(|v| !v.is_empty())?;
    if version.len() > MAX_SHORT_VERSION_BYTES || !version.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(version.to_owned())
}

fn format_user_agent(raw_version: Option<&str>) -> String {
    match sanitize_short_version(raw_version) {
        Some(version) => format!("Dingo/{version}"),
        None => DEFAULT_USER_AGENT.to_owned(),
    }
}

pub(crate) fn runtime_bundle_short_version() -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        apple_bundle::main_bundle_short_version()
    }
    #[cfg(target_os = "windows")]
    {
        windows_version::executable_version()
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
    {
        None
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple_bundle {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::bundle::{
        CFBundle, CFBundleGetInfoDictionary, CFBundleGetMainBundle, CFBundleRef,
    };
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;

    use super::MAX_SHORT_VERSION_BYTES;

    pub(super) fn main_bundle_short_version() -> Option<String> {
        // `CFBundle::main_bundle` in `core-foundation` 0.10.1 omits a null check and panics via
        // `wrap_under_get_rule` when `CFBundleGetMainBundle` returns null.
        // SAFETY: Returns a borrowed `CFBundleRef` (or null) valid for the process lifetime.
        let bundle = unsafe { wrap_bundle_under_get_rule(CFBundleGetMainBundle()) }?;
        bundle_short_version(&bundle)
    }

    /// Retain a borrowed `CFBundleRef`, returning `None` for null.
    ///
    /// # Safety
    /// `raw` must be null or a valid borrowed `CFBundleRef`.
    pub(super) unsafe fn wrap_bundle_under_get_rule(raw: CFBundleRef) -> Option<CFBundle> {
        (!raw.is_null()).then(|| unsafe { CFBundle::wrap_under_get_rule(raw) })
    }

    /// Read `CFBundleShortVersionString` from a bundle's unlocalized `Info.plist`.
    pub(super) fn bundle_short_version(bundle: &CFBundle) -> Option<String> {
        // `CFBundle::info_dictionary` in `core-foundation` 0.10.1 also omits a null check.
        // SAFETY: `bundle` is a valid `CFBundleRef`; returns a borrowed `CFDictionaryRef` or null.
        let info_ref = unsafe { CFBundleGetInfoDictionary(bundle.as_concrete_TypeRef()) };
        if info_ref.is_null() {
            return None;
        }
        // SAFETY: `info_ref` is non-null and retained by `wrap_under_get_rule`.
        let info: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_get_rule(info_ref) };
        let key = CFString::from_static_string("CFBundleShortVersionString");
        let cf_str = info.find(key)?.downcast::<CFString>()?;
        let utf16_len = usize::try_from(cf_str.char_len()).ok()?;
        if utf16_len == 0 || utf16_len > MAX_SHORT_VERSION_BYTES {
            return None;
        }
        let value = cf_str.to_string();
        // Guard against embedded-NUL truncation when `CFStringGetCStringPtr` is taken (UTF-8
        // byte length is always >= UTF-16 code unit length) and cap final byte length.
        if value.len() < utf16_len || value.len() > MAX_SHORT_VERSION_BYTES {
            return None;
        }
        Some(value)
    }
}

#[cfg(any(target_os = "windows", test))]
mod windows_version {
    use super::{MAX_SHORT_VERSION_BYTES, sanitize_short_version};

    #[cfg(target_os = "windows")]
    const MAX_VERSION_INFO_BYTES: usize = 16 * 1024 * 1024;
    #[cfg(target_os = "windows")]
    const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;

    pub(super) fn parse_translation_pairs(bytes: &[u8]) -> Vec<(u16, u16)> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| {
                let lang = u16::from_le_bytes([chunk[0], chunk[1]]);
                let codepage = u16::from_le_bytes([chunk[2], chunk[3]]);
                (lang, codepage)
            })
            .collect()
    }

    pub(super) fn decode_utf16_version(units: &[u16]) -> Option<String> {
        let mut end = units.len();
        while end > 0 && units[end - 1] == 0 {
            end -= 1;
        }
        let trimmed = &units[..end];
        if trimmed.is_empty() || trimmed.len() > MAX_SHORT_VERSION_BYTES || trimmed.contains(&0) {
            return None;
        }
        let text = String::from_utf16(trimmed).ok()?;
        sanitize_short_version(Some(&text))
    }

    pub(super) fn format_fixed_version(ms: u32, ls: u32) -> Option<String> {
        let major = (ms >> 16) as u16;
        let minor = (ms & 0xFFFF) as u16;
        let patch = (ls >> 16) as u16;
        let build = (ls & 0xFFFF) as u16;
        if major == 0 && minor == 0 && patch == 0 && build == 0 {
            return None;
        }
        if build == 0 {
            Some(format!("{major}.{minor}.{patch}"))
        } else {
            Some(format!("{major}.{minor}.{patch}.{build}"))
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn executable_version() -> Option<String> {
        let exe = std::env::current_exe().ok()?;
        file_version(&exe)
    }

    #[cfg(target_os = "windows")]
    fn to_wide_null(s: &str) -> Vec<u16> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    #[cfg(target_os = "windows")]
    fn file_version(path: &std::path::Path) -> Option<String> {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null_mut, read_unaligned};

        use windows_sys::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
        };

        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut handle: u32 = 0;
        // SAFETY: `path_w` is NUL-terminated UTF-16.
        let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
        if size == 0 || (size as usize) > MAX_VERSION_INFO_BYTES {
            return None;
        }

        let mut block = vec![0u8; size as usize];
        // SAFETY: `block` is writable for `size` bytes.
        let ok = unsafe {
            GetFileVersionInfoW(
                path_w.as_ptr(),
                handle,
                size,
                block.as_mut_ptr().cast::<c_void>(),
            )
        };
        if ok == 0 {
            return None;
        }

        let mut translations = Vec::new();
        let trans_query = to_wide_null(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut c_void = null_mut();
        let mut trans_bytes: u32 = 0;
        // SAFETY: `block` holds valid version info returned by `GetFileVersionInfoW`.
        if unsafe {
            VerQueryValueW(
                block.as_ptr().cast::<c_void>(),
                trans_query.as_ptr(),
                &mut trans_ptr,
                &mut trans_bytes,
            )
        } != 0
            && !trans_ptr.is_null()
            && (trans_bytes as usize) <= block.len()
        {
            // SAFETY: `VerQueryValueW` returns a byte length for `\VarFileInfo\Translation`.
            let slice =
                unsafe { std::slice::from_raw_parts(trans_ptr.cast::<u8>(), trans_bytes as usize) };
            translations = parse_translation_pairs(slice);
        }
        // Append common Unicode fallbacks when no translation entry is declared.
        for fallback in [(0x0409u16, 0x04B0u16), (0x0000u16, 0x04B0u16)] {
            if !translations.contains(&fallback) {
                translations.push(fallback);
            }
        }

        for field in ["ProductVersion", "FileVersion"] {
            for &(lang, codepage) in &translations {
                let query = to_wide_null(&format!(
                    r"\StringFileInfo\{lang:04x}{codepage:04x}\{field}"
                ));
                let mut val_ptr: *mut c_void = null_mut();
                let mut val_units: u32 = 0;
                // SAFETY: `block` stays alive for the lifetime of `val_ptr`.
                let found = unsafe {
                    VerQueryValueW(
                        block.as_ptr().cast::<c_void>(),
                        query.as_ptr(),
                        &mut val_ptr,
                        &mut val_units,
                    )
                };
                if found != 0 && !val_ptr.is_null() && val_units > 0 {
                    let units = (val_units as usize).min(block.len() / 2);
                    // SAFETY: `VerQueryValueW` returns UTF-16 code unit count for `StringFileInfo`.
                    let mut copy = Vec::with_capacity(units);
                    for i in 0..units {
                        // SAFETY: Reads within the `units`-element UTF-16 buffer returned by Win32.
                        copy.push(unsafe { read_unaligned(val_ptr.cast::<u16>().add(i)) });
                    }
                    if let Some(version) = decode_utf16_version(&copy) {
                        return Some(version);
                    }
                }
            }
        }

        let root_query = to_wide_null(r"\");
        let mut fixed_ptr: *mut c_void = null_mut();
        let mut fixed_bytes: u32 = 0;
        // SAFETY: Querying root `VS_FIXEDFILEINFO` from `block`.
        if unsafe {
            VerQueryValueW(
                block.as_ptr().cast::<c_void>(),
                root_query.as_ptr(),
                &mut fixed_ptr,
                &mut fixed_bytes,
            )
        } != 0
            && !fixed_ptr.is_null()
            && (fixed_bytes as usize) >= std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            // SAFETY: Buffer size verified to cover `VS_FIXEDFILEINFO`.
            let fixed = unsafe { read_unaligned(fixed_ptr.cast::<VS_FIXEDFILEINFO>()) };
            if fixed.dwSignature == VS_FFI_SIGNATURE {
                return format_fixed_version(fixed.dwProductVersionMS, fixed.dwProductVersionLS)
                    .or_else(|| format_fixed_version(fixed.dwFileVersionMS, fixed.dwFileVersionLS));
            }
        }

        None
    }
}

/// Initialize or retrieve the global `OperatorManager` on a background worker thread.
///
/// Must NOT be called on the UI/engine thread because initialization performs disk I/O and
/// macOS Keychain lookups. The engine-thread `nsh_core::data_dir()` value is captured cheaply
/// on the engine thread first and passed in here.
fn global_manager_on_worker(nsh_data_dir: Option<PathBuf>) -> &'static OperatorManager {
    MANAGER.get_or_init(|| OperatorManager::new_default(nsh_data_dir))
}

/// Register the `dingo-native` module exports for TSX (`import { Dingo } from "dingo-native"`).
#[native_module("dingo-native")]
fn native(registry: &mut Registry) {
    registry.module::<Dingo>();
}

/// Native Dingo control plane and macOS tunnel bridge.
#[module]
pub struct Dingo;

#[module]
impl Dingo {
    /// Download a verified update or request installation after confirmation.
    pub async fn windows_update(action: String) -> String {
        #[cfg(not(target_arch = "wasm32"))]
        {
            blocking(move || crate::windows_update::request(&action))
                .await
                .unwrap_or_else(|_| r#"{"ok":false,"error":"Update worker stopped."}"#.to_owned())
        }
        #[cfg(target_arch = "wasm32")]
        {
            crate::windows_update::request(&action)
        }
    }

    /// Execute a JSON request (`{"action": ...}`) and resolve with a JSON `Snapshot`.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and macOS NetworkExtension
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords,
    /// raw YAML configurations, or raw diagnostic connection records to JavaScript.
    pub async fn request(payload: String) -> String {
        // Only resolve NSH's data_dir handle on the engine thread (no disk or Keychain I/O here).
        let nsh_data_dir = nsh_core::data_dir();

        #[cfg(not(target_arch = "wasm32"))]
        {
            let locale = crate::i18n::Locale::from_request_json(&payload);
            match blocking(move || {
                let manager = global_manager_on_worker(nsh_data_dir);
                manager.handle_request_json(&payload)
            })
            .await
            {
                Ok(json) => json,
                Err(_) => {
                    let meta = MANAGER
                        .get()
                        .map(OperatorManager::cached_server_meta)
                        .unwrap_or_default();
                    let snap = Snapshot::error_snapshot(
                        !meta.server_url.is_empty(),
                        "Dingo background worker task terminated unexpectedly.",
                    );
                    attach_server_meta(&snap.to_json_string(), &meta, locale)
                }
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let manager = global_manager_on_worker(nsh_data_dir);
            manager.handle_request_json(&payload)
        }
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn format_user_agent_accepts_valid_versions_and_trims() {
        assert_eq!(format_user_agent(Some("1.4.2")), "Dingo/1.4.2");
        assert_eq!(
            format_user_agent(Some("  2.0.0-beta.1+build.9  ")),
            "Dingo/2.0.0-beta.1+build.9"
        );
        let max_len = "a".repeat(MAX_SHORT_VERSION_BYTES);
        assert_eq!(format_user_agent(Some(&max_len)), format!("Dingo/{max_len}"));
        assert!(HeaderValue::from_str(&format_user_agent(Some("1.4.2"))).is_ok());
    }

    #[test]
    fn format_user_agent_falls_back_on_missing_or_invalid_values() {
        let too_long = "a".repeat(MAX_SHORT_VERSION_BYTES + 1);
        let cases = [
            None,
            Some(""),
            Some("   \t\r\n  "),
            Some("1.0 2"),
            Some("1.0\t2"),
            Some("1.0\r\nX-Injected: 1"),
            Some("1.0\n2"),
            Some("1.0\0evil"),
            Some("1.0\x7f"),
            Some("1.0测试"),
            Some(&too_long),
        ];
        for case in cases {
            let ua = format_user_agent(case);
            assert_eq!(ua, DEFAULT_USER_AGENT, "case={case:?}");
            assert!(HeaderValue::from_str(&ua).is_ok());
        }
    }

    #[test]
    fn windows_version_helpers_parse_translations_utf16_and_fixed_info() {
        let pairs = windows_version::parse_translation_pairs(&[0x09, 0x04, 0xB0, 0x04, 0x00, 0x00]);
        assert_eq!(pairs, vec![(0x0409, 0x04B0)]);

        let ok_units: Vec<u16> = "1.5.0-rc.1\0".encode_utf16().collect();
        assert_eq!(
            windows_version::decode_utf16_version(&ok_units).as_deref(),
            Some("1.5.0-rc.1")
        );
        let embedded_nul: Vec<u16> = "1.5\0.0\0".encode_utf16().collect();
        assert_eq!(windows_version::decode_utf16_version(&embedded_nul), None);
        let whitespace: Vec<u16> = "1.5 0\0".encode_utf16().collect();
        assert_eq!(windows_version::decode_utf16_version(&whitespace), None);

        assert_eq!(windows_version::format_fixed_version(0, 0), None);
        assert_eq!(
            windows_version::format_fixed_version((1 << 16) | 5, 0).as_deref(),
            Some("1.5.0")
        );
        assert_eq!(
            windows_version::format_fixed_version((1 << 16) | 5, (2 << 16) | 11).as_deref(),
            Some("1.5.2.11")
        );
    }

    #[test]
    fn runtime_user_agent_falls_back_when_unbundled_and_caches() {
        let first = user_agent();
        let second = user_agent();
        assert_eq!(first, DEFAULT_USER_AGENT);
        assert!(std::ptr::eq(first, second));
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn apple_bundle_short_version_reads_plist_and_rejects_invalid_entries() {
        use std::fs;

        use core_foundation::bundle::CFBundle;
        use core_foundation::url::CFURL;

        fn read_temp_bundle(plist_body: Option<&str>) -> Option<String> {
            let root = std::env::temp_dir()
                .join(format!("dingo-ua-test-{}.bundle", uuid::Uuid::new_v4()));
            let contents = root.join("Contents");
            fs::create_dir_all(&contents).expect("create temp bundle");
            if let Some(body) = plist_body {
                let plist = format!(
                    concat!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                        "<plist version=\"1.0\"><dict>\n",
                        "<key>CFBundleIdentifier</key><string>net.xvv.dingo.test</string>\n",
                        "{}\n",
                        "</dict></plist>\n",
                    ),
                    body
                );
                fs::write(contents.join("Info.plist"), plist).expect("write Info.plist");
            }

            let url = CFURL::from_path(&root, true).expect("create temp bundle URL");
            let result = CFBundle::new(url)
                .as_ref()
                .and_then(apple_bundle::bundle_short_version);
            let _ = fs::remove_dir_all(&root);
            result
        }

        // Null bundle pointer.
        assert!(
            unsafe { apple_bundle::wrap_bundle_under_get_rule(std::ptr::null_mut()) }.is_none()
        );

        // Missing Info.plist and missing key.
        assert_eq!(read_temp_bundle(None), None);
        assert_eq!(read_temp_bundle(Some("")), None);

        // Valid and trimmed string values.
        assert_eq!(
            format_user_agent(
                read_temp_bundle(Some(
                    "<key>CFBundleShortVersionString</key><string>1.4.2</string>"
                ))
                .as_deref()
            ),
            "Dingo/1.4.2"
        );
        assert_eq!(
            format_user_agent(
                read_temp_bundle(Some(
                    "<key>CFBundleShortVersionString</key><string>  3.1.0-rc.1  </string>"
                ))
                .as_deref()
            ),
            "Dingo/3.1.0-rc.1"
        );

        // Invalid string values.
        for bad in ["", "   ", "1.0 2", "1.0\nX-Test: 1", "1.0测试"] {
            let body = format!("<key>CFBundleShortVersionString</key><string>{bad}</string>");
            assert_eq!(
                format_user_agent(read_temp_bundle(Some(&body)).as_deref()),
                DEFAULT_USER_AGENT,
                "bad={bad:?}"
            );
        }

        // Oversized string value (> MAX_SHORT_VERSION_BYTES).
        let huge = "9".repeat(MAX_SHORT_VERSION_BYTES + 10);
        let huge_body = format!("<key>CFBundleShortVersionString</key><string>{huge}</string>");
        assert_eq!(read_temp_bundle(Some(&huge_body)), None);

        // Non-string plist types must return None without crashing.
        for non_string in [
            "<integer>1</integer>",
            "<real>1.5</real>",
            "<true/>",
            "<array><string>1.0</string></array>",
            "<dict/>",
        ] {
            let body = format!("<key>CFBundleShortVersionString</key>{non_string}");
            assert_eq!(
                read_temp_bundle(Some(&body)),
                None,
                "non_string={non_string}"
            );
        }
    }
}
