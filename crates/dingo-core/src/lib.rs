//! Shared, NSH-free Dingo client control plane (`dingo-core`).
//!
//! Used by both:
//! - `ext/dingo-native` (desktop macOS/Windows/Linux + iOS App via NSH)
//! - `crates/dingo-tunnel-control` (iOS Packet Tunnel Extension staticlib)

pub mod api;
pub mod config;
pub mod coordination;
pub mod device_info;
mod flow_detail;
pub mod host;
pub mod i18n;
pub mod operator;
pub mod probe;
pub mod runtime_log;
pub mod service;
pub mod storage;
pub mod telemetry;
pub mod types;
#[cfg(not(any(target_os = "ios", target_os = "android", target_arch = "wasm32")))]
pub mod update_proxy;

use std::sync::OnceLock;

const DEFAULT_USER_AGENT: &str = "Dingo/dev";
const MAX_SHORT_VERSION_BYTES: usize = 256;

static USER_AGENT: OnceLock<String> = OnceLock::new();
static PRODUCT_VERSION_OVERRIDE: OnceLock<String> = OnceLock::new();
static PRODUCT_BUILD_OVERRIDE: OnceLock<String> = OnceLock::new();

/// Runtime product version (`DingoProductVersion` / `CFBundleShortVersionString` / executable
/// `ProductVersion`) and platform build identifier (`CFBundleVersion`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductInfo {
    pub version: String,
    pub build: String,
}

/// Optional one-time runtime override for the product version string (used by the iOS Tunnel
/// Extension and Android runtime when host metadata is supplied at initialization).
pub fn set_runtime_product_version(raw: &str) {
    if let Some(clean) = sanitize_short_version(Some(raw)) {
        let _ = PRODUCT_VERSION_OVERRIDE.set(clean);
    }
}

/// Optional one-time runtime override for the platform build identifier (e.g. Android `versionCode`).
pub fn set_runtime_product_build(raw: &str) {
    if let Some(clean) = sanitize_short_version(Some(raw)) {
        let _ = PRODUCT_BUILD_OVERRIDE.set(clean);
    }
}

/// Shared HTTP / WebSocket `User-Agent` resolved once at runtime from platform metadata,
/// falling back to `Dingo/dev` when unbundled, unsupported, or invalid.
pub fn user_agent() -> &'static str {
    USER_AGENT
        .get_or_init(|| format_user_agent(runtime_bundle_short_version().as_deref()))
        .as_str()
}

/// Resolve runtime `{version, build}` for `Dingo.request({"action":"productInfo"})`.
///
/// - On Apple (`macos` / `ios`): reads `DingoProductVersion` (falling back to
///   `CFBundleShortVersionString`, then `"dev"`) for `version`, and `CFBundleVersion` (falling back
///   to `""`) for `build`.
/// - On Windows / other: reads executable version (falling back to `"dev"`) and empty `build`.
pub fn product_info() -> ProductInfo {
    let version = runtime_bundle_short_version().unwrap_or_else(|| "dev".to_owned());
    let build = runtime_bundle_build().unwrap_or_default();
    ProductInfo { version, build }
}

pub(crate) fn sanitize_short_version(raw_version: Option<&str>) -> Option<String> {
    let version = raw_version.map(str::trim).filter(|v| !v.is_empty())?;
    if version.len() > MAX_SHORT_VERSION_BYTES || !version.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(version.to_owned())
}

pub(crate) fn format_user_agent(raw_version: Option<&str>) -> String {
    match sanitize_short_version(raw_version) {
        Some(version) => format!("Dingo/{version}"),
        None => DEFAULT_USER_AGENT.to_owned(),
    }
}

pub(crate) fn runtime_bundle_short_version() -> Option<String> {
    if let Some(override_v) = PRODUCT_VERSION_OVERRIDE.get() {
        return Some(override_v.clone());
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        apple_bundle::main_bundle_product_version()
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

pub(crate) fn runtime_bundle_build() -> Option<String> {
    if let Some(override_b) = PRODUCT_BUILD_OVERRIDE.get() {
        return Some(override_b.clone());
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        apple_bundle::main_bundle_build_version()
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        None
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) mod apple_bundle {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::bundle::{
        CFBundle, CFBundleGetInfoDictionary, CFBundleGetMainBundle, CFBundleRef,
    };
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;

    use super::{MAX_SHORT_VERSION_BYTES, sanitize_short_version};

    #[cfg(target_os = "ios")]
    const MAX_INFO_STRING_BYTES: usize = 2048;

    /// Read a string key from the main bundle's unlocalized `Info.plist`.
    #[cfg(target_os = "ios")]
    pub(crate) fn main_bundle_info_string(key_name: &str) -> Option<String> {
        let bundle = unsafe { wrap_bundle_under_get_rule(CFBundleGetMainBundle()) }?;
        bundle_info_string(&bundle, key_name, MAX_INFO_STRING_BYTES)
    }

    pub(super) fn main_bundle_product_version() -> Option<String> {
        let bundle = unsafe { wrap_bundle_under_get_rule(CFBundleGetMainBundle()) }?;
        bundle_product_version(&bundle)
    }

    pub(super) fn main_bundle_build_version() -> Option<String> {
        let bundle = unsafe { wrap_bundle_under_get_rule(CFBundleGetMainBundle()) }?;
        bundle_build_version(&bundle)
    }

    /// Retain a borrowed `CFBundleRef`, returning `None` for null.
    ///
    /// # Safety
    /// `raw` must be null or a valid borrowed `CFBundleRef`.
    pub(super) unsafe fn wrap_bundle_under_get_rule(raw: CFBundleRef) -> Option<CFBundle> {
        (!raw.is_null()).then(|| unsafe { CFBundle::wrap_under_get_rule(raw) })
    }

    pub(crate) fn bundle_info_string(
        bundle: &CFBundle,
        key_name: &str,
        max_bytes: usize,
    ) -> Option<String> {
        let info_ref = unsafe { CFBundleGetInfoDictionary(bundle.as_concrete_TypeRef()) };
        if info_ref.is_null() {
            return None;
        }
        let info: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_get_rule(info_ref) };
        let key = CFString::new(key_name);
        let cf_str = info.find(key)?.downcast::<CFString>()?;
        let utf16_len = usize::try_from(cf_str.char_len()).ok()?;
        if utf16_len == 0 || utf16_len > max_bytes {
            return None;
        }
        let value = cf_str.to_string();
        if value.len() < utf16_len || value.len() > max_bytes {
            return None;
        }
        Some(value)
    }

    /// Read `DingoProductVersion` (preferred on iOS where Apple marketing version is `0.1.0`),
    /// falling back to `CFBundleShortVersionString`.
    pub(super) fn bundle_product_version(bundle: &CFBundle) -> Option<String> {
        if let Some(raw) = bundle_info_string(bundle, "DingoProductVersion", MAX_SHORT_VERSION_BYTES)
            && let Some(clean) = sanitize_short_version(Some(&raw))
        {
            return Some(clean);
        }
        let raw = bundle_info_string(
            bundle,
            "CFBundleShortVersionString",
            MAX_SHORT_VERSION_BYTES,
        )?;
        sanitize_short_version(Some(&raw))
    }

    /// Read `CFBundleVersion` from a bundle's unlocalized `Info.plist`.
    pub(super) fn bundle_build_version(bundle: &CFBundle) -> Option<String> {
        let raw = bundle_info_string(bundle, "CFBundleVersion", MAX_SHORT_VERSION_BYTES)?;
        sanitize_short_version(Some(&raw))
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
        let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
        if size == 0 || (size as usize) > MAX_VERSION_INFO_BYTES {
            return None;
        }

        let mut block = vec![0u8; size as usize];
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
            let slice =
                unsafe { std::slice::from_raw_parts(trans_ptr.cast::<u8>(), trans_bytes as usize) };
            translations = parse_translation_pairs(slice);
        }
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
                    let mut copy = Vec::with_capacity(units);
                    for i in 0..units {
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
            let fixed = unsafe { read_unaligned(fixed_ptr.cast::<VS_FIXEDFILEINFO>()) };
            if fixed.dwSignature == VS_FFI_SIGNATURE {
                return format_fixed_version(fixed.dwProductVersionMS, fixed.dwProductVersionLS)
                    .or_else(|| format_fixed_version(fixed.dwFileVersionMS, fixed.dwFileVersionLS));
            }
        }

        None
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
    fn apple_bundle_reads_product_version_short_version_and_build() {
        use std::fs;

        use core_foundation::bundle::CFBundle;
        use core_foundation::url::CFURL;

        fn read_temp_bundle(plist_body: Option<&str>) -> (Option<String>, Option<String>) {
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
            let bundle = CFBundle::new(url);
            let ver = bundle.as_ref().and_then(apple_bundle::bundle_product_version);
            let build = bundle.as_ref().and_then(apple_bundle::bundle_build_version);
            let _ = fs::remove_dir_all(&root);
            (ver, build)
        }

        assert!(
            unsafe { apple_bundle::wrap_bundle_under_get_rule(std::ptr::null_mut()) }.is_none()
        );
        assert_eq!(read_temp_bundle(None), (None, None));
        assert_eq!(read_temp_bundle(Some("")), (None, None));

        // DingoProductVersion takes precedence over CFBundleShortVersionString (iOS 0.1.0 vs 1.6.1).
        assert_eq!(
            read_temp_bundle(Some(
                "<key>CFBundleShortVersionString</key><string>0.1.0</string>\
                 <key>DingoProductVersion</key><string>1.6.1</string>\
                 <key>CFBundleVersion</key><string>42</string>"
            )),
            (Some("1.6.1".to_owned()), Some("42".to_owned()))
        );

        // Fallback to CFBundleShortVersionString when DingoProductVersion is absent.
        assert_eq!(
            read_temp_bundle(Some(
                "<key>CFBundleShortVersionString</key><string>  3.1.0-rc.1  </string>"
            )),
            (Some("3.1.0-rc.1".to_owned()), None)
        );

        for bad in ["", "   ", "1.0 2", "1.0\nX-Test: 1", "1.0测试"] {
            let body = format!("<key>CFBundleShortVersionString</key><string>{bad}</string>");
            assert_eq!(
                format_user_agent(read_temp_bundle(Some(&body)).0.as_deref()),
                DEFAULT_USER_AGENT,
                "bad={bad:?}"
            );
        }
    }
}
