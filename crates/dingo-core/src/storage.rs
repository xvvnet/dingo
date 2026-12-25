use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::config::{OperatorConfigState, sha256};
use crate::types::{EngineResourceSource, Hour, TrafficReport, VerifiedConfig};

const DEFAULT_BUNDLE_ID: &str = "net.xvv.dingo";
const DEFAULT_IOS_BUNDLE_ID: &str = "net.xvv.dingo.ios";
const TOKEN_KEY: &str = "device-token";
const CONFIG_KEY: &str = "verified-config";
const OPERATOR_OVERRIDE_VERSION: u32 = 1;
const MAX_OPERATOR_OVERRIDE_BYTES: u64 = 8 * 1024;
const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HOURS_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_IOS_KEYCHAIN_ITEM_BYTES: usize = 8 * 1024 * 1024;

static RUNTIME_BUNDLE_ID_OVERRIDE: OnceLock<String> = OnceLock::new();
static RUNTIME_DATA_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
static ANDROID_KEYCHAIN_BACKEND: OnceLock<Arc<dyn KeychainBackend>> = OnceLock::new();

/// Optional one-time runtime override for the application bundle/package identifier
/// (e.g. Android `application.packageName`: `net.xvv.dingo` or `net.xvv.dingo.debug`).
pub fn set_runtime_bundle_id(raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        let _ = RUNTIME_BUNDLE_ID_OVERRIDE.set(trimmed.to_owned());
    }
}

/// Optional one-time runtime override for the app-private data directory
/// (e.g. Android `application.filesDir/dingo`).
pub fn set_runtime_data_dir(dir: PathBuf) {
    if !dir.as_os_str().is_empty() {
        let _ = RUNTIME_DATA_DIR_OVERRIDE.set(dir);
    }
}

/// Register the process-wide Android Keystore-backed [`KeychainBackend`] once during `Native.init`.
pub fn register_android_keychain_backend(backend: Arc<dyn KeychainBackend>) {
    let _ = ANDROID_KEYCHAIN_BACKEND.set(backend);
}

/// How an explicit server override pin was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinSource {
    /// Typed manually by the user or imported via a legacy override file without `pinnedBy`.
    #[default]
    Manual,
    /// Imported from an explicit `dingo://setup?...` link or QR code.
    Link,
    /// Discovered via `GET /v1/service` and explicitly confirmed by the user on first trust.
    Discovered,
}

impl PinSource {
    pub fn parse_optional(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("link") => Self::Link,
            Some("discovered") => Self::Discovered,
            _ => Self::Manual,
        }
    }

    pub fn is_manual(&self) -> bool {
        matches!(self, Self::Manual)
    }
}

/// Isolation boundary for persisted state and credentials: scoped by both app bundle ID
/// and operator identity (`DINGO_API_URL` + raw 32-byte Ed25519 public key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageScope {
    bundle_id: String,
    operator_fingerprint: Option<String>,
}

impl StorageScope {
    /// Build a scope for an explicit bundle ID and operator configuration.
    pub fn new(bundle_id: impl Into<String>, operator: &OperatorConfigState) -> Self {
        let raw_bundle = bundle_id.into();
        let trimmed = raw_bundle.trim();
        let bundle_id = if trimmed.is_empty() {
            default_bundle_id_for_target().to_owned()
        } else {
            trimmed.to_owned()
        };
        Self {
            bundle_id,
            operator_fingerprint: operator.as_configured().map(|op| op.scope_fingerprint()),
        }
    }

    /// Build a scope using the current process's canonical app bundle ID and operator configuration.
    pub fn current(operator: &OperatorConfigState) -> Self {
        Self::new(resolve_bundle_id(), operator)
    }

    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    pub fn operator_fingerprint(&self) -> Option<&str> {
        self.operator_fingerprint.as_deref()
    }

    pub fn scope_tag(&self) -> &str {
        self.operator_fingerprint
            .as_deref()
            .unwrap_or("unconfigured")
    }

    /// Keychain service name, isolated per app bundle ID and operator `(endpoint + public key)`.
    pub fn keychain_service(&self) -> String {
        format!("{}.{}", self.bundle_id, self.scope_tag())
    }

    /// Keychain account key for the device bearer token within this scope.
    pub fn token_account(&self) -> String {
        format!("{TOKEN_KEY}:{}", self.scope_tag())
    }

    /// Keychain account key for the verified configuration within this scope.
    pub fn config_account(&self) -> String {
        format!("{CONFIG_KEY}:{}", self.scope_tag())
    }

    /// Subdirectory under `base_dir` isolated by bundle ID and operator `(endpoint + public key)`.
    pub fn scoped_dir(&self, base_dir: &Path) -> PathBuf {
        let safe_bundle = sanitize_path_component(&self.bundle_id);
        base_dir
            .join("scopes")
            .join(format!("{safe_bundle}-{}", self.scope_tag()))
    }
}

fn default_bundle_id_for_target() -> &'static str {
    if cfg!(target_os = "ios") {
        DEFAULT_IOS_BUNDLE_ID
    } else {
        DEFAULT_BUNDLE_ID
    }
}

/// Normalize an iOS bundle identifier so both the containing App (`net.xvv.dingo.ios`) and the
/// Packet Tunnel Extension (`net.xvv.dingo.ios.tunnel`) derive the exact same canonical shared app
/// bundle identifier for `StorageScope`, Keychain service names, and App Group filenames.
pub fn normalize_ios_app_bundle_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_IOS_BUNDLE_ID.to_owned();
    }
    if let Some(stripped) = trimmed.strip_suffix(".tunnel")
        && !stripped.is_empty()
    {
        return stripped.to_owned();
    }
    trimmed.to_owned()
}

/// Resolve the current application bundle identifier:
/// - `DINGO_BUNDLE_ID` env override
/// - On iOS: Info.plist `DingoAppBundleIdentifier` -> `CFBundleIdentifier` (stripping `.tunnel`)
///   -> default `net.xvv.dingo.ios`
/// - On macOS: main bundle `CFBundleIdentifier` -> default `net.xvv.dingo`
/// - On Windows/other: default `net.xvv.dingo`
pub fn resolve_bundle_id() -> String {
    if let Ok(override_id) = std::env::var("DINGO_BUNDLE_ID") {
        let trimmed = override_id.trim();
        if !trimmed.is_empty() {
            return if cfg!(target_os = "ios") {
                normalize_ios_app_bundle_id(trimmed)
            } else {
                trimmed.to_owned()
            };
        }
    }

    if let Some(override_id) = RUNTIME_BUNDLE_ID_OVERRIDE.get() {
        return override_id.clone();
    }

    #[cfg(target_os = "ios")]
    {
        if let Some(explicit) =
            crate::apple_bundle::main_bundle_info_string("DingoAppBundleIdentifier")
        {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return normalize_ios_app_bundle_id(trimmed);
            }
        }
        if let Some(id) = apple_main_bundle_id() {
            return normalize_ios_app_bundle_id(&id);
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(id) = apple_main_bundle_id() {
        return id;
    }

    default_bundle_id_for_target().to_owned()
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn apple_main_bundle_id() -> Option<String> {
    use std::ffi::{CStr, c_char, c_void};

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    unsafe extern "C" {
        fn CFBundleGetMainBundle() -> *const c_void;
        fn CFBundleGetIdentifier(bundle: *const c_void) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
    }

    // SAFETY: CoreFoundation functions return borrowed pointers valid for the lifetime of the
    // process's main bundle and write NUL-terminated UTF-8 into our fixed stack buffer.
    unsafe {
        let bundle = CFBundleGetMainBundle();
        if bundle.is_null() {
            return None;
        }
        let cf_id = CFBundleGetIdentifier(bundle);
        if cf_id.is_null() {
            return None;
        }
        let mut buf = [0u8; 512];
        let ok = CFStringGetCString(
            cf_id,
            buf.as_mut_ptr() as *mut c_char,
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        );
        if ok == 0 {
            return None;
        }
        let s = CStr::from_ptr(buf.as_ptr() as *const c_char)
            .to_str()
            .ok()?
            .trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_owned())
        }
    }
}

/// Resolve the shared iOS App Group directory (`<container>/dingo`) via the C ABI symbol
/// `dingo_ios_app_group_dir()` provided by `platform/ios/Shared/DingoSharedKeychain.m`.
#[cfg(target_os = "ios")]
pub fn ios_app_group_data_dir() -> Option<PathBuf> {
    use std::ffi::CStr;

    unsafe extern "C" {
        fn dingo_ios_app_group_dir() -> *mut libc::c_char;
        fn dingo_host_free(ptr: *mut libc::c_char);
    }

    // SAFETY: `dingo_ios_app_group_dir` returns NULL or a heap-allocated NUL-terminated UTF-8
    // C string owned by the caller and freed via `dingo_host_free`.
    let raw = unsafe { dingo_ios_app_group_dir() };
    if raw.is_null() {
        return None;
    }
    let path_str = unsafe {
        let s = CStr::from_ptr(raw).to_string_lossy().into_owned();
        dingo_host_free(raw);
        s
    };
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed).join("dingo"))
    }
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn sanitize_path_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        DEFAULT_BUNDLE_ID.to_owned()
    } else if is_windows_reserved_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Persistent non-secret local state stored in `state.json` inside the app data directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub device_id: String,
    pub account: Option<String>,
    pub reporting: bool,
    /// Automatically collect completed samples for this managed session.
    #[serde(default)]
    pub diagnostics_auto: bool,
    /// Mobile releases before managed diagnostics always wrote diagnosticsAuto=false.
    #[serde(default)]
    pub diagnostics_opt_out: bool,
    pub min_revision: u64,
    #[serde(default)]
    pub pending_reports: Vec<TrafficReport>,
}

impl PersistedState {
    /// Call only after verifying the mobile session token. Returns whether metadata changed.
    pub fn migrate_mobile_diagnostics(&mut self) -> bool {
        if self.account.is_none() || self.diagnostics_opt_out || self.diagnostics_auto {
            return false;
        }
        self.diagnostics_auto = true;
        true
    }
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            device_id: Uuid::new_v4().to_string(),
            account: None,
            reporting: false,
            diagnostics_auto: false,
            diagnostics_opt_out: false,
            min_revision: 0,
            pending_reports: Vec::new(),
        }
    }
}

/// Normalize an account identifier and derive a collision-resistant filename hash so per-account
/// aggregate hourly history is isolated without placing raw emails in filenames.
pub fn account_hours_fingerprint(account: &str) -> String {
    let normalized = account.trim().to_ascii_lowercase();
    let mut msg = Vec::with_capacity(20 + normalized.len());
    msg.extend_from_slice(b"dingo-hours-v1\n");
    msg.extend_from_slice(normalized.as_bytes());
    let digest = sha256(&msg);
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Abstract secret storage for device bearer token and signed tunnel profile.
pub trait SecretStore: Send + Sync {
    fn get_token(&self) -> Result<Option<String>, String>;
    fn set_token(&self, token: &str) -> Result<(), String>;
    fn delete_token(&self) -> Result<(), String>;

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String>;
    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String>;
    fn delete_config(&self) -> Result<(), String>;
}

/// Abstract metadata store for non-secret local state (device ID, account email, reporting flags,
/// anti-rollback revision floor, pending aggregate report queue, and per-account aggregate hourly
/// totals). Never persists domains or per-connection flow history.
pub trait StateStore: Send + Sync {
    fn load(&self) -> Result<PersistedState, String>;
    fn save(&self, state: &PersistedState) -> Result<(), String>;

    fn load_hours(&self, account: &str) -> Result<Vec<Hour>, String>;
    fn save_hours(&self, account: &str, hours: &[Hour]) -> Result<(), String>;
}

/// File-backed store for non-secret metadata (`state.json`) and per-account aggregate hourly
/// totals (`hours-<account_hash>.json`), written atomically with 0600 permissions.
pub struct FileStateStore {
    dir: PathBuf,
    path: PathBuf,
}

impl FileStateStore {
    pub fn new(dir: PathBuf) -> Self {
        let path = dir.join("state.json");
        Self { dir, path }
    }

    pub fn new_scoped(base_dir: PathBuf, scope: &StorageScope) -> Self {
        Self::new(scope.scoped_dir(&base_dir))
    }

    pub fn hours_path_for_account(&self, account: &str) -> PathBuf {
        self.dir
            .join(format!("hours-{}.json", account_hours_fingerprint(account)))
    }

    /// Resolve the base app data directory:
    /// - `DINGO_DATA_DIR` env override (tests/isolation)
    /// - On iOS: App Group shared container (`<group.net.xvv.dingo.ios>/dingo`) so both the App
    ///   and the Tunnel Extension share atomic non-secret metadata
    /// - Otherwise `nsh_data_dir` captured on the engine thread, then platform data dir + bundle ID
    ///
    /// On Windows, uses `%LOCALAPPDATA%` (`dirs::data_local_dir`) rather than roaming `%APPDATA%`
    /// so machine-bound device IDs and DPAPI-protected secrets stay local to the user profile.
    pub fn default_app_dir_with_nsh(nsh_data_dir: Option<PathBuf>) -> PathBuf {
        let override_dir = std::env::var("DINGO_DATA_DIR").ok();
        #[cfg(target_os = "ios")]
        let ios_group_dir = ios_app_group_data_dir();
        #[cfg(not(target_os = "ios"))]
        let ios_group_dir: Option<PathBuf> = None;

        let runtime_dir = RUNTIME_DATA_DIR_OVERRIDE.get().cloned();

        resolve_app_dir(
            override_dir.as_deref(),
            ios_group_dir.or(runtime_dir).or(nsh_data_dir),
            dirs::data_local_dir(),
            dirs::data_dir(),
            &resolve_bundle_id(),
            cfg!(target_os = "windows"),
        )
    }

    pub fn default_app_dir() -> PathBuf {
        Self::default_app_dir_with_nsh(None)
    }
}

impl StateStore for FileStateStore {
    fn load(&self) -> Result<PersistedState, String> {
        let Some(raw_bytes) = read_bounded_regular_file(&self.path, MAX_STATE_FILE_BYTES)? else {
            let state = PersistedState::default();
            // Best-effort persist newly minted deviceId so it stays stable across restarts.
            let _ = self.save(&state);
            return Ok(state);
        };

        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|e| format!("Failed to read local state: {e}"))?;
        let mut parsed: PersistedState =
            serde_json::from_str(raw).map_err(|e| format!("Failed to parse local state: {e}"))?;

        // Ensure device_id is always a valid non-empty UUID.
        if Uuid::parse_str(parsed.device_id.trim()).is_err() {
            parsed.device_id = Uuid::new_v4().to_string();
            let _ = self.save(&parsed);
        }
        Ok(parsed)
    }

    fn save(&self, state: &PersistedState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("Failed to serialize local state: {e}"))?;
        atomic_write_private(&self.path, &bytes)
    }

    fn load_hours(&self, account: &str) -> Result<Vec<Hour>, String> {
        if account.trim().is_empty() {
            return Ok(Vec::new());
        }
        let path = self.hours_path_for_account(account);
        let Some(raw_bytes) = read_bounded_regular_file(&path, MAX_HOURS_FILE_BYTES)? else {
            return Ok(Vec::new());
        };
        let raw = std::str::from_utf8(&raw_bytes)
            .map_err(|e| format!("Failed to read hourly traffic history: {e}"))?;
        let parsed: Vec<Hour> = serde_json::from_str(raw)
            .map_err(|e| format!("Failed to parse hourly traffic history: {e}"))?;
        Ok(parsed)
    }

    fn save_hours(&self, account: &str, hours: &[Hour]) -> Result<(), String> {
        if account.trim().is_empty() {
            return Ok(());
        }
        let path = self.hours_path_for_account(account);
        let bytes = serde_json::to_vec(hours)
            .map_err(|e| format!("Failed to serialize hourly traffic history: {e}"))?;
        atomic_write_private(&path, &bytes)
    }
}

/// Abstract Keychain backend trait for iOS shared Keychain (`DingoSharedKeychain.m` C ABI in
/// production and deterministic in-memory fake in unit/integration tests).
pub trait KeychainBackend: Send + Sync {
    fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String>;
    fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String>;
    fn delete_item(&self, service: &str, account: &str) -> Result<(), String>;
}

/// Shared Keychain-only secret store for iOS (`$(AppIdentifierPrefix)net.xvv.dingo.ios.shared`).
///
/// Unlike macOS's desktop fallback, **NEVER** writes bearer tokens or signed YAML configurations
/// to plaintext files on disk (including the App Group container): both `device-token` and
/// `verified-config` live strictly inside the iOS Keychain protected with
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
pub struct SharedKeychainSecretStore<B: KeychainBackend> {
    service: String,
    token_account: String,
    config_account: String,
    backend: B,
}

impl<B: KeychainBackend> SharedKeychainSecretStore<B> {
    pub fn new(scope: StorageScope, backend: B) -> Self {
        Self {
            service: scope.keychain_service(),
            token_account: scope.token_account(),
            config_account: scope.config_account(),
            backend,
        }
    }

    pub fn service_name(&self) -> &str {
        &self.service
    }

    pub fn token_account_name(&self) -> &str {
        &self.token_account
    }

    pub fn config_account_name(&self) -> &str {
        &self.config_account
    }
}

impl<B: KeychainBackend> SecretStore for SharedKeychainSecretStore<B> {
    fn get_token(&self) -> Result<Option<String>, String> {
        let Some(mut bytes) = self.backend.get_item(&self.service, &self.token_account)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_IOS_KEYCHAIN_ITEM_BYTES {
            bytes.zeroize();
            return Err("Stored secret exceeds the maximum allowed size.".to_owned());
        }
        let token = String::from_utf8(bytes.clone())
            .map_err(|_| "Stored device token in Keychain is not valid UTF-8.".to_owned());
        bytes.zeroize();
        token.map(|t| if t.trim().is_empty() { None } else { Some(t) })
    }

    fn set_token(&self, token: &str) -> Result<(), String> {
        if token.len() > MAX_IOS_KEYCHAIN_ITEM_BYTES {
            return Err("Stored secret exceeds the maximum allowed size.".to_owned());
        }
        self.backend
            .set_item(&self.service, &self.token_account, token.as_bytes())
    }

    fn delete_token(&self) -> Result<(), String> {
        self.backend.delete_item(&self.service, &self.token_account)
    }

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        let Some(mut bytes) = self.backend.get_item(&self.service, &self.config_account)? else {
            return Ok(None);
        };
        if bytes.len() > MAX_IOS_KEYCHAIN_ITEM_BYTES {
            bytes.zeroize();
            return Err("Stored secret exceeds the maximum allowed size.".to_owned());
        }
        let parsed = serde_json::from_slice::<VerifiedConfig>(&bytes)
            .map_err(|e| format!("Failed to parse cached configuration from Keychain: {e}"));
        bytes.zeroize();
        parsed.map(Some)
    }

    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        let mut bytes = serde_json::to_vec(config)
            .map_err(|e| format!("Failed to serialize verified configuration: {e}"))?;
        if bytes.len() > MAX_IOS_KEYCHAIN_ITEM_BYTES {
            bytes.zeroize();
            return Err("Stored secret exceeds the maximum allowed size.".to_owned());
        }
        let res = self
            .backend
            .set_item(&self.service, &self.config_account, &bytes);
        bytes.zeroize();
        res
    }

    fn delete_config(&self) -> Result<(), String> {
        self.backend
            .delete_item(&self.service, &self.config_account)
    }
}

/// Production iOS Keychain backend delegating to the host/shared C ABI symbols
/// (`dingo_keychain_get`, `dingo_keychain_set`, `dingo_keychain_delete`, `dingo_keychain_free`)
/// implemented in `platform/ios/Shared/DingoSharedKeychain.m`.
#[cfg(target_os = "ios")]
pub struct IosFfiKeychainBackend;

#[cfg(target_os = "ios")]
mod ios_keychain_ffi {
    use std::ffi::{CStr, CString};
    use std::ptr;

    use super::{IosFfiKeychainBackend, KeychainBackend, MAX_IOS_KEYCHAIN_ITEM_BYTES};

    const ERR_BUF_LEN: usize = 512;

    unsafe extern "C" {
        fn dingo_keychain_get(
            service: *const libc::c_char,
            account: *const libc::c_char,
            out_data: *mut *mut u8,
            out_len: *mut usize,
            err_buf: *mut libc::c_char,
            err_buf_len: usize,
        ) -> i32;

        fn dingo_keychain_set(
            service: *const libc::c_char,
            account: *const libc::c_char,
            data: *const u8,
            data_len: usize,
            err_buf: *mut libc::c_char,
            err_buf_len: usize,
        ) -> i32;

        fn dingo_keychain_delete(
            service: *const libc::c_char,
            account: *const libc::c_char,
            err_buf: *mut libc::c_char,
            err_buf_len: usize,
        ) -> i32;

        fn dingo_keychain_free(data: *mut u8, len: usize);
    }

    fn decode_err_buf(buf: &[u8]) -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..end]).trim().to_owned();
        if text.is_empty() {
            "unknown error".to_owned()
        } else {
            text
        }
    }

    impl KeychainBackend for IosFfiKeychainBackend {
        fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
            let c_service = CString::new(service)
                .map_err(|_| "Keychain service name contains NUL byte.".to_owned())?;
            let c_account = CString::new(account)
                .map_err(|_| "Keychain account name contains NUL byte.".to_owned())?;

            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            let mut err_buf = [0u8; ERR_BUF_LEN];

            // SAFETY: Valid NUL-terminated strings and writable out pointers.
            let rc = unsafe {
                dingo_keychain_get(
                    c_service.as_ptr(),
                    c_account.as_ptr(),
                    &mut out_ptr,
                    &mut out_len,
                    err_buf.as_mut_ptr().cast::<libc::c_char>(),
                    err_buf.len(),
                )
            };

            if rc == 1 {
                if !out_ptr.is_null() {
                    unsafe { dingo_keychain_free(out_ptr, out_len) };
                }
                return Ok(None);
            }
            if rc != 0 {
                if !out_ptr.is_null() {
                    unsafe { dingo_keychain_free(out_ptr, out_len) };
                }
                let detail = decode_err_buf(&err_buf);
                return Err(format!("Keychain read failed (OSStatus {rc}): {detail}"));
            }
            if out_len == 0 || out_ptr.is_null() {
                if !out_ptr.is_null() {
                    unsafe { dingo_keychain_free(out_ptr, out_len) };
                }
                return Ok(Some(Vec::new()));
            }
            if out_len > MAX_IOS_KEYCHAIN_ITEM_BYTES {
                unsafe { dingo_keychain_free(out_ptr, out_len) };
                return Err("Stored secret exceeds the maximum allowed size.".to_owned());
            }

            // SAFETY: `out_ptr` is valid for `out_len` bytes allocated by host and released via
            // `dingo_keychain_free` (which scrubs before freeing).
            let bytes = unsafe {
                let slice = std::slice::from_raw_parts(out_ptr, out_len);
                let v = slice.to_vec();
                dingo_keychain_free(out_ptr, out_len);
                v
            };
            Ok(Some(bytes))
        }

        fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
            let c_service = CString::new(service)
                .map_err(|_| "Keychain service name contains NUL byte.".to_owned())?;
            let c_account = CString::new(account)
                .map_err(|_| "Keychain account name contains NUL byte.".to_owned())?;
            let mut err_buf = [0u8; ERR_BUF_LEN];

            // SAFETY: Valid pointers for duration of call.
            let rc = unsafe {
                dingo_keychain_set(
                    c_service.as_ptr(),
                    c_account.as_ptr(),
                    value.as_ptr(),
                    value.len(),
                    err_buf.as_mut_ptr().cast::<libc::c_char>(),
                    err_buf.len(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                let detail = decode_err_buf(&err_buf);
                Err(format!("Keychain write failed (OSStatus {rc}): {detail}"))
            }
        }

        fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
            let c_service = CString::new(service)
                .map_err(|_| "Keychain service name contains NUL byte.".to_owned())?;
            let c_account = CString::new(account)
                .map_err(|_| "Keychain account name contains NUL byte.".to_owned())?;
            let mut err_buf = [0u8; ERR_BUF_LEN];

            // SAFETY: Valid pointers for duration of call.
            let rc = unsafe {
                dingo_keychain_delete(
                    c_service.as_ptr(),
                    c_account.as_ptr(),
                    err_buf.as_mut_ptr().cast::<libc::c_char>(),
                    err_buf.len(),
                )
            };
            if rc == 0 || rc == 1 {
                Ok(())
            } else {
                let detail = decode_err_buf(&err_buf);
                Err(format!("Keychain delete failed (OSStatus {rc}): {detail}"))
            }
        }
    }

    #[allow(dead_code)]
    fn _ensure_cstr_import(_: &CStr) {}
}

#[cfg(target_os = "ios")]
pub type IosKeychainSecretStore = SharedKeychainSecretStore<IosFfiKeychainBackend>;

/// macOS Keychain-backed secret store using `Security.framework`.
#[cfg(target_os = "macos")]
pub struct KeychainSecretStore {
    service: String,
    token_account: String,
    config_account: String,
    fallback_dir: PathBuf,
}

#[cfg(target_os = "macos")]
impl KeychainSecretStore {
    pub fn new(base_fallback_dir: PathBuf, scope: StorageScope) -> Self {
        Self {
            service: scope.keychain_service(),
            token_account: scope.token_account(),
            config_account: scope.config_account(),
            fallback_dir: scope.scoped_dir(&base_fallback_dir),
        }
    }

    pub fn service_name(&self) -> &str {
        &self.service
    }

    pub fn token_account_name(&self) -> &str {
        &self.token_account
    }

    pub fn config_account_name(&self) -> &str {
        &self.config_account
    }

    fn fallback_config_path(&self) -> PathBuf {
        self.fallback_dir.join("verified-config.json")
    }

    fn get_item(&self, account: &str) -> Result<Option<Vec<u8>>, String> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(&self.service, account) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.code() == -25300 => Ok(None), // errSecItemNotFound
            Err(err) => Err(format!(
                "Keychain read failed (OSStatus {}): {err}",
                err.code()
            )),
        }
    }

    fn set_item(&self, account: &str, value: &[u8]) -> Result<(), String> {
        use security_framework::passwords::set_generic_password;
        set_generic_password(&self.service, account, value)
            .map_err(|err| format!("Keychain write failed (OSStatus {}): {err}", err.code()))
    }

    fn delete_item(&self, account: &str) -> Result<(), String> {
        use security_framework::passwords::delete_generic_password;
        match delete_generic_password(&self.service, account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == -25300 => Ok(()), // errSecItemNotFound
            Err(err) => Err(format!(
                "Keychain delete failed (OSStatus {}): {err}",
                err.code()
            )),
        }
    }
}

#[cfg(target_os = "macos")]
impl SecretStore for KeychainSecretStore {
    fn get_token(&self) -> Result<Option<String>, String> {
        let Some(mut bytes) = self.get_item(&self.token_account)? else {
            return Ok(None);
        };
        let token = String::from_utf8(bytes.clone())
            .map_err(|_| "Stored device token in Keychain is not valid UTF-8.".to_owned());
        bytes.zeroize();
        token.map(|t| if t.trim().is_empty() { None } else { Some(t) })
    }

    fn set_token(&self, token: &str) -> Result<(), String> {
        self.set_item(&self.token_account, token.as_bytes())
    }

    fn delete_token(&self) -> Result<(), String> {
        self.delete_item(&self.token_account)
    }

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        let path = self.fallback_config_path();
        match self.get_item(&self.config_account) {
            Ok(Some(mut bytes)) => {
                let parsed = serde_json::from_slice::<VerifiedConfig>(&bytes)
                    .map_err(|e| format!("Failed to parse cached configuration from Keychain: {e}"));
                bytes.zeroize();
                return parsed.map(Some);
            }
            Ok(None) => {}
            Err(kc_err) => {
                if !path.exists() {
                    return Err(kc_err);
                }
            }
        }

        if !path.exists() {
            return Ok(None);
        }
        let mut bytes = fs::read(&path)
            .map_err(|e| format!("Failed to read cached configuration file: {e}"))?;
        let parsed = serde_json::from_slice::<VerifiedConfig>(&bytes)
            .map_err(|e| format!("Failed to parse cached configuration: {e}"));
        bytes.zeroize();
        parsed.map(Some)
    }

    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        let mut bytes = serde_json::to_vec(config)
            .map_err(|e| format!("Failed to serialize verified configuration: {e}"))?;

        let result = if bytes.len() <= 16 * 1024
            && self.set_item(&self.config_account, &bytes).is_ok()
        {
            let _ = remove_file_if_exists(&self.fallback_config_path());
            Ok(())
        } else {
            let _ = self.delete_item(&self.config_account);
            atomic_write_private(&self.fallback_config_path(), &bytes)
        };
        bytes.zeroize();
        result
    }

    fn delete_config(&self) -> Result<(), String> {
        let kc_res = self.delete_item(&self.config_account);
        let file_res = remove_file_if_exists(&self.fallback_config_path());
        kc_res.and(file_res)
    }
}

/// Windows DPAPI user-protected secret store.
#[cfg(target_os = "windows")]
pub struct DpapiSecretStore {
    inner: dpapi::SealedSecretStore<dpapi::DpapiProtector>,
}

#[cfg(target_os = "windows")]
impl DpapiSecretStore {
    pub fn new(dir: PathBuf, scope: &StorageScope) -> Self {
        Self {
            inner: dpapi::SealedSecretStore::new(dir, scope, dpapi::DpapiProtector),
        }
    }

    pub fn new_scoped(base_dir: PathBuf, scope: &StorageScope) -> Self {
        Self::new(scope.scoped_dir(&base_dir), scope)
    }
}

#[cfg(target_os = "windows")]
impl SecretStore for DpapiSecretStore {
    fn get_token(&self) -> Result<Option<String>, String> {
        self.inner.get_token()
    }

    fn set_token(&self, token: &str) -> Result<(), String> {
        self.inner.set_token(token)
    }

    fn delete_token(&self) -> Result<(), String> {
        self.inner.delete_token()
    }

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        self.inner.get_config()
    }

    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        self.inner.set_config(config)
    }

    fn delete_config(&self) -> Result<(), String> {
        self.inner.delete_config()
    }
}

#[cfg(any(target_os = "windows", test))]
mod dpapi {
    use std::path::PathBuf;

    use zeroize::Zeroize;

    use super::{
        CONFIG_KEY, SecretStore, StorageScope, TOKEN_KEY, VerifiedConfig, atomic_write_private,
        read_bounded_regular_file, remove_file_if_exists,
    };

    const MAX_SEALED_TOKEN_BYTES: u64 = 64 * 1024;
    const MAX_SEALED_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

    pub(super) trait SecretProtector: Send + Sync {
        fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String>;
        fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String>;
    }

    pub(super) fn item_entropy(scope: &StorageScope, kind: &str) -> Vec<u8> {
        format!("dingo-dpapi-v1:{}:{}:{kind}", scope.bundle_id(), scope.scope_tag()).into_bytes()
    }

    pub(super) struct SealedSecretStore<P> {
        dir: PathBuf,
        token_entropy: Vec<u8>,
        config_entropy: Vec<u8>,
        protector: P,
    }

    impl<P: SecretProtector> SealedSecretStore<P> {
        pub(super) fn new(dir: PathBuf, scope: &StorageScope, protector: P) -> Self {
            Self {
                dir,
                token_entropy: item_entropy(scope, TOKEN_KEY),
                config_entropy: item_entropy(scope, CONFIG_KEY),
                protector,
            }
        }

        pub(super) fn token_path(&self) -> PathBuf {
            self.dir.join("token.dpapi")
        }

        pub(super) fn config_path(&self) -> PathBuf {
            self.dir.join("verified-config.dpapi")
        }
    }

    impl<P: SecretProtector> SecretStore for SealedSecretStore<P> {
        fn get_token(&self) -> Result<Option<String>, String> {
            let Some(ciphertext) =
                read_bounded_regular_file(&self.token_path(), MAX_SEALED_TOKEN_BYTES)?
            else {
                return Ok(None);
            };
            let mut plaintext = self.protector.unprotect(&ciphertext, &self.token_entropy)?;
            let parsed = String::from_utf8(plaintext.clone())
                .map_err(|_| "Stored device token is not valid UTF-8.".to_owned());
            plaintext.zeroize();
            parsed.map(|t| if t.trim().is_empty() { None } else { Some(t) })
        }

        fn set_token(&self, token: &str) -> Result<(), String> {
            if token.len() as u64 > MAX_SEALED_TOKEN_BYTES {
                return Err("Stored secret exceeds the maximum allowed size.".to_owned());
            }
            let ciphertext = self
                .protector
                .protect(token.as_bytes(), &self.token_entropy)?;
            atomic_write_private(&self.token_path(), &ciphertext)
        }

        fn delete_token(&self) -> Result<(), String> {
            remove_file_if_exists(&self.token_path())
        }

        fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
            let Some(ciphertext) =
                read_bounded_regular_file(&self.config_path(), MAX_SEALED_CONFIG_BYTES)?
            else {
                return Ok(None);
            };
            let mut plaintext = self.protector.unprotect(&ciphertext, &self.config_entropy)?;
            let parsed = serde_json::from_slice::<VerifiedConfig>(&plaintext).map_err(|e| {
                format!("Failed to parse cached configuration from secure storage: {e}")
            });
            plaintext.zeroize();
            parsed.map(Some)
        }

        fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
            let mut plaintext = serde_json::to_vec(config)
                .map_err(|e| format!("Failed to serialize verified configuration: {e}"))?;
            if plaintext.len() as u64 > MAX_SEALED_CONFIG_BYTES {
                plaintext.zeroize();
                return Err("Stored secret exceeds the maximum allowed size.".to_owned());
            }
            let protected = self.protector.protect(&plaintext, &self.config_entropy);
            plaintext.zeroize();
            let ciphertext = protected?;
            atomic_write_private(&self.config_path(), &ciphertext)
        }

        fn delete_config(&self) -> Result<(), String> {
            remove_file_if_exists(&self.config_path())
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) struct DpapiProtector;

    #[cfg(target_os = "windows")]
    impl SecretProtector for DpapiProtector {
        fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            use std::ptr::{null, null_mut};

            use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
            use windows_sys::Win32::Security::Cryptography::{
                CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
            };

            let in_len = u32::try_from(plaintext.len())
                .map_err(|_| "Stored secret is too large to encrypt with Windows DPAPI.")?;
            let entropy_len = u32::try_from(entropy.len())
                .map_err(|_| "Stored secret is too large to encrypt with Windows DPAPI.")?;

            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: in_len,
                pbData: plaintext.as_ptr().cast_mut(),
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy_len,
                pbData: entropy.as_ptr().cast_mut(),
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: null_mut(),
            };

            let ok = unsafe {
                CryptProtectData(
                    &in_blob,
                    null(),
                    &entropy_blob,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_blob,
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                let detail = std::io::Error::from_raw_os_error(code as i32);
                return Err(format!(
                    "Failed to protect secret with Windows DPAPI (error {code}): {detail}"
                ));
            }
            if out_blob.cbData > 0 && out_blob.pbData.is_null() {
                return Err(
                    "Failed to protect secret with Windows DPAPI (error 0): empty output buffer"
                        .to_owned(),
                );
            }

            let result = if out_blob.cbData == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
                    .to_vec()
            };
            if !out_blob.pbData.is_null() {
                unsafe {
                    let _ = LocalFree(out_blob.pbData.cast());
                }
            }
            Ok(result)
        }

        fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            use std::ptr::{null, null_mut};

            use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
            use windows_sys::Win32::Security::Cryptography::{
                CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
            };

            let in_len = u32::try_from(ciphertext.len())
                .map_err(|_| "Stored secret exceeds the maximum allowed size.")?;
            let entropy_len = u32::try_from(entropy.len())
                .map_err(|_| "Stored secret exceeds the maximum allowed size.")?;

            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: in_len,
                pbData: ciphertext.as_ptr().cast_mut(),
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy_len,
                pbData: entropy.as_ptr().cast_mut(),
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: null_mut(),
            };

            let ok = unsafe {
                CryptUnprotectData(
                    &in_blob,
                    null_mut(),
                    &entropy_blob,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_blob,
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                let detail = std::io::Error::from_raw_os_error(code as i32);
                return Err(format!(
                    "Failed to decrypt secret with Windows DPAPI (error {code}): {detail}"
                ));
            }
            if out_blob.cbData > 0 && out_blob.pbData.is_null() {
                return Err(
                    "Failed to decrypt secret with Windows DPAPI (error 0): empty output buffer"
                        .to_owned(),
                );
            }

            let result = if out_blob.cbData == 0 {
                Vec::new()
            } else {
                let bytes = unsafe {
                    std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
                }
                .to_vec();
                unsafe {
                    std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
                }
                bytes
            };
            if !out_blob.pbData.is_null() {
                unsafe {
                    let _ = LocalFree(out_blob.pbData.cast());
                }
            }
            Ok(result)
        }
    }
}

/// File-backed private secret store for non-macOS/non-Windows/non-iOS platforms or isolated test
/// directories (`DINGO_DATA_DIR`).
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn new_scoped(base_dir: PathBuf, scope: &StorageScope) -> Self {
        Self::new(scope.scoped_dir(&base_dir))
    }

    fn token_path(&self) -> PathBuf {
        self.dir.join("token.secret")
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("verified-config.json")
    }
}

impl SecretStore for FileSecretStore {
    fn get_token(&self) -> Result<Option<String>, String> {
        let path = self.token_path();
        if !path.exists() {
            return Ok(None);
        }
        let mut bytes = fs::read(&path).map_err(|e| format!("Failed to read token file: {e}"))?;
        let token = String::from_utf8(bytes.clone())
            .map_err(|_| "Stored device token is not valid UTF-8.".to_owned());
        bytes.zeroize();
        token.map(|t| if t.trim().is_empty() { None } else { Some(t) })
    }

    fn set_token(&self, token: &str) -> Result<(), String> {
        atomic_write_private(&self.token_path(), token.as_bytes())
    }

    fn delete_token(&self) -> Result<(), String> {
        remove_file_if_exists(&self.token_path())
    }

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(None);
        }
        let mut bytes =
            fs::read(&path).map_err(|e| format!("Failed to read config file: {e}"))?;
        let parsed = serde_json::from_slice::<VerifiedConfig>(&bytes)
            .map_err(|e| format!("Failed to parse cached config: {e}"));
        bytes.zeroize();
        parsed.map(Some)
    }

    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        let mut bytes = serde_json::to_vec(config)
            .map_err(|e| format!("Failed to serialize verified configuration: {e}"))?;
        let res = atomic_write_private(&self.config_path(), &bytes);
        bytes.zeroize();
        res
    }

    fn delete_config(&self) -> Result<(), String> {
        remove_file_if_exists(&self.config_path())
    }
}

/// Pure in-memory state + secret stores for deterministic unit and integration tests.
#[derive(Default)]
pub struct MemoryStateStore {
    inner: Mutex<Option<PersistedState>>,
    hours: Mutex<HashMap<String, Vec<Hour>>>,
}

impl MemoryStateStore {
    pub fn new(initial: PersistedState) -> Self {
        Self {
            inner: Mutex::new(Some(initial)),
            hours: Mutex::new(HashMap::new()),
        }
    }

    pub fn snapshot(&self) -> Option<PersistedState> {
        self.inner.lock().ok().and_then(|g| g.clone())
    }

    pub fn hours_snapshot(&self, account: &str) -> Vec<Hour> {
        let key = account.trim().to_ascii_lowercase();
        self.hours
            .lock()
            .ok()
            .and_then(|g| g.get(&key).cloned())
            .unwrap_or_default()
    }
}

impl StateStore for MemoryStateStore {
    fn load(&self) -> Result<PersistedState, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "State store lock poisoned.".to_owned())?;
        Ok(guard.get_or_insert_with(PersistedState::default).clone())
    }

    fn save(&self, state: &PersistedState) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "State store lock poisoned.".to_owned())?;
        *guard = Some(state.clone());
        Ok(())
    }

    fn load_hours(&self, account: &str) -> Result<Vec<Hour>, String> {
        let key = account.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self
            .hours
            .lock()
            .map_err(|_| "State store hours lock poisoned.".to_owned())?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    fn save_hours(&self, account: &str, hours: &[Hour]) -> Result<(), String> {
        let key = account.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .hours
            .lock()
            .map_err(|_| "State store hours lock poisoned.".to_owned())?;
        guard.insert(key, hours.to_vec());
        Ok(())
    }
}

#[derive(Default)]
pub struct MemorySecretStore {
    items: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get_token(&self) -> Result<Option<String>, String> {
        let guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        match guard.get(TOKEN_KEY) {
            Some(bytes) => String::from_utf8(bytes.clone())
                .map(Some)
                .map_err(|_| "Invalid UTF-8 token in memory store.".to_owned()),
            None => Ok(None),
        }
    }

    fn set_token(&self, token: &str) -> Result<(), String> {
        let mut guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        guard.insert(TOKEN_KEY.to_owned(), token.as_bytes().to_vec());
        Ok(())
    }

    fn delete_token(&self) -> Result<(), String> {
        let mut guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        if let Some(mut old) = guard.remove(TOKEN_KEY) {
            old.zeroize();
        }
        Ok(())
    }

    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        let guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        match guard.get(CONFIG_KEY) {
            Some(bytes) => serde_json::from_slice(bytes)
                .map(Some)
                .map_err(|e| format!("Invalid cached config in memory store: {e}")),
            None => Ok(None),
        }
    }

    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        let bytes = serde_json::to_vec(config)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        let mut guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        guard.insert(CONFIG_KEY.to_owned(), bytes);
        Ok(())
    }

    fn delete_config(&self) -> Result<(), String> {
        let mut guard = self
            .items
            .lock()
            .map_err(|_| "Secret store lock poisoned.".to_owned())?;
        if let Some(mut old) = guard.remove(CONFIG_KEY) {
            old.zeroize();
        }
        Ok(())
    }
}

fn default_override_version() -> u32 {
    OPERATOR_OVERRIDE_VERSION
}

fn is_manual_pin_source(source: &PinSource) -> bool {
    matches!(source, PinSource::Manual)
}

/// Persisted explicit user-configured server override stored outside per-operator credential and
/// state scopes. Contains only the non-secret server base URL, standard base64 Ed25519 key, and
/// optional pin provenance (`pinnedBy`, defaulting to `Manual` for backwards compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedOperatorOverride {
    #[serde(default = "default_override_version")]
    pub version: u32,
    pub url: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "is_manual_pin_source")]
    pub pinned_by: PinSource,
}

impl PersistedOperatorOverride {
    pub fn new(url: impl Into<String>, public_key: impl Into<String>) -> Self {
        Self::new_with_source(url, public_key, PinSource::Manual)
    }

    pub fn new_with_source(
        url: impl Into<String>,
        public_key: impl Into<String>,
        pinned_by: PinSource,
    ) -> Self {
        Self {
            version: OPERATOR_OVERRIDE_VERSION,
            url: url.into(),
            public_key: public_key.into(),
            pinned_by,
        }
    }

    pub fn is_supported_version(&self) -> bool {
        self.version == OPERATOR_OVERRIDE_VERSION
    }
}

/// Abstract persistence for the explicit user-configured server override.
pub trait OperatorOverrideStore: Send + Sync {
    /// Load the persisted override, or `Ok(None)` when no override exists.
    fn load(&self) -> Result<Option<PersistedOperatorOverride>, String>;
    /// Atomically persist an explicit server override.
    fn save(&self, override_cfg: &PersistedOperatorOverride) -> Result<(), String>;
    /// Remove any persisted server override. Succeeds when no override exists.
    fn clear(&self) -> Result<(), String>;
}

/// File-backed atomic store for the explicit server override, isolated by bundle ID and stored
/// outside per-operator `scopes/` subdirectories with 0600 permissions.
pub struct FileOperatorOverrideStore {
    path: PathBuf,
}

impl FileOperatorOverrideStore {
    pub fn new(base_dir: PathBuf, bundle_id: &str) -> Self {
        let safe_bundle = sanitize_path_component(bundle_id.trim());
        Self {
            path: base_dir.join(format!("operator-{safe_bundle}.json")),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl OperatorOverrideStore for FileOperatorOverrideStore {
    fn load(&self) -> Result<Option<PersistedOperatorOverride>, String> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed to inspect saved server override: {e}")),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("Saved server override must be a regular file.".to_owned());
        }
        if meta.len() > MAX_OPERATOR_OVERRIDE_BYTES {
            return Err("Saved server override exceeds the maximum allowed size.".to_owned());
        }
        let raw = fs::read_to_string(&self.path)
            .map_err(|e| format!("Failed to read saved server override: {e}"))?;
        let parsed: PersistedOperatorOverride = serde_json::from_str(&raw)
            .map_err(|e| format!("Failed to parse saved server override: {e}"))?;
        if !parsed.is_supported_version() {
            return Err("Saved server override uses an unsupported format version.".to_owned());
        }
        Ok(Some(parsed))
    }

    fn save(&self, override_cfg: &PersistedOperatorOverride) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(override_cfg)
            .map_err(|e| format!("Failed to serialize server override: {e}"))?;
        atomic_write_private(&self.path, &bytes)
    }

    fn clear(&self) -> Result<(), String> {
        remove_file_if_exists(&self.path)
    }
}

/// The device's engine resource source, shared by every server and account on it. Holds no
/// credentials. The iOS Packet Tunnel Extension reads the same App Group file.
#[derive(Debug, Clone)]
pub struct ResourceSourceStore {
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct PersistedResourceSource {
    source: EngineResourceSource,
}

impl ResourceSourceStore {
    pub fn new(base_dir: &Path) -> Self {
        Self {
            path: base_dir.join("engine-resource-source.json"),
        }
    }

    /// The saved choice, or the default when none was ever saved.
    pub fn load(&self) -> Result<EngineResourceSource, String> {
        let raw = read_bounded_regular_file(&self.path, 1024)
            .map_err(|_| "Saved engine resource source cannot be read.".to_owned())?;
        match raw {
            None => Ok(EngineResourceSource::default()),
            Some(raw) => serde_json::from_slice::<PersistedResourceSource>(&raw)
                .map(|saved| saved.source)
                .map_err(|_| "Saved engine resource source is invalid.".to_owned()),
        }
    }

    pub fn save(&self, source: EngineResourceSource) -> Result<(), String> {
        let bytes = serde_json::to_vec(&PersistedResourceSource { source })
            .map_err(|e| format!("Failed to serialize engine resource source: {e}"))?;
        atomic_write_private(&self.path, &bytes)
    }
}

/// Pure in-memory override store for deterministic unit and integration tests.
#[derive(Default)]
pub struct MemoryOperatorOverrideStore {
    inner: Mutex<Option<PersistedOperatorOverride>>,
}

impl MemoryOperatorOverrideStore {
    pub fn new(initial: Option<PersistedOperatorOverride>) -> Self {
        Self {
            inner: Mutex::new(initial),
        }
    }

    pub fn snapshot(&self) -> Option<PersistedOperatorOverride> {
        self.inner.lock().ok().and_then(|g| g.clone())
    }
}

impl OperatorOverrideStore for MemoryOperatorOverrideStore {
    fn load(&self) -> Result<Option<PersistedOperatorOverride>, String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| "Operator override store lock poisoned.".to_owned())?;
        Ok(guard.clone())
    }

    fn save(&self, override_cfg: &PersistedOperatorOverride) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "Operator override store lock poisoned.".to_owned())?;
        *guard = Some(override_cfg.clone());
        Ok(())
    }

    fn clear(&self) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "Operator override store lock poisoned.".to_owned())?;
        *guard = None;
        Ok(())
    }
}

/// Delegates [`KeychainBackend`] calls to the process-global Android Keystore backend
/// registered via [`register_android_keychain_backend`]. Never falls back to plaintext files.
pub struct RegisteredAndroidKeychainBackend;

impl KeychainBackend for RegisteredAndroidKeychainBackend {
    fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        let backend = ANDROID_KEYCHAIN_BACKEND
            .get()
            .ok_or_else(|| "Android Keystore backend is not initialized.".to_owned())?;
        backend.get_item(service, account)
    }

    fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        let backend = ANDROID_KEYCHAIN_BACKEND
            .get()
            .ok_or_else(|| "Android Keystore backend is not initialized.".to_owned())?;
        backend.set_item(service, account, value)
    }

    fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
        let backend = ANDROID_KEYCHAIN_BACKEND
            .get()
            .ok_or_else(|| "Android Keystore backend is not initialized.".to_owned())?;
        backend.delete_item(service, account)
    }
}

pub type AndroidKeystoreSecretStore = SharedKeychainSecretStore<RegisteredAndroidKeychainBackend>;

/// Build the default platform secret store, isolated by bundle ID and operator
/// `(endpoint + Ed25519 public key)`.
///
/// - On iOS: ALWAYS uses `IosKeychainSecretStore` (shared Keychain via host C ABI; zero plaintext
///   secrets ever written to App Group files).
/// - On Android: ALWAYS uses `AndroidKeystoreSecretStore` (Android Keystore AES-256-GCM via JNI;
///   zero plaintext secrets ever written to disk).
/// - On macOS: uses `KeychainSecretStore` by default; if `DINGO_DATA_DIR` is explicitly set (for
///   automated local tests), uses scoped `FileSecretStore` inside `DINGO_DATA_DIR`.
/// - On Windows: ALWAYS uses `DpapiSecretStore` inside scoped `data_dir`.
/// - On Linux / other: uses scoped `FileSecretStore`.
pub fn default_secret_store(data_dir: PathBuf, scope: StorageScope) -> Box<dyn SecretStore> {
    #[cfg(target_os = "ios")]
    {
        let _ = data_dir;
        Box::new(IosKeychainSecretStore::new(scope, IosFfiKeychainBackend))
    }

    #[cfg(target_os = "android")]
    {
        let _ = data_dir;
        Box::new(AndroidKeystoreSecretStore::new(
            scope,
            RegisteredAndroidKeychainBackend,
        ))
    }

    #[cfg(target_os = "windows")]
    {
        Box::new(DpapiSecretStore::new_scoped(data_dir, &scope))
    }

    #[cfg(not(any(target_os = "windows", target_os = "ios", target_os = "android")))]
    {
        if std::env::var("DINGO_DATA_DIR")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return Box::new(FileSecretStore::new_scoped(data_dir, &scope));
        }

        #[cfg(target_os = "macos")]
        {
            Box::new(KeychainSecretStore::new(data_dir, scope))
        }

        #[cfg(not(target_os = "macos"))]
        {
            Box::new(FileSecretStore::new_scoped(data_dir, &scope))
        }
    }
}

fn resolve_app_dir(
    override_dir: Option<&str>,
    preferred_dir: Option<PathBuf>,
    local_data_dir: Option<PathBuf>,
    roaming_data_dir: Option<PathBuf>,
    bundle_id: &str,
    prefer_local: bool,
) -> PathBuf {
    if let Some(dir) = override_dir
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }

    if let Some(pref_dir) = preferred_dir
        && !pref_dir.as_os_str().is_empty()
    {
        return pref_dir;
    }

    let base = if prefer_local {
        local_data_dir.or(roaming_data_dir)
    } else {
        roaming_data_dir
    };
    if let Some(base) = base {
        return base.join(sanitize_path_component(bundle_id));
    }

    std::env::temp_dir().join("dingo-native")
}

pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to inspect stored secret: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Stored secret must be a regular file.".to_owned());
    }
    if meta.len() > max_bytes {
        return Err("Stored secret exceeds the maximum allowed size.".to_owned());
    }
    fs::read(path)
        .map(Some)
        .map_err(|e| format!("Failed to read stored secret: {e}"))
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create directory {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dingo"),
        Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temporary file: {e}"))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write file: {e}"));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to persist file: {e}"));
    }
    Ok(())
}

pub(crate) fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to remove {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::dpapi::{SecretProtector, SealedSecretStore, item_entropy};
    use super::*;
    use crate::config::OperatorConfig;

    struct XorTagProtector;

    impl SecretProtector for XorTagProtector {
        fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            let mut out = Vec::with_capacity(4 + entropy.len() + plaintext.len());
            out.extend_from_slice(&(entropy.len() as u32).to_le_bytes());
            out.extend_from_slice(entropy);
            for (i, &b) in plaintext.iter().enumerate() {
                let k = entropy[i % entropy.len()];
                out.push(b ^ k ^ 0xA5);
            }
            Ok(out)
        }

        fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            if ciphertext.len() < 4 {
                return Err(
                    "Failed to decrypt secret with Windows DPAPI (error 13): truncated".to_owned(),
                );
            }
            let elen = u32::from_le_bytes(ciphertext[..4].try_into().unwrap()) as usize;
            if ciphertext.len() < 4 + elen || &ciphertext[4..4 + elen] != entropy {
                return Err(
                    "Failed to decrypt secret with Windows DPAPI (error 13): invalid data"
                        .to_owned(),
                );
            }
            let body = &ciphertext[4 + elen..];
            let mut out = Vec::with_capacity(body.len());
            for (i, &b) in body.iter().enumerate() {
                let k = entropy[i % entropy.len()];
                out.push(b ^ k ^ 0xA5);
            }
            Ok(out)
        }
    }

    type KeychainItemMap = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

    #[derive(Default, Clone)]
    struct MockKeychainBackend {
        items: KeychainItemMap,
    }

    impl KeychainBackend for MockKeychainBackend {
        fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self
                .items
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
                .cloned())
        }

        fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
            self.items
                .lock()
                .unwrap()
                .insert((service.to_owned(), account.to_owned()), value.to_vec());
            Ok(())
        }

        fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
            self.items
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn test_scope(bundle: &str, url: &str) -> StorageScope {
        let op = OperatorConfigState::Configured(OperatorConfig {
            api_url: url.to_owned(),
            config_key: [7u8; 32],
        });
        StorageScope::new(bundle, &op)
    }

    #[test]
    fn ios_bundle_id_normalization_unifies_app_and_tunnel_extension_scopes() {
        assert_eq!(
            normalize_ios_app_bundle_id("net.xvv.dingo.ios"),
            "net.xvv.dingo.ios"
        );
        assert_eq!(
            normalize_ios_app_bundle_id("net.xvv.dingo.ios.tunnel"),
            "net.xvv.dingo.ios"
        );
        assert_eq!(normalize_ios_app_bundle_id("  "), DEFAULT_IOS_BUNDLE_ID);

        let op = OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://a.example".to_owned(),
            config_key: [9u8; 32],
        });
        let app_scope = StorageScope::new(normalize_ios_app_bundle_id("net.xvv.dingo.ios"), &op);
        let ext_scope = StorageScope::new(
            normalize_ios_app_bundle_id("net.xvv.dingo.ios.tunnel"),
            &op,
        );
        assert_eq!(app_scope, ext_scope);
        assert_eq!(app_scope.keychain_service(), ext_scope.keychain_service());
        assert_eq!(app_scope.token_account(), ext_scope.token_account());
        assert_eq!(app_scope.config_account(), ext_scope.config_account());
    }

    #[test]
    fn shared_keychain_secret_store_isolates_scopes_and_never_writes_disk() {
        let backend = MockKeychainBackend::default();
        let scope_a = test_scope("net.xvv.dingo.ios", "https://a.example");
        let scope_b = test_scope("net.xvv.dingo.ios", "https://b.example");
        let store_a = SharedKeychainSecretStore::new(scope_a, backend.clone());
        let store_b = SharedKeychainSecretStore::new(scope_b, backend.clone());

        store_a.set_token("tok-ios-1").unwrap();
        let big_cfg = VerifiedConfig {
            revision: 3,
            expires_at: 2_000_000_000,
            device_id: Uuid::new_v4().to_string(),
            yaml: format!("proxies: # {}\n", "y".repeat(64 * 1024)),
            signature: "sig==".to_owned(),
        };
        store_a.set_config(&big_cfg).unwrap();

        assert_eq!(store_a.get_token().unwrap().as_deref(), Some("tok-ios-1"));
        assert_eq!(store_a.get_config().unwrap(), Some(big_cfg));
        assert_eq!(store_b.get_token().unwrap(), None);
        assert_eq!(store_b.get_config().unwrap(), None);

        store_a.delete_token().unwrap();
        store_a.delete_config().unwrap();
        assert_eq!(store_a.get_token().unwrap(), None);
        assert_eq!(store_a.get_config().unwrap(), None);
    }

    #[test]
    fn resolve_app_dir_prefers_local_app_data_on_windows_and_preserves_unix() {
        let local = Some(PathBuf::from("/users/u/AppData/Local"));
        let roaming = Some(PathBuf::from("/users/u/AppData/Roaming"));

        assert_eq!(
            resolve_app_dir(
                Some(" /custom/dir "),
                None,
                local.clone(),
                roaming.clone(),
                "net.xvv.dingo",
                true
            ),
            PathBuf::from(" /custom/dir ")
        );
        assert_eq!(
            resolve_app_dir(
                Some("   "),
                Some(PathBuf::from("/nsh/data")),
                local.clone(),
                roaming.clone(),
                "net.xvv.dingo",
                true
            ),
            PathBuf::from("/nsh/data")
        );
        assert_eq!(
            resolve_app_dir(
                None,
                None,
                local.clone(),
                roaming.clone(),
                "net.xvv.dingo",
                true
            ),
            PathBuf::from("/users/u/AppData/Local/net.xvv.dingo")
        );
        assert_eq!(
            resolve_app_dir(None, None, None, roaming.clone(), "net.xvv.dingo", true),
            PathBuf::from("/users/u/AppData/Roaming/net.xvv.dingo")
        );
        assert_eq!(
            resolve_app_dir(None, None, local, roaming, "net.xvv.dingo", false),
            PathBuf::from("/users/u/AppData/Roaming/net.xvv.dingo")
        );
    }

    #[test]
    fn sanitize_path_component_guards_windows_reserved_names() {
        assert_eq!(sanitize_path_component("net.xvv.dingo"), "net.xvv.dingo");
        assert_eq!(sanitize_path_component("con"), "_con");
        assert_eq!(sanitize_path_component("NUL.txt"), "_NUL.txt");
        assert_eq!(sanitize_path_component("COM1"), "_COM1");
        assert_eq!(sanitize_path_component("lpt9.cfg"), "_lpt9.cfg");
        assert_eq!(sanitize_path_component("..."), DEFAULT_BUNDLE_ID);
    }

    #[test]
    fn sealed_secret_store_round_trips_and_enforces_domain_separation() {
        let root = std::env::temp_dir().join(format!("dingo-dpapi-test-{}", Uuid::new_v4()));
        let scope_a = test_scope("net.xvv.dingo", "https://a.example");
        let scope_b = test_scope("net.xvv.dingo", "https://b.example");
        let store_a = SealedSecretStore::new(root.clone(), &scope_a, XorTagProtector);
        let store_b = SealedSecretStore::new(root.clone(), &scope_b, XorTagProtector);

        assert_eq!(store_a.get_token().unwrap(), None);
        assert_eq!(store_a.get_config().unwrap(), None);

        store_a.set_token("tok-secret-123").unwrap();
        let raw_token = fs::read(store_a.token_path()).unwrap();
        assert!(!raw_token.windows(b"tok-secret-123".len()).any(|w| w == b"tok-secret-123"));
        assert_eq!(store_a.get_token().unwrap().as_deref(), Some("tok-secret-123"));

        let big_yaml = format!("secret-marker: {}\n", "x".repeat(32 * 1024));
        let cfg = VerifiedConfig {
            revision: 7,
            expires_at: 1_900_000_000,
            device_id: Uuid::new_v4().to_string(),
            yaml: big_yaml.clone(),
            signature: "sig==".to_owned(),
        };
        store_a.set_config(&cfg).unwrap();
        let raw_cfg = fs::read(store_a.config_path()).unwrap();
        assert!(!raw_cfg.windows(b"secret-marker".len()).any(|w| w == b"secret-marker"));
        assert!(!root.join("verified-config.json").exists());
        assert_eq!(store_a.get_config().unwrap(), Some(cfg));

        assert_ne!(
            item_entropy(&scope_a, TOKEN_KEY),
            item_entropy(&scope_b, TOKEN_KEY)
        );
        assert!(store_b.get_token().is_err());
        assert!(store_b.get_config().is_err());

        fs::copy(store_a.token_path(), store_a.config_path()).unwrap();
        assert!(store_a.get_config().is_err());

        store_a.delete_token().unwrap();
        store_a.delete_token().unwrap();
        store_a.delete_config().unwrap();
        assert_eq!(store_a.get_token().unwrap(), None);
        assert_eq!(store_a.get_config().unwrap(), None);

        fs::write(store_a.token_path(), vec![0u8; 64 * 1024 + 1]).unwrap();
        assert!(store_a.get_token().is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sealed_secret_store_rejects_symlinks() {
        let root = std::env::temp_dir().join(format!("dingo-dpapi-sym-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("target.txt");
        fs::write(&target, b"hello").unwrap();
        let scope = test_scope("net.xvv.dingo", "https://a.example");
        let store = SealedSecretStore::new(root.clone(), &scope, XorTagProtector);
        std::os::unix::fs::symlink(&target, store.token_path()).unwrap();

        assert_eq!(
            store.get_token().unwrap_err(),
            "Stored secret must be a regular file."
        );
        let _ = fs::remove_dir_all(&root);
    }
}
