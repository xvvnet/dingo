//! Safe service logging.
//!
//! Security invariant: NEVER log configuration YAML, credentials, tokens, domains,
//! flow rows, or diagnostic connection payloads. All messages are sanitized to strip
//! control characters and bounded in length.

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_LOG_CHARS: usize = 512;

#[cfg(windows)]
static EVENT_LOG_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable Windows Event Log reporting (used in SCM service mode).
#[cfg(windows)]
pub fn enable_event_log() {
    EVENT_LOG_ENABLED.store(true, Ordering::Release);
}

/// Sanitize an arbitrary string (such as an error returned by engine/recovery)
/// before surfacing it in logs or IPC responses.
pub fn sanitize_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOG_CHARS));
    for ch in raw.chars() {
        if out.chars().count() >= MAX_LOG_CHARS {
            out.push_str("...");
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

pub fn info(msg: &str) {
    emit(Level::Info, msg);
}

pub fn warn(msg: &str) {
    emit(Level::Warn, msg);
}

pub fn error(msg: &str) {
    emit(Level::Error, msg);
}

#[derive(Clone, Copy)]
enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn tag(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

fn emit(level: Level, raw: &str) {
    let clean = sanitize_message(raw);
    if clean.is_empty() {
        return;
    }

    #[cfg(windows)]
    if EVENT_LOG_ENABLED.load(Ordering::Acquire) {
        report_windows_event(level, &clean);
        return;
    }

    eprintln!("[DingoService] [{}] {}", level.tag(), clean);
}

#[cfg(windows)]
fn report_windows_event(level: Level, msg: &str) {
    use std::ptr;
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
        EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };

    let source: Vec<u16> = "DingoService\0".encode_utf16().collect();
    let wide_msg: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let (event_type, event_id) = match level {
        Level::Info => (EVENTLOG_INFORMATION_TYPE, 1000u32),
        Level::Warn => (EVENTLOG_WARNING_TYPE, 2000u32),
        Level::Error => (EVENTLOG_ERROR_TYPE, 3000u32),
    };

    // SAFETY: `source` and `wide_msg` are NUL-terminated UTF-16 buffers valid for the calls.
    unsafe {
        let handle = RegisterEventSourceW(ptr::null(), source.as_ptr());
        if !handle.is_null() {
            let strings = [wide_msg.as_ptr()];
            let _ = ReportEventW(
                handle,
                event_type,
                0,
                event_id,
                ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                ptr::null(),
            );
            let _ = DeregisterEventSource(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls_and_bounds_length() {
        assert_eq!(sanitize_message("hello\r\nworld\x00\x1b[31m!"), "hello world[31m!");
        let huge = "a".repeat(2000);
        let cleaned = sanitize_message(&huge);
        assert!(cleaned.ends_with("..."));
        assert!(cleaned.chars().count() <= MAX_LOG_CHARS + 3);
    }
}
