//! Offline `--self-test` verification suite with zero network, TUN, DNS, route, or
//! recovery-journal side effects.
//!
//! Verifies wire protocol, length-prefixed framing, request validation, lifecycle state machine,
//! expiry & status renewal, last-good reload & rollback, diagnostics forwarding, cross-user
//! isolation, watchdog session logoff & power-resume handling, security invariants, and
//! (on Windows) SDDL parsing and ephemeral named pipe I/O.

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::manager::{
    CallerIdentity, Clock, EngineFactory, EngineHandle, OwnerProcess, ProcessInstanceId,
    RecoveryOps, TunnelManager, WatchdogWaker,
};
use crate::protocol::{
    HostRequest, HostResponse, MAX_FRAME_BYTES, TunnelState, decode_frame_len, encode_response_json,
    parse_and_validate_request, read_frame, write_frame,
};
use crate::security::{
    PROTECTED_PATH_WRITE_MASK, derive_adjacent_client_path, is_privileged_owner_sid,
};

pub fn run_self_test() -> Result<Vec<&'static str>, String> {
    let mut passed = Vec::new();

    check_protocol_and_framing()?;
    passed.push("protocol_and_framing");

    check_security_invariants()?;
    passed.push("security_invariants");

    check_lifecycle_expiry_and_rollback()?;
    passed.push("lifecycle_expiry_and_rollback");

    check_watchdog_power_and_logoff()?;
    passed.push("watchdog_power_and_logoff");

    #[cfg(windows)]
    {
        check_windows_offline_primitives()?;
        passed.push("windows_sddl_path_and_ephemeral_pipe");
    }

    Ok(passed)
}

fn check_protocol_and_framing() -> Result<(), String> {
    let req = HostRequest {
        action: "connect".to_owned(),
        yaml: Some("secret-token: do-not-log".to_owned()),
        revision: Some(42),
        diagnostics: Some(true),
        expires_at: Some(2_000_000_000),
        resource_source: None,
        probe: None,
    };
    if format!("{req:?}").contains("do-not-log") {
        return Err("HostRequest Debug output leaked YAML payload".to_owned());
    }

    let raw = serde_json::to_vec(&req).map_err(|e| format!("serialize req failed: {e}"))?;
    let mut wire = Vec::new();
    write_frame(&mut wire, &raw)?;
    let mut cursor = Cursor::new(wire);
    let roundtrip = read_frame(&mut cursor)?;
    if roundtrip != raw {
        return Err("IPC frame round-trip mismatch".to_owned());
    }

    if decode_frame_len(0u32.to_le_bytes()).is_ok() {
        return Err("0-byte frame header should be rejected".to_owned());
    }
    if decode_frame_len(((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()).is_ok() {
        return Err(">4MiB frame header should be rejected".to_owned());
    }

    if parse_and_validate_request(br#"{"action":"status","cmd":"whoami"}"#).is_ok() {
        return Err("Unknown request field should be rejected".to_owned());
    }
    if parse_and_validate_request(br#"{"action":"connect","yaml":"x","revision":1,"expiresAt":0}"#)
        .is_ok()
    {
        return Err("Non-positive expiresAt should be rejected".to_owned());
    }

    let resp = HostResponse {
        sampled_at: None,
        state: TunnelState::Connected,
        uploaded: 10,
        downloaded: 20,
        connected_at: Some(1_700_000_000_123),
        error: None,
        revision: 42,
        connections: vec![serde_json::json!({"id": "c1"})],
        active_tcp: 1,
        flows: vec![serde_json::json!({"id": "f1"})],
        partial: false,
        probe_result: None,
    };
    let encoded = encode_response_json(&resp);
    let decoded: HostResponse =
        serde_json::from_slice(&encoded).map_err(|e| format!("decode resp failed: {e}"))?;
    if decoded != resp {
        return Err("HostResponse JSON round-trip mismatch".to_owned());
    }
    Ok(())
}

fn check_security_invariants() -> Result<(), String> {
    let (dir, client) = derive_adjacent_client_path(r"C:\Program Files\Dingo\DingoService.exe")?;
    if dir != r"C:\Program Files\Dingo" || client != r"C:\Program Files\Dingo\Dingo.exe" {
        return Err("Adjacent client path derivation mismatch".to_owned());
    }
    if !is_privileged_owner_sid("S-1-5-18")
        || !is_privileged_owner_sid("S-1-5-32-544")
        || is_privileged_owner_sid("S-1-5-32-545")
    {
        return Err("Privileged owner SID policy check failed".to_owned());
    }
    if (0x0012_00A9 & PROTECTED_PATH_WRITE_MASK) != 0 {
        return Err("Read+Execute mask unexpectedly flagged as writable".to_owned());
    }
    Ok(())
}

struct TestClock(AtomicU64);

impl TestClock {
    fn new_secs(secs: u64) -> Self {
        Self(AtomicU64::new(secs * 1000))
    }

    fn advance_secs(&self, delta: u64) {
        self.0.fetch_add(delta * 1000, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct OfflineHarness {
    events: Mutex<Vec<String>>,
    fail_reload_kill: AtomicBool,
    up: AtomicU64,
    down: AtomicU64,
}

impl OfflineHarness {
    fn push(&self, s: impl Into<String>) {
        self.events.lock().unwrap().push(s.into());
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

struct OfflineEngine {
    h: Arc<OfflineHarness>,
    alive: bool,
}

impl EngineHandle for OfflineEngine {
    fn probe_handle(&self) -> Option<dingo_engine::probe::ProbeHandle> {
        None
    }

    fn traffic(&self) -> Option<dingo_engine::stats::Traffic> {
        self.alive.then(|| {
            dingo_engine::stats::Traffic::new(
                self.h.up.load(Ordering::SeqCst),
                self.h.down.load(Ordering::SeqCst),
            )
        })
    }

    fn reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String> {
        self.h
            .push(format!("reload(len={},diag={diagnostics})", yaml.len()));
        if self.h.fail_reload_kill.swap(false, Ordering::SeqCst) {
            self.alive = false;
            return Err("bad config".to_owned());
        }
        Ok(())
    }

    fn status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String> {
        if !self.alive {
            return Err("stopped".to_owned());
        }
        Ok(serde_json::json!({
            "uploaded": self.h.up.load(Ordering::SeqCst),
            "downloaded": self.h.down.load(Ordering::SeqCst),
            "connections": if diagnostics { serde_json::json!([{"id": "d1"}]) } else { serde_json::json!([]) },
            "flows": [{"id": "f1"}],
            "activeTcp": 2,
            "partial": false
        }))
    }

    fn stop(&mut self) -> Result<(), String> {
        self.alive = false;
        self.h.push("stop");
        Ok(())
    }
}

struct OfflineFactory(Arc<OfflineHarness>);

impl EngineFactory for OfflineFactory {
    type Engine = OfflineEngine;

    fn start(&self, yaml: &str, diagnostics: bool) -> Result<Self::Engine, String> {
        self.0
            .push(format!("start(len={},diag={diagnostics})", yaml.len()));
        self.0.up.store(0, Ordering::SeqCst);
        self.0.down.store(0, Ordering::SeqCst);
        Ok(OfflineEngine {
            h: Arc::clone(&self.0),
            alive: true,
        })
    }
}

struct OfflineRecovery(Arc<OfflineHarness>);

impl RecoveryOps for OfflineRecovery {
    fn prepare(&self) -> Result<(), String> {
        self.0.push("prepare");
        Ok(())
    }

    fn connected(&self) -> Result<(), String> {
        self.0.push("connected");
        Ok(())
    }

    fn restore(&self) -> Result<(), String> {
        self.0.push("restore");
        Ok(())
    }
}

fn check_lifecycle_expiry_and_rollback() -> Result<(), String> {
    let h = Arc::new(OfflineHarness::default());
    let mgr = TunnelManager::new(
        OfflineFactory(Arc::clone(&h)),
        OfflineRecovery(Arc::clone(&h)),
        TestClock::new_secs(1_700_000_000),
    );
    let user_a = CallerIdentity {
        pid: 100,
        session_id: 1,
        user_sid: "S-1-5-21-100".to_owned(),
        process: None,
    };
    let user_b = CallerIdentity {
        pid: 200,
        session_id: 2,
        user_sid: "S-1-5-21-200".to_owned(),
        process: None,
    };

    mgr.startup_cleanup()?;
    if h.take() != vec!["restore"] {
        return Err("startup_cleanup did not invoke restore()".to_owned());
    }
    if mgr.handle_raw_request(&user_a, br#"{"action":"status"}"#).state != TunnelState::Disconnected
    {
        return Err("Service must start Disconnected".to_owned());
    }

    // Connect
    let conn = mgr.handle_raw_request(
        &user_a,
        br#"{"action":"connect","yaml":"good-v1","revision":1,"diagnostics":false,"expiresAt":1700000060}"#,
    );
    if conn.state != TunnelState::Connected || conn.connected_at != Some(1_700_000_000_000) {
        return Err("Connect did not enter Connected state with Unix ms connectedAt".to_owned());
    }
    if h.take() != vec!["prepare", "start(len=7,diag=false)", "connected"] {
        return Err("Connect did not call prepare -> start -> connected".to_owned());
    }

    // Status forwards diagnostics + telemetry and renews expiry on matching revision.
    h.up.store(400, Ordering::SeqCst);
    h.down.store(800, Ordering::SeqCst);
    let st = mgr.handle_raw_request(
        &user_a,
        br#"{"action":"status","diagnostics":true,"revision":1,"expiresAt":1700000300}"#,
    );
    if st.uploaded != 400
        || st.downloaded != 800
        || st.connections.len() != 1
        || st.flows.len() != 1
        || st.active_tcp != 2
    {
        return Err("Status did not forward diagnostics and telemetry".to_owned());
    }

    // Other interactive user is blocked from reading flows/diagnostics or mutating.
    let denied = mgr.handle_raw_request(&user_b, br#"{"action":"status","diagnostics":true}"#);
    if denied.state != TunnelState::Error
        || !denied.connections.is_empty()
        || !denied.flows.is_empty()
    {
        return Err("Cross-user session isolation failed".to_owned());
    }

    // Failed reload that kills engine rolls back cleanly to last-good config and preserves counters.
    h.fail_reload_kill.store(true, Ordering::SeqCst);
    let rb = mgr.handle_raw_request(
        &user_a,
        br#"{"action":"reload","yaml":"broken-v2","revision":2,"diagnostics":false}"#,
    );
    if rb.state != TunnelState::Connected || rb.revision != 1 || rb.error.is_none() {
        return Err("Failed reload rollback did not preserve last-good session".to_owned());
    }
    h.up.store(10, Ordering::SeqCst);
    h.down.store(20, Ordering::SeqCst);
    let post_rb = mgr.handle_raw_request(&user_a, br#"{"action":"status","diagnostics":false}"#);
    if post_rb.uploaded != 410 || post_rb.downloaded != 820 || !post_rb.connections.is_empty() {
        return Err("Counters not monotonic or diagnostics leaked after rollback".to_owned());
    }

    // Disconnect cleans up.
    h.take();
    let disc = mgr.handle_raw_request(&user_a, br#"{"action":"disconnect"}"#);
    if disc.state != TunnelState::Disconnected || h.take() != vec!["stop", "restore"] {
        return Err("Disconnect did not stop engine and call restore".to_owned());
    }

    Ok(())
}

fn check_watchdog_power_and_logoff() -> Result<(), String> {
    let h = Arc::new(OfflineHarness::default());
    let clock = Arc::new(TestClock::new_secs(1_700_000_000));
    struct SharedClock(Arc<TestClock>);
    impl Clock for SharedClock {
        fn now_ms(&self) -> u64 {
            self.0.now_ms()
        }
    }

    let mgr = Arc::new(TunnelManager::new(
        OfflineFactory(Arc::clone(&h)),
        OfflineRecovery(Arc::clone(&h)),
        SharedClock(Arc::clone(&clock)),
    ));
    let watchdog = mgr.start_watchdog();

    let user = CallerIdentity {
        pid: 300,
        session_id: 5,
        user_sid: "S-1-5-21-300".to_owned(),
        process: None,
    };

    // 1. Power-resume expiry test: advance fake clock past deadline, signal power resume.
    let c1 = mgr.handle_raw_request(
        &user,
        br#"{"action":"connect","yaml":"cfg1","revision":1,"expiresAt":1700000100}"#,
    );
    if c1.state != TunnelState::Connected {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Watchdog test connect #1 failed".to_owned());
    }
    clock.advance_secs(150);
    mgr.notify_power_resume();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = mgr.handle_raw_request(&user, br#"{"action":"status"}"#);
        if st.state == TunnelState::Error {
            break;
        }
        if Instant::now() >= deadline {
            mgr.shutdown();
            let _ = watchdog.join();
            return Err("Watchdog did not expire tunnel after power resume".to_owned());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // 2. Session logoff test: connect again, signal logoff of session 5, verify clean disconnect.
    let c2 = mgr.handle_raw_request(
        &user,
        br#"{"action":"connect","yaml":"cfg2","revision":2}"#,
    );
    if c2.state != TunnelState::Connected {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Watchdog test connect #2 failed".to_owned());
    }
    mgr.notify_session_logoff(5);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = mgr.handle_raw_request(&user, br#"{"action":"status"}"#);
        if st.state == TunnelState::Disconnected {
            break;
        }
        if Instant::now() >= deadline {
            mgr.shutdown();
            let _ = watchdog.join();
            return Err("Watchdog did not disconnect tunnel on owner session logoff".to_owned());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // 3. Owner process crash/termination + stale generation + cross-session + duplicate watchdog.
    struct OfflineProcess {
        instance: ProcessInstanceId,
        exited: AtomicBool,
        waker: Mutex<Option<WatchdogWaker>>,
    }
    impl OfflineProcess {
        fn new(pid: u32, creation_time: u64) -> Arc<Self> {
            Arc::new(Self {
                instance: ProcessInstanceId { pid, creation_time },
                exited: AtomicBool::new(false),
                waker: Mutex::new(None),
            })
        }
        fn exit(&self) {
            self.exited.store(true, Ordering::Release);
            let waker = self.waker.lock().ok().and_then(|w| w.clone());
            if let Some(w) = waker {
                w();
            }
        }
    }
    impl OwnerProcess for OfflineProcess {
        fn instance_id(&self) -> ProcessInstanceId {
            self.instance
        }
        fn has_exited(&self) -> bool {
            self.exited.load(Ordering::Acquire)
        }
        fn set_exit_waker(&self, waker: Option<WatchdogWaker>) {
            let fire = if let Ok(mut slot) = self.waker.lock() {
                *slot = waker.clone();
                if self.exited.load(Ordering::Acquire) {
                    waker
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(w) = fire {
                w();
            }
        }
    }

    let dup_watchdog = mgr.start_watchdog();
    if dup_watchdog.is_active() {
        mgr.shutdown();
        let _ = dup_watchdog.join();
        let _ = watchdog.join();
        return Err("Duplicate start_watchdog unexpectedly spawned a second thread".to_owned());
    }
    let _ = dup_watchdog.join();

    let proc_a = OfflineProcess::new(301, 1_000);
    let caller_a = CallerIdentity {
        pid: 301,
        session_id: 5,
        user_sid: "S-1-5-21-300".to_owned(),
        process: Some(Arc::clone(&proc_a) as Arc<dyn OwnerProcess>),
    };
    let c3 = mgr.handle_raw_request(&caller_a, br#"{"action":"connect","yaml":"cfg3","revision":3}"#);
    if c3.state != TunnelState::Connected {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Watchdog test connect #3 failed".to_owned());
    }
    let gen_a = mgr.active_session_gen().unwrap_or(0);

    // Same user in a different session is denied.
    let other_session = CallerIdentity {
        pid: 302,
        session_id: 6,
        user_sid: "S-1-5-21-300".to_owned(),
        process: None,
    };
    if mgr.handle_raw_request(&other_session, br#"{"action":"status"}"#).state != TunnelState::Error {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Cross-session isolation failed for same user SID".to_owned());
    }

    // Secondary status caller exiting does not drop owner A's tunnel.
    let proc_b = OfflineProcess::new(303, 1_001);
    let caller_b = CallerIdentity {
        pid: 303,
        session_id: 5,
        user_sid: "S-1-5-21-300".to_owned(),
        process: Some(Arc::clone(&proc_b) as Arc<dyn OwnerProcess>),
    };
    if mgr.handle_raw_request(&caller_b, br#"{"action":"status"}"#).state != TunnelState::Connected {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Same-session secondary status query failed".to_owned());
    }
    proc_b.exit();
    std::thread::sleep(Duration::from_millis(20));
    if mgr.handle_raw_request(&caller_a, br#"{"action":"status"}"#).state != TunnelState::Connected {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Secondary status caller exit dropped active owner tunnel".to_owned());
    }

    // Owner A exits -> watchdog cleanly disconnects and restores.
    proc_a.exit();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = mgr.handle_raw_request(&user, br#"{"action":"status"}"#);
        if st.state == TunnelState::Disconnected {
            break;
        }
        if Instant::now() >= deadline {
            mgr.shutdown();
            let _ = watchdog.join();
            return Err("Watchdog did not disconnect tunnel on owner process exit".to_owned());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // PID reuse with newer creation timestamp + stale generation cannot kill the new session.
    let proc_reused = OfflineProcess::new(301, 2_000);
    let caller_reused = CallerIdentity {
        pid: 301,
        session_id: 5,
        user_sid: "S-1-5-21-300".to_owned(),
        process: Some(Arc::clone(&proc_reused) as Arc<dyn OwnerProcess>),
    };
    if mgr
        .handle_raw_request(&caller_reused, br#"{"action":"connect","yaml":"cfg4","revision":4}"#)
        .state
        != TunnelState::Connected
    {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Watchdog test connect #4 failed".to_owned());
    }
    if mgr.disconnect_if_owner_exited(gen_a) {
        mgr.shutdown();
        let _ = watchdog.join();
        return Err("Stale watchdog generation disconnected newer session after PID reuse".to_owned());
    }

    mgr.shutdown();
    watchdog
        .join()
        .map_err(|_| "Watchdog thread panicked during self-test".to_owned())?;
    Ok(())
}

#[cfg(windows)]
fn check_windows_offline_primitives() -> Result<(), String> {
    // 1. Validate production restricted pipe SDDL parses cleanly via Win32 API.
    let _sd = crate::security::build_restricted_pipe_sd()?;

    // 2. Validate native image path & adjacent `Dingo.exe` resolution.
    let _expected = crate::security::ExpectedClient::from_current_service_exe()?;

    // 3. Validate Win32 process handle open (QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
    //    creation timestamp lookup, and non-blocking exit wait against the current process.
    crate::security::VerifiedProcess::verify_current_process_self_test()?;

    // 4. Validate Win32 overlapped named pipe + length-prefixed framing on an isolated temp pipe.
    crate::pipe::run_ephemeral_pipe_self_test()?;
    Ok(())
}
