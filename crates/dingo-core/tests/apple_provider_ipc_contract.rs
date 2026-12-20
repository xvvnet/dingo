//! Contract tests verifying Apple Host -> Packet Tunnel Provider `status` / `reload`
//! IPC wire payloads against `dingo_core::types` shared definitions and (on macOS)
//! against the production Objective-C encoders in `platform/apple/DingoIPC.h` and
//! `platform/ios/App/DingoHostProviderIPC.m`.

use dingo_core::types::{
    ControlErrorKind, ControlPlaneStatus, ControlRequestId, DiagnosticConnection, FlowRow,
    HostRequest, HostResponse, TunnelState,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase", deny_unknown_fields)]
enum ProviderCommand {
    #[serde(rename_all = "camelCase")]
    Status {
        diagnostics: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        collect: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<ControlRequestId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_epoch: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Reload {
        yaml: String,
        revision: u64,
        diagnostics: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<ControlRequestId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_epoch: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderReply {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    restarted: Option<bool>,
    #[serde(default)]
    request_id: ControlRequestId,
    #[serde(default)]
    session_epoch: u64,
    #[serde(default)]
    state: TunnelState,
    #[serde(default)]
    uploaded: u64,
    #[serde(default)]
    downloaded: u64,
    #[serde(default)]
    connected_at: Option<u64>,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_kind: Option<ControlErrorKind>,
    #[serde(default)]
    connections: Vec<DiagnosticConnection>,
    #[serde(default)]
    active_tcp: u64,
    #[serde(default)]
    flows: Vec<FlowRow>,
    #[serde(default)]
    partial: bool,
}

fn canonical_vectors() -> Vec<(ProviderCommand, Value)> {
    vec![
        (
            ProviderCommand::Status {
                diagnostics: false,
                collect: None,
                revision: None,
                expires_at: None,
                request_id: None,
                session_epoch: None,
            },
            json!({"cmd": "status", "diagnostics": false}),
        ),
        (
            ProviderCommand::Status {
                diagnostics: true,
                collect: Some(false),
                revision: Some(7),
                expires_at: Some(4_102_444_800),
                request_id: None,
                session_epoch: None,
            },
            json!({
                "cmd": "status",
                "diagnostics": true,
                "collect": false,
                "revision": 7,
                "expiresAt": 4_102_444_800_u64,
            }),
        ),
        (
            ProviderCommand::Status {
                diagnostics: true,
                collect: None,
                revision: None,
                expires_at: Some(4_102_444_800),
                request_id: None,
                session_epoch: None,
            },
            json!({
                "cmd": "status",
                "diagnostics": true,
                "expiresAt": 4_102_444_800_u64,
            }),
        ),
        (
            ProviderCommand::Status {
                diagnostics: false,
                collect: Some(true),
                revision: Some(7),
                expires_at: Some(4_102_444_800),
                request_id: Some(501),
                session_epoch: Some(9),
            },
            json!({
                "cmd": "status",
                "diagnostics": false,
                "collect": true,
                "revision": 7,
                "expiresAt": 4_102_444_800_u64,
                "requestId": 501,
                "sessionEpoch": 9,
            }),
        ),
        (
            ProviderCommand::Status {
                diagnostics: false,
                collect: Some(false),
                revision: None,
                expires_at: None,
                request_id: None,
                session_epoch: Some(0),
            },
            json!({
                "cmd": "status",
                "diagnostics": false,
                "collect": false,
                "sessionEpoch": 0,
            }),
        ),
        (
            ProviderCommand::Reload {
                yaml: "proxies: []".to_owned(),
                revision: 8,
                diagnostics: true,
                expires_at: Some(4_102_444_800),
                request_id: None,
                session_epoch: None,
            },
            json!({
                "cmd": "reload",
                "yaml": "proxies: []",
                "revision": 8,
                "diagnostics": true,
                "expiresAt": 4_102_444_800_u64,
            }),
        ),
        (
            ProviderCommand::Reload {
                yaml: "proxies: []".to_owned(),
                revision: 8,
                diagnostics: false,
                expires_at: None,
                request_id: None,
                session_epoch: None,
            },
            json!({
                "cmd": "reload",
                "yaml": "proxies: []",
                "revision": 8,
                "diagnostics": false,
            }),
        ),
        (
            ProviderCommand::Reload {
                yaml: "proxies: []".to_owned(),
                revision: 8,
                diagnostics: false,
                expires_at: Some(4_102_444_800),
                request_id: Some(502),
                session_epoch: Some(10),
            },
            json!({
                "cmd": "reload",
                "yaml": "proxies: []",
                "revision": 8,
                "diagnostics": false,
                "expiresAt": 4_102_444_800_u64,
                "requestId": 502,
                "sessionEpoch": 10,
            }),
        ),
        (
            ProviderCommand::Reload {
                yaml: "proxies: []".to_owned(),
                revision: 8,
                diagnostics: false,
                expires_at: None,
                request_id: None,
                session_epoch: Some(0),
            },
            json!({
                "cmd": "reload",
                "yaml": "proxies: []",
                "revision": 8,
                "diagnostics": false,
                "sessionEpoch": 0,
            }),
        ),
    ]
}

#[test]
fn provider_command_vectors_align_with_rust_host_request_contract() {
    for (cmd, expected_json) in canonical_vectors() {
        assert_eq!(serde_json::to_value(&cmd).unwrap(), expected_json);
        assert_eq!(
            serde_json::from_value::<ProviderCommand>(expected_json).unwrap(),
            cmd
        );
    }

    // Verify shared field names & expiry/renewal omission rules match `HostRequest`.
    let status_req = serde_json::to_value(HostRequest::status_with_renewal(
        true,
        Some(7),
        Some(4_102_444_800),
    ))
    .unwrap();
    assert_eq!(status_req["action"], "status");
    assert_eq!(status_req["diagnostics"], true);
    assert_eq!(status_req["revision"], 7);
    assert_eq!(status_req["expiresAt"], 4_102_444_800_u64);

    let no_renewal =
        serde_json::to_value(HostRequest::status_with_renewal(false, Some(7), None)).unwrap();
    assert!(no_renewal.get("revision").is_none());
    assert!(no_renewal.get("expiresAt").is_none());

    let reload_req =
        serde_json::to_value(HostRequest::reload("proxies: []".to_owned(), 8, false, 0)).unwrap();
    assert_eq!(reload_req["action"], "reload");
    assert_eq!(reload_req["yaml"], "proxies: []");
    assert_eq!(reload_req["revision"], 8);
    assert_eq!(reload_req["diagnostics"], false);
    assert!(reload_req.get("expiresAt").is_none());
}

#[test]
fn provider_replies_align_with_host_response_and_control_plane_types() {
    // Legacy macOS status reply (omits flows/activeTcp/partial/connections/requestId/sessionEpoch).
    let legacy = json!({
        "state": "connected",
        "uploaded": 123,
        "downloaded": 456,
        "connectedAt": 1_700_000_000_000_u64,
        "revision": 7,
        "error": null,
    });
    let reply: ProviderReply = serde_json::from_value(legacy.clone()).unwrap();
    let host_resp: HostResponse = serde_json::from_value(legacy).unwrap();
    assert_eq!(reply.state, TunnelState::Connected);
    assert_eq!(host_resp.state, TunnelState::Connected);
    assert_eq!(reply.uploaded, host_resp.uploaded);
    assert_eq!(reply.downloaded, host_resp.downloaded);
    assert_eq!(reply.revision, host_resp.revision);
    assert!(reply.flows.is_empty() && !reply.partial && reply.active_tcp == 0);

    // iOS stale-session & expired replies match `ControlErrorKind` and `ControlPlaneStatus`.
    let stale = json!({
        "ok": false,
        "restarted": false,
        "requestId": 80,
        "sessionEpoch": 9,
        "state": "connected",
        "uploaded": 10,
        "downloaded": 20,
        "connectedAt": 1_700_000_000_000_u64,
        "revision": 6,
        "error": "Stale session epoch. Tunnel control state changed.",
        "errorKind": "staleSession",
    });
    let stale_reply: ProviderReply = serde_json::from_value(stale.clone()).unwrap();
    let ctrl_status: ControlPlaneStatus = serde_json::from_value(stale).unwrap();
    assert_eq!(stale_reply.ok, Some(false));
    assert_eq!(stale_reply.restarted, Some(false));
    assert_eq!(stale_reply.error_kind, Some(ControlErrorKind::StaleSession));
    assert_eq!(ctrl_status.request_id, 80);
    assert_eq!(ctrl_status.session_epoch, 9);
    assert_eq!(ctrl_status.error_kind, Some(ControlErrorKind::StaleSession));

    let expired = json!({
        "ok": false,
        "requestId": 81,
        "sessionEpoch": 9,
        "state": "connected",
        "error": "VPN configuration has expired. Please sync to renew.",
        "errorKind": "expired",
    });
    let expired_reply: ProviderReply = serde_json::from_value(expired).unwrap();
    assert_eq!(expired_reply.error_kind, Some(ControlErrorKind::Expired));
}

#[cfg(target_os = "macos")]
#[test]
fn production_apple_encoders_match_canonical_vectors() {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf();

    let tmp_dir = std::env::temp_dir().join(format!(
        "dingo-apple-ipc-contract-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(tmp_dir.clone());

    let probe_m = tmp_dir.join("probe.m");
    let probe_bin = tmp_dir.join("probe");
    fs::write(
        &probe_m,
        r#"
#import <Foundation/Foundation.h>
#import "DingoIPC.h"
#import "DingoHostProviderIPC.h"

int main(void) {
    @autoreleasepool {
        NSArray *vectors = @[
            DingoIPCStatusCommand(NO, nil, 7, 0),
            DingoIPCStatusCommand(YES, @NO, 7, 4102444800LL),
            DingoIPCStatusCommand(YES, nil, 0, 4102444800LL),
            [DingoHostProviderIPC statusCommandWithRevision:7 expiresAt:4102444800LL includeStatusFields:YES requestId:501 sessionEpoch:9],
            [DingoHostProviderIPC statusCommandWithRevision:0 expiresAt:0 includeStatusFields:NO requestId:0 sessionEpoch:0],
            DingoIPCReloadCommand(@"proxies: []", 8, YES, 4102444800LL),
            DingoIPCReloadCommand(@"proxies: []", 8, NO, 0),
            [DingoHostProviderIPC reloadCommandWithYAML:@"proxies: []" revision:8 expiresAt:4102444800LL requestId:502 sessionEpoch:10],
            [DingoHostProviderIPC reloadCommandWithYAML:@"proxies: []" revision:8 expiresAt:0 requestId:0 sessionEpoch:0],
        ];
        NSError *err = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:vectors options:0 error:&err];
        if (!json || err) {
            fprintf(stderr, "serialize failed: %s\n", err.localizedDescription.UTF8String);
            return 1;
        }
        fwrite(json.bytes, 1, json.length, stdout);
    }
    return 0;
}
"#,
    )
    .unwrap();

    let mut cc = Command::new("xcrun");
    for var in [
        "SDKROOT",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "XCODE_XCCONFIG_FILE",
        "CPATH",
        "LIBRARY_PATH",
    ] {
        cc.env_remove(var);
    }
    let compile = cc
        .args(["--sdk", "macosx", "clang"])
        .args(["-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror"])
        .arg("-I")
        .arg(repo_root.join("platform/apple"))
        .arg("-I")
        .arg(repo_root.join("platform/ios/Shared"))
        .arg("-I")
        .arg(repo_root.join("platform/ios/App"))
        .arg(&probe_m)
        .arg(repo_root.join("platform/ios/App/DingoHostAsyncBox.m"))
        .arg(repo_root.join("platform/ios/App/DingoHostProviderIPC.m"))
        .args(["-framework", "Foundation", "-framework", "NetworkExtension"])
        .arg("-o")
        .arg(&probe_bin)
        .output()
        .expect("compile ObjC IPC probe");
    assert!(
        compile.status.success(),
        "ObjC IPC probe failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&probe_bin)
        .output()
        .expect("run ObjC IPC probe");
    assert!(
        run.status.success(),
        "ObjC IPC probe failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let raw_values: Vec<Value> = serde_json::from_slice(&run.stdout).unwrap();
    let decoded: Vec<ProviderCommand> = serde_json::from_slice(&run.stdout).unwrap();
    let expected = canonical_vectors();
    assert_eq!(raw_values.len(), expected.len());
    for (idx, ((expected_cmd, expected_json), (actual_cmd, actual_json))) in expected
        .into_iter()
        .zip(decoded.into_iter().zip(raw_values))
        .enumerate()
    {
        assert_eq!(actual_json, expected_json, "raw JSON mismatch at vector {idx}");
        assert_eq!(actual_cmd, expected_cmd, "serde decode mismatch at vector {idx}");
    }
}
