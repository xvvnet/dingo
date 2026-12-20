//! Cross-layer contract regression tests for the host bridge wire protocol.
//!
//! Validates the strongly typed Rust DTOs (`HostAction`, `HostRequest`, `HostResponse`,
//! `ControlPlaneStatus`, `ControlErrorKind`, `TunnelState`, `Snapshot`) against:
//! 1. A shared JSON fixture covering camelCase wire values, `requestId`, `sessionEpoch`,
//!    error classification, and legacy responses omitting newer metadata/telemetry fields.
//! 2. On macOS, a live Objective-C (`Foundation` / `NSJSONSerialization`) + C ABI probe
//!    compiled against the public Apple headers (`platform/apple/DingoIPC.h`,
//!    `platform/macos/DingoHost.h`, `platform/ios/App/DingoHostBridge.h`,
//!    `platform/ios/Shared/DingoSharedKeychain.h`, and
//!    `crates/dingo-tunnel-control/include/dingo_tunnel_control.h`).

use std::collections::{BTreeMap, BTreeSet};

use dingo_core::types::{
    ControlErrorKind, ControlPlaneStatus, HostAction, HostRequest, HostResponse, Snapshot,
    TunnelState, classify_control_error,
};
use serde::Deserialize;
use serde_json::{Value, json};

const FIXTURE_JSON: &str = include_str!("fixtures/host_protocol_contract.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContractFixture {
    actions: Vec<String>,
    invalid_actions: Vec<String>,
    states: Vec<String>,
    error_kinds: Vec<ErrorKindCase>,
    requests: BTreeMap<String, Value>,
    responses: BTreeMap<String, Value>,
    control_plane_statuses: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorKindCase {
    c_code: u32,
    wire: String,
    sample_message: String,
}

fn load_fixture() -> ContractFixture {
    serde_json::from_str(FIXTURE_JSON).expect("parse host_protocol_contract.json")
}

#[test]
fn host_action_wire_values_and_string_compatibility() {
    let fixture = load_fixture();

    let rust_wires: Vec<String> = HostAction::ALL
        .iter()
        .map(|action| {
            let wire = serde_json::to_value(action).expect("serialize HostAction");
            let wire_str = wire.as_str().expect("HostAction serializes as JSON string");
            assert_eq!(wire_str, action.as_str());
            assert_eq!(action.to_string(), wire_str);
            assert_eq!(action.as_ref(), wire_str);
            assert_eq!(*action, wire_str);
            assert_eq!(wire_str, *action);
            assert_eq!(*action, *wire_str);
            assert_eq!(*wire_str, *action);
            let round_tripped: HostAction =
                serde_json::from_value(wire.clone()).expect("deserialize HostAction");
            assert_eq!(round_tripped, *action);
            wire_str.to_owned()
        })
        .collect();

    assert_eq!(rust_wires, fixture.actions);

    // Every invalid action string, non-string value, and missing field must fail deserialization.
    for bad in &fixture.invalid_actions {
        let payload = json!({ "action": bad });
        assert!(
            serde_json::from_value::<HostRequest>(payload).is_err(),
            "expected invalid HostRequest action {bad:?} to be rejected"
        );
    }
    for bad_payload in [
        json!({}),
        json!({ "action": null }),
        json!({ "action": 1 }),
        json!({ "action": true }),
        json!({ "action": ["status"] }),
    ] {
        assert!(
            serde_json::from_value::<HostRequest>(bad_payload.clone()).is_err(),
            "expected malformed action payload {bad_payload} to be rejected"
        );
    }
}

#[test]
fn host_request_constructors_and_fixture_round_trip() {
    let fixture = load_fixture();
    let windows_allowed_keys: BTreeSet<&str> =
        ["action", "yaml", "revision", "diagnostics", "expiresAt"]
            .into_iter()
            .collect();

    let legacy_cases = [
        ("statusLegacy", HostRequest::status(false)),
        (
            "statusRenewalLegacy",
            HostRequest::status_with_renewal(true, Some(7), Some(4_102_444_800)),
        ),
        (
            "connectLegacy",
            HostRequest::connect("mixed-port: 7890".to_owned(), 3, false, 4_102_444_800),
        ),
        (
            "reloadLegacy",
            HostRequest::reload("mixed-port: 7891".to_owned(), 4, true, 4_102_444_800),
        ),
        ("disconnectLegacy", HostRequest::disconnect()),
    ];

    for (name, built) in legacy_cases {
        let expected = fixture
            .requests
            .get(name)
            .unwrap_or_else(|| panic!("missing fixture request {name}"));
        let serialized = serde_json::to_value(&built).expect("serialize HostRequest");
        assert_eq!(&serialized, expected, "constructor mismatch for {name}");

        // Legacy/desktop requests must omit requestId/sessionEpoch so strict allowlists
        // (such as the Windows named-pipe service) accept every constructor payload unchanged.
        let obj = serialized
            .as_object()
            .expect("HostRequest serializes to JSON object");
        for key in obj.keys() {
            assert!(
                windows_allowed_keys.contains(key.as_str()),
                "legacy request {name} emitted unexpected wire key {key:?}"
            );
        }

        let decoded: HostRequest =
            serde_json::from_value(expected.clone()).expect("deserialize fixture HostRequest");
        assert_eq!(decoded, built, "round-trip mismatch for {name}");
    }

    // status_with_renewal drops incomplete or zero renewal pairs cleanly.
    let zero_renewal = HostRequest::status_with_renewal(false, Some(0), Some(4_102_444_800));
    assert_eq!(zero_renewal.revision, None);
    assert_eq!(zero_renewal.expires_at, None);
    assert_eq!(
        serde_json::to_value(&zero_renewal).unwrap(),
        fixture.requests["statusLegacy"]
    );

    // Correlated requests preserve camelCase requestId and sessionEpoch on round-trip.
    for (name, expected_action, expected_id, expected_epoch) in [
        ("statusCorrelated", HostAction::Status, 101u64, 7u64),
        ("connectCorrelated", HostAction::Connect, 102u64, 7u64),
        ("reloadCorrelated", HostAction::Reload, 103u64, 7u64),
        ("disconnectCorrelated", HostAction::Disconnect, 104u64, 7u64),
    ] {
        let raw = &fixture.requests[name];
        let parsed: HostRequest =
            serde_json::from_value(raw.clone()).expect("deserialize correlated HostRequest");
        assert_eq!(parsed.action, expected_action);
        assert_eq!(parsed.request_id, Some(expected_id));
        assert_eq!(parsed.session_epoch, Some(expected_epoch));
        assert_eq!(
            serde_json::to_value(&parsed).expect("re-serialize correlated HostRequest"),
            *raw
        );
    }
}

#[test]
fn host_response_and_control_status_contract_with_legacy_missing_fields() {
    let fixture = load_fixture();

    // All TunnelState wire values match fixture.states.
    let rust_states: Vec<String> = [
        TunnelState::Disconnected,
        TunnelState::Connecting,
        TunnelState::Connected,
        TunnelState::Disconnecting,
        TunnelState::Error,
    ]
    .iter()
    .map(|st| {
        serde_json::to_value(st)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    })
    .collect();
    assert_eq!(rust_states, fixture.states);

    // Legacy minimal reply missing every optional/newer field defaults safely.
    let minimal: HostResponse =
        serde_json::from_value(fixture.responses["legacyMinimalDisconnected"].clone())
            .expect("decode minimal legacy HostResponse");
    assert_eq!(minimal, HostResponse::default());
    assert_eq!(minimal.request_id, 0);
    assert_eq!(minimal.session_epoch, 0);
    assert_eq!(minimal.error_kind, None);
    assert!(minimal.connections.is_empty());
    assert!(minimal.flows.is_empty());
    assert_eq!(minimal.active_tcp, 0);
    assert!(!minimal.partial);

    // Legacy Apple non-status connected reply missing requestId/sessionEpoch/errorKind/telemetry.
    let legacy_conn: HostResponse =
        serde_json::from_value(fixture.responses["legacyAppleNonStatusConnected"].clone())
            .expect("decode legacy Apple connected HostResponse");
    assert_eq!(legacy_conn.request_id, 0);
    assert_eq!(legacy_conn.session_epoch, 0);
    assert_eq!(legacy_conn.state, TunnelState::Connected);
    assert_eq!(legacy_conn.uploaded, 1024);
    assert_eq!(legacy_conn.downloaded, 4096);
    assert_eq!(legacy_conn.connected_at, Some(1_700_000_000_000));
    assert_eq!(legacy_conn.revision, 5);
    assert_eq!(legacy_conn.error, None);
    assert_eq!(legacy_conn.error_kind, None);

    // Legacy Apple error reply without errorKind/requestId/sessionEpoch stays decodable and
    // classifies cleanly through classify_control_error.
    let legacy_err: HostResponse =
        serde_json::from_value(fixture.responses["legacyAppleErrorWithoutMetadata"].clone())
            .expect("decode legacy Apple error HostResponse");
    assert_eq!(legacy_err.request_id, 0);
    assert_eq!(legacy_err.session_epoch, 0);
    assert_eq!(legacy_err.state, TunnelState::Error);
    assert_eq!(legacy_err.error_kind, None);
    assert_eq!(
        classify_control_error(legacy_err.error.as_deref().unwrap()),
        ControlErrorKind::Network
    );

    // Full correlated status response preserves requestId/sessionEpoch and sanitizes telemetry.
    let status: HostResponse =
        serde_json::from_value(fixture.responses["correlatedStatusConnected"].clone())
            .expect("decode correlated status HostResponse");
    assert_eq!(status.request_id, 101);
    assert_eq!(status.session_epoch, 7);
    assert_eq!(status.state, TunnelState::Connected);
    assert_eq!(status.uploaded, 2048);
    assert_eq!(status.downloaded, 8192);
    assert_eq!(status.connected_at, Some(1_700_000_123_456));
    assert_eq!(status.revision, 5);
    assert_eq!(status.active_tcp, 3);
    assert!(status.partial);
    assert_eq!(status.connections.len(), 1);
    assert_eq!(status.connections[0].domain, "example.com");
    assert_eq!(status.flows.len(), 1);
    assert_eq!(status.flows[0].id, "flow-1");
    assert_eq!(status.flows[0].domain, "api.example.com");

    // Correlated error responses preserve requestId, sessionEpoch, and camelCase errorKind.
    let stale: HostResponse =
        serde_json::from_value(fixture.responses["correlatedStaleSessionError"].clone())
            .expect("decode correlated staleSession error");
    assert_eq!(stale.request_id, 102);
    assert_eq!(stale.session_epoch, 8);
    assert_eq!(stale.state, TunnelState::Error);
    assert_eq!(stale.error_kind, Some(ControlErrorKind::StaleSession));

    let revoked: HostResponse =
        serde_json::from_value(fixture.responses["correlatedRevokedError"].clone())
            .expect("decode correlated revoked error");
    assert_eq!(revoked.request_id, 104);
    assert_eq!(revoked.session_epoch, 9);
    assert_eq!(revoked.state, TunnelState::Error);
    assert_eq!(revoked.error_kind, Some(ControlErrorKind::Revoked));

    // All 11 ControlErrorKind variants round-trip with exact camelCase wire strings and
    // match error classification across HostResponse, ControlPlaneStatus, and Snapshot.
    let all_kinds = [
        ControlErrorKind::InvalidRequest,
        ControlErrorKind::Unconfigured,
        ControlErrorKind::Unauthorized,
        ControlErrorKind::Revoked,
        ControlErrorKind::Expired,
        ControlErrorKind::StaleSession,
        ControlErrorKind::Cancelled,
        ControlErrorKind::Network,
        ControlErrorKind::Server,
        ControlErrorKind::Engine,
        ControlErrorKind::Internal,
    ];
    assert_eq!(fixture.error_kinds.len(), all_kinds.len());
    for (idx, (expected_kind, case)) in all_kinds.iter().zip(&fixture.error_kinds).enumerate() {
        assert_eq!(case.c_code, (idx + 1) as u32);
        let serialized = serde_json::to_value(expected_kind).unwrap();
        assert_eq!(serialized, json!(case.wire));
        let parsed: ControlErrorKind = serde_json::from_value(json!(case.wire)).unwrap();
        assert_eq!(parsed, *expected_kind);

        assert_eq!(
            classify_control_error(&case.sample_message),
            *expected_kind,
            "classify_control_error mismatch for {}",
            case.wire
        );

        let host_err = HostResponse::error(case.sample_message.clone());
        assert_eq!(host_err.error_kind, Some(*expected_kind));
        let ctrl_err = ControlPlaneStatus::error(500 + idx as u64, 10, case.sample_message.clone());
        assert_eq!(ctrl_err.request_id, 500 + idx as u64);
        assert_eq!(ctrl_err.session_epoch, 10);
        assert_eq!(ctrl_err.error_kind, Some(*expected_kind));
        let snap_err = Snapshot::error_snapshot(true, case.sample_message.clone());
        assert_eq!(snap_err.error_kind, Some(*expected_kind));
    }

    // ControlPlaneStatus round-trip (omitting None errorKind / expiresAt, keeping present ones).
    for name in ["correlatedConnected", "correlatedStaleError"] {
        let raw = &fixture.control_plane_statuses[name];
        let parsed: ControlPlaneStatus =
            serde_json::from_value(raw.clone()).expect("decode ControlPlaneStatus");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), *raw);
    }
}

#[cfg(target_os = "macos")]
mod apple_cross_layer {
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("resolve repository root from CARGO_MANIFEST_DIR")
            .to_path_buf()
    }

    #[test]
    fn apple_public_headers_and_foundation_json_round_trip() {
        let root = repo_root();
        let fixture = load_fixture();

        let tmp = TempDirGuard(
            std::env::temp_dir().join(format!("dingo-host-contract-{}", uuid::Uuid::new_v4())),
        );
        fs::create_dir_all(&tmp.0).expect("create isolated temp dir");

        // Separate translation units verify C ABI compatibility of both macOS (`DingoHost.h`)
        // and iOS (`DingoHostBridge.h` + `DingoSharedKeychain.h`) public headers without
        // importing any private/internal iOS implementation files.
        let macos_abi_m = tmp.0.join("macos_abi_check.m");
        fs::write(
            &macos_abi_m,
            r#"#import "DingoHost.h"

typedef char *(*DingoHostRequestFn)(const char *);
DingoHostRequestFn dingo_contract_macos_abi_ref(void);
DingoHostRequestFn dingo_contract_macos_abi_ref(void) {
    return (DingoHostRequestFn)0;
}
char *dingo_contract_verify_macos_decl(const char *json);
char *dingo_contract_verify_macos_decl(const char *json) {
    DingoHostRequestFn fn = &dingo_host_request;
    (void)fn;
    (void)json;
    return (char *)0;
}
"#,
        )
        .expect("write macos_abi_check.m");

        let ios_abi_m = tmp.0.join("ios_abi_check.m");
        fs::write(
            &ios_abi_m,
            r#"#import "DingoHostBridge.h"
#import "DingoSharedKeychain.h"

typedef char *(*DingoHostRequestFn)(const char *);
typedef void (*DingoHostFreeFn)(char *);
void dingo_contract_verify_ios_decl(void);
void dingo_contract_verify_ios_decl(void) {
    DingoHostRequestFn req_fn = &dingo_host_request;
    DingoHostFreeFn free_fn = &dingo_host_free;
    (void)req_fn;
    (void)free_fn;
}
"#,
        )
        .expect("write ios_abi_check.m");

        // Compile-check both public C ABI headers with -Wall -Wextra -Werror (no linking).
        for (src, obj, includes) in [
            (
                &macos_abi_m,
                tmp.0.join("macos_abi_check.o"),
                vec![root.join("platform/macos"), root.join("platform/apple")],
            ),
            (
                &ios_abi_m,
                tmp.0.join("ios_abi_check.o"),
                vec![
                    root.join("platform/ios/App"),
                    root.join("platform/ios/Shared"),
                    root.join("platform/apple"),
                ],
            ),
        ] {
            let mut cmd = Command::new("xcrun");
            cmd.args([
                "--sdk",
                "macosx",
                "clang",
                "-fobjc-arc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
            ]);
            for inc in &includes {
                cmd.arg("-I").arg(inc);
            }
            cmd.arg(src).arg("-o").arg(&obj);
            let out = cmd.output().expect("run clang ABI header compile check");
            assert!(
                out.status.success(),
                "Apple public header ABI check failed for {}:\n{}",
                src.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // Main Foundation JSON round-trip probe:
        // - Imports ONLY public Apple IPC constants (`platform/apple/DingoIPC.h`) and the
        //   public tunnel control C ABI header (`crates/dingo-tunnel-control/include/dingo_tunnel_control.h`).
        // - Decodes REAL Rust-serialized `HostRequest` JSON from stdin via `NSJSONSerialization`
        //   using `DingoIPCField*` keys and verifies actions + optional `requestId`/`sessionEpoch`.
        // - Encodes REAL Apple response `NSDictionary` payloads (legacy & modern correlated,
        //   all `DingoState*`, and every `DingoTunnelErrorKind`) to stdout via `NSJSONSerialization`.
        let probe_m = tmp.0.join("apple_contract_probe.m");
        fs::write(
            &probe_m,
            r#"#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <stddef.h>
#import <stdio.h>

#import "DingoIPC.h"
#import "dingo_tunnel_control.h"

static BOOL IsJSONBool(id obj) {
    return [obj isKindOfClass:[NSNumber class]] &&
           CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID();
}

static BOOL IsNonBoolNumber(id obj) {
    return [obj isKindOfClass:[NSNumber class]] && !IsJSONBool(obj);
}

static NSString *WireForTunnelErrorKind(DingoTunnelErrorKind kind) {
    switch (kind) {
        case DINGO_TUNNEL_ERROR_NONE: return nil;
        case DINGO_TUNNEL_ERROR_INVALID_REQUEST: return @"invalidRequest";
        case DINGO_TUNNEL_ERROR_UNCONFIGURED: return @"unconfigured";
        case DINGO_TUNNEL_ERROR_UNAUTHORIZED: return @"unauthorized";
        case DINGO_TUNNEL_ERROR_REVOKED: return @"revoked";
        case DINGO_TUNNEL_ERROR_EXPIRED: return @"expired";
        case DINGO_TUNNEL_ERROR_STALE_SESSION: return @"staleSession";
        case DINGO_TUNNEL_ERROR_CANCELLED: return @"cancelled";
        case DINGO_TUNNEL_ERROR_NETWORK: return @"network";
        case DINGO_TUNNEL_ERROR_SERVER: return @"server";
        case DINGO_TUNNEL_ERROR_ENGINE: return @"engine";
        case DINGO_TUNNEL_ERROR_INTERNAL: return @"internal";
    }
    return nil;
}

int main(void) {
    @autoreleasepool {
        // Compile-time check that public C ABI stats struct exposes `session_epoch`.
        DingoTunnelEngineStats sampleStats;
        sampleStats.session_epoch = 42;
        if (sampleStats.session_epoch != 42) {
            fprintf(stderr, "session_epoch check failed\n");
            return 2;
        }

        NSData *stdinData = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
        NSError *err = nil;
        id parsed = [NSJSONSerialization JSONObjectWithData:stdinData options:0 error:&err];
        if (![parsed isKindOfClass:[NSArray class]] || err) {
            fprintf(stderr, "failed to parse Rust request array: %s\n",
                    err.localizedDescription.UTF8String ?: "not an array");
            return 3;
        }

        NSArray *requests = (NSArray *)parsed;
        NSMutableArray *seenActions = [NSMutableArray array];
        NSSet *allowedActions = [NSSet setWithArray:@[@"status", @"connect", @"disconnect", @"reload"]];

        for (id item in requests) {
            if (![item isKindOfClass:[NSDictionary class]]) {
                fprintf(stderr, "request element is not a JSON object\n");
                return 4;
            }
            NSDictionary *req = (NSDictionary *)item;
            id actionObj = req[DingoIPCFieldAction];
            if (![actionObj isKindOfClass:[NSString class]] || ![allowedActions containsObject:actionObj]) {
                fprintf(stderr, "unexpected or missing action via DingoIPCFieldAction\n");
                return 5;
            }
            NSString *action = (NSString *)actionObj;
            [seenActions addObject:action];

            id reqId = req[@"requestId"];
            if (reqId && !IsNonBoolNumber(reqId)) {
                fprintf(stderr, "invalid requestId type\n");
                return 6;
            }
            id epoch = req[@"sessionEpoch"];
            if (epoch && !IsNonBoolNumber(epoch)) {
                fprintf(stderr, "invalid sessionEpoch type\n");
                return 7;
            }
            if ([action isEqualToString:@"connect"] || [action isEqualToString:@"reload"]) {
                if (![req[DingoIPCFieldYAML] isKindOfClass:[NSString class]] ||
                    [(NSString *)req[DingoIPCFieldYAML] length] == 0) {
                    fprintf(stderr, "missing yaml for %s\n", action.UTF8String);
                    return 8;
                }
                if (!IsNonBoolNumber(req[DingoIPCFieldRevision]) ||
                    [req[DingoIPCFieldRevision] unsignedLongLongValue] == 0) {
                    fprintf(stderr, "invalid revision for %s\n", action.UTF8String);
                    return 9;
                }
            }
            if (req[DingoIPCFieldDiagnostics] && !IsJSONBool(req[DingoIPCFieldDiagnostics])) {
                fprintf(stderr, "invalid diagnostics bool\n");
                return 10;
            }
            if (req[DingoIPCFieldExpiresAt] && !IsNonBoolNumber(req[DingoIPCFieldExpiresAt])) {
                fprintf(stderr, "invalid expiresAt number\n");
                return 11;
            }
        }

        // Build legacy responses for every canonical DingoState* constant (omitting requestId,
        // sessionEpoch, errorKind, and status telemetry fields).
        NSArray *stateConstants = @[
            DingoStateDisconnected,
            DingoStateConnecting,
            DingoStateConnected,
            DingoStateDisconnecting,
            DingoStateError,
        ];
        NSMutableArray *legacyStateResponses = [NSMutableArray array];
        for (NSString *st in stateConstants) {
            [legacyStateResponses addObject:@{
                DingoIPCFieldState: st,
                DingoIPCFieldUploaded: @12,
                DingoIPCFieldDownloaded: @34,
                DingoIPCFieldConnectedAt: [st isEqualToString:DingoStateConnected] ? @1700000000000LL : [NSNull null],
                DingoIPCFieldError: [st isEqualToString:DingoStateError] ? @"Legacy Apple error" : [NSNull null],
                DingoIPCFieldRevision: [st isEqualToString:DingoStateConnected] ? @3 : @0,
            }];
        }

        // Build a modern correlated status response using DingoIPCField* keys + requestId/sessionEpoch.
        NSDictionary *correlatedStatus = @{
            @"requestId": @701ULL,
            @"sessionEpoch": @19ULL,
            DingoIPCFieldState: DingoStateConnected,
            DingoIPCFieldUploaded: @5120ULL,
            DingoIPCFieldDownloaded: @10240ULL,
            DingoIPCFieldConnectedAt: @1700000999000LL,
            DingoIPCFieldError: [NSNull null],
            DingoIPCFieldRevision: @11ULL,
            DingoIPCFieldConnections: @[
                @{
                    @"id": @"550e8400-e29b-41d4-a716-446655440000",
                    @"startedAt": @1700000900000LL,
                    @"endedAt": @1700000905000LL,
                    @"domain": @"apple-contract.example.com",
                    @"uploaded": @64ULL,
                    @"downloaded": @128ULL,
                    @"route": @[@"PROXY"],
                    @"network": @"tcp",
                    @"status": @"closed",
                }
            ],
            DingoIPCFieldActiveTcp: @4ULL,
            DingoIPCFieldFlows: @[
                @{
                    @"id": @"apple-flow-1",
                    @"startedAt": @1700000900000LL,
                    @"endedAt": @0LL,
                    @"domain": @"apple-contract.example.com",
                    @"rule": @"MATCH",
                    @"policy": @"PROXY",
                    @"outbound": @"edge-1",
                    @"uploaded": @64ULL,
                    @"downloaded": @128ULL,
                    @"count": @1ULL,
                    @"network": @"tcp",
                    @"status": @"active",
                }
            ],
            DingoIPCFieldPartial: @NO,
        };

        // Build correlated error responses for every non-zero DingoTunnelErrorKind C ABI enum value.
        DingoTunnelErrorKind kinds[] = {
            DINGO_TUNNEL_ERROR_INVALID_REQUEST,
            DINGO_TUNNEL_ERROR_UNCONFIGURED,
            DINGO_TUNNEL_ERROR_UNAUTHORIZED,
            DINGO_TUNNEL_ERROR_REVOKED,
            DINGO_TUNNEL_ERROR_EXPIRED,
            DINGO_TUNNEL_ERROR_STALE_SESSION,
            DINGO_TUNNEL_ERROR_CANCELLED,
            DINGO_TUNNEL_ERROR_NETWORK,
            DINGO_TUNNEL_ERROR_SERVER,
            DINGO_TUNNEL_ERROR_ENGINE,
            DINGO_TUNNEL_ERROR_INTERNAL,
        };
        NSMutableArray *errorResponses = [NSMutableArray array];
        for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
            DingoTunnelErrorKind kind = kinds[i];
            NSString *wire = WireForTunnelErrorKind(kind);
            if (!wire) {
                fprintf(stderr, "missing wire mapping for DingoTunnelErrorKind %d\n", (int)kind);
                return 12;
            }
            [errorResponses addObject:@{
                @"cCode": @((uint32_t)kind),
                @"response": @{
                    @"requestId": @(800ULL + (uint64_t)kind),
                    @"sessionEpoch": @23ULL,
                    DingoIPCFieldState: DingoStateError,
                    DingoIPCFieldUploaded: @0ULL,
                    DingoIPCFieldDownloaded: @0ULL,
                    DingoIPCFieldConnectedAt: [NSNull null],
                    DingoIPCFieldError: [NSString stringWithFormat:@"Apple error (%@)", wire],
                    @"errorKind": wire,
                    DingoIPCFieldRevision: @0ULL,
                },
            }];
        }

        NSDictionary *output = @{
            @"seenActions": seenActions,
            @"legacyStateResponses": legacyStateResponses,
            @"correlatedStatus": correlatedStatus,
            @"errorResponses": errorResponses,
        };
        NSData *outData = [NSJSONSerialization dataWithJSONObject:output options:0 error:&err];
        if (!outData || err) {
            fprintf(stderr, "failed to serialize probe output\n");
            return 13;
        }
        fwrite(outData.bytes, 1, outData.length, stdout);
        return 0;
    }
}
"#,
        )
        .expect("write apple_contract_probe.m");

        let probe_bin = tmp.0.join("apple_contract_probe");
        let compile = Command::new("xcrun")
            .args([
                "--sdk",
                "macosx",
                "clang",
                "-fobjc-arc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-framework",
                "Foundation",
                "-framework",
                "CoreFoundation",
            ])
            .arg("-I")
            .arg(root.join("platform/apple"))
            .arg("-I")
            .arg(root.join("crates/dingo-tunnel-control/include"))
            .arg(&probe_m)
            .arg("-o")
            .arg(&probe_bin)
            .output()
            .expect("compile apple_contract_probe");
        assert!(
            compile.status.success(),
            "failed to compile Apple contract probe:\n{}",
            String::from_utf8_lossy(&compile.stderr)
        );

        // Serialize real Rust HostRequest DTOs (legacy + correlated) and send them to Apple Foundation.
        let mut correlated_connect =
            HostRequest::connect("mixed-port: 7890".to_owned(), 9, false, 4_102_444_800);
        correlated_connect.request_id = Some(501);
        correlated_connect.session_epoch = Some(19);

        let mut correlated_status = HostRequest::status(false);
        correlated_status.request_id = Some(502);
        correlated_status.session_epoch = Some(19);

        let rust_requests = vec![
            HostRequest::status(false),
            HostRequest::status_with_renewal(true, Some(7), Some(4_102_444_800)),
            HostRequest::connect("mixed-port: 7890".to_owned(), 3, false, 4_102_444_800),
            HostRequest::reload("mixed-port: 7891".to_owned(), 4, true, 4_102_444_800),
            HostRequest::disconnect(),
            correlated_connect,
            correlated_status,
        ];
        let stdin_bytes = serde_json::to_vec(&rust_requests).expect("serialize Rust requests");

        let mut child = Command::new(&probe_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn apple_contract_probe");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&stdin_bytes)
            .expect("write stdin to probe");
        let output = child.wait_with_output().expect("wait for probe");
        assert!(
            output.status.success(),
            "apple_contract_probe failed (status={}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );

        let probe_out: Value =
            serde_json::from_slice(&output.stdout).expect("parse probe JSON stdout");

        // 1. Apple Foundation decoded every Rust-serialized action accurately via DingoIPCFieldAction.
        let seen_actions: Vec<String> = probe_out["seenActions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        let expected_actions: Vec<String> = rust_requests
            .iter()
            .map(|r| r.action.as_str().to_owned())
            .collect();
        assert_eq!(seen_actions, expected_actions);

        // 2. Every legacy Apple DingoState* reply decodes cleanly into HostResponse with default
        //    request_id=0, session_epoch=0, error_kind=None, empty telemetry.
        let expected_states = [
            TunnelState::Disconnected,
            TunnelState::Connecting,
            TunnelState::Connected,
            TunnelState::Disconnecting,
            TunnelState::Error,
        ];
        let legacy_replies = probe_out["legacyStateResponses"].as_array().unwrap();
        assert_eq!(legacy_replies.len(), expected_states.len());
        for (raw, expected_state) in legacy_replies.iter().zip(expected_states) {
            let resp: HostResponse =
                serde_json::from_value(raw.clone()).expect("decode Apple legacy HostResponse");
            assert_eq!(resp.state, expected_state);
            assert_eq!(resp.request_id, 0);
            assert_eq!(resp.session_epoch, 0);
            assert_eq!(resp.error_kind, None);
            assert_eq!(resp.uploaded, 12);
            assert_eq!(resp.downloaded, 34);
            assert!(resp.connections.is_empty());
            assert!(resp.flows.is_empty());
            assert!(!resp.partial);
        }

        // 3. Correlated Apple status response decodes cleanly into HostResponse.
        let status: HostResponse =
            serde_json::from_value(probe_out["correlatedStatus"].clone())
                .expect("decode Apple correlated status HostResponse");
        assert_eq!(status.request_id, 701);
        assert_eq!(status.session_epoch, 19);
        assert_eq!(status.state, TunnelState::Connected);
        assert_eq!(status.uploaded, 5120);
        assert_eq!(status.downloaded, 10240);
        assert_eq!(status.connected_at, Some(1_700_000_999_000));
        assert_eq!(status.revision, 11);
        assert_eq!(status.active_tcp, 4);
        assert_eq!(status.connections.len(), 1);
        assert_eq!(status.connections[0].domain, "apple-contract.example.com");
        assert_eq!(status.flows.len(), 1);
        assert_eq!(status.flows[0].id, "apple-flow-1");
        assert!(!status.partial);

        // 4. Every DingoTunnelErrorKind C ABI discriminant maps 1:1 with the shared fixture and
        //    decodes cleanly into HostResponse.error_kind with requestId/sessionEpoch intact.
        let error_replies = probe_out["errorResponses"].as_array().unwrap();
        assert_eq!(error_replies.len(), fixture.error_kinds.len());
        for (entry, expected_case) in error_replies.iter().zip(&fixture.error_kinds) {
            let c_code = entry["cCode"].as_u64().unwrap() as u32;
            assert_eq!(c_code, expected_case.c_code);
            let resp: HostResponse = serde_json::from_value(entry["response"].clone())
                .expect("decode Apple error HostResponse");
            assert_eq!(resp.request_id, 800 + u64::from(c_code));
            assert_eq!(resp.session_epoch, 23);
            assert_eq!(resp.state, TunnelState::Error);
            let expected_kind: ControlErrorKind =
                serde_json::from_value(json!(expected_case.wire)).unwrap();
            assert_eq!(resp.error_kind, Some(expected_kind));
        }
    }
}
