//! Rust half of the host bridge wire contract.
//!
//! `fixtures/host_protocol_contract.json` is the single source of truth. This test
//! checks the Rust DTOs (`HostAction`, `HostRequest`, `HostResponse`, `ControlPlaneStatus`,
//! `ControlErrorKind`, `TunnelState`) against it on every platform; the Apple half is
//! `platform/ios/Tests/DingoHostBridgeTests.m`, which feeds the same fixture to the real
//! `DingoHostRequest` / `DingoHostCodec` via `platform/ios/Tests/verify-ios-host.sh`
//! (the iOS CI job), so `cargo test` never needs `xcrun`.

use std::collections::{BTreeMap, BTreeSet};

use dingo_core::types::{
    ControlErrorKind, ControlPlaneStatus, EngineResourceSource, HostAction, HostRequest,
    HostResourceSource, HostResponse, Snapshot,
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
    invalid_action_payloads: Vec<Value>,
    invalid_requests: Vec<InvalidRequestCase>,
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

/// An invalid request and the exact error snapshot the Apple bridge must answer with.
#[derive(Debug, Deserialize)]
struct InvalidRequestCase {
    name: String,
    response: Value,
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
    for bad_payload in &fixture.invalid_action_payloads {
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
        ("trafficLegacy", HostRequest::traffic()),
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

    // The engine resource source: only the dingo source carries a server and token, neither shows
    // in Debug output, and unknown fields are refused.
    let source = |source| {
        let resource = HostResourceSource::new(source, "https://dingo.example", "secret-token");
        assert!(!format!("{resource:?}").contains("secret-token"));
        serde_json::to_value(resource).unwrap()
    };
    assert_eq!(
        source(EngineResourceSource::Dingo),
        json!({"source": "dingo", "serverUrl": "https://dingo.example", "token": "secret-token"})
    );
    assert_eq!(source(EngineResourceSource::Direct), json!({"source": "direct"}));
    let request: HostRequest = serde_json::from_value(
        json!({"action": "status", "resourceSource": {"source": "direct"}}),
    )
    .unwrap();
    assert_eq!(request.resource_source.unwrap().source, EngineResourceSource::Direct);
    assert!(
        serde_json::from_value::<HostResourceSource>(json!({"source": "direct", "x": 1})).is_err()
    );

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
        ("probeCorrelated", HostAction::Probe, 105u64, 7u64),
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

#[test]
fn apple_error_snapshots_for_invalid_requests_decode_as_host_responses() {
    let fixture = load_fixture();
    assert!(!fixture.invalid_requests.is_empty());
    for case in &fixture.invalid_requests {
        let response: HostResponse = serde_json::from_value(case.response.clone())
            .unwrap_or_else(|e| panic!("decode {} response: {e}", case.name));
        assert_eq!(response.state, TunnelState::Error, "{}", case.name);
        assert!(
            response.error_kind.is_some(),
            "{} must carry errorKind",
            case.name
        );
    }
}
