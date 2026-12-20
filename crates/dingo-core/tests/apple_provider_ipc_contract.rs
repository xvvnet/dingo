//! Rust half of the Apple Host -> Packet Tunnel Provider `status` / `reload` IPC contract.
//!
//! `providerCommands` / `providerReplies` in `fixtures/host_protocol_contract.json` are
//! the single source of truth. Here they are checked against the production
//! `HostRequest` / `HostResponse` / `ControlPlaneStatus`; the Objective-C half is
//! `platform/ios/Tests/DingoHostBridgeTests.m`, which feeds the same vectors to the real
//! `DingoIPC.h` builders, `DingoHostProviderIPC` and `DingoHostProviderReply`
//! (via `verify-ios-host.sh`), so `cargo test` never needs `xcrun`.

use dingo_core::types::{ControlErrorKind, ControlPlaneStatus, HostRequest, HostResponse};
use serde_json::{Map, Value};

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/host_protocol_contract.json"))
        .expect("parse host_protocol_contract.json")
}

fn u64_arg(args: &Value, key: &str) -> u64 {
    args.get(key).and_then(Value::as_u64).unwrap_or(0)
}

#[test]
fn provider_command_vectors_match_host_request() {
    let fixture = fixture();
    let vectors = fixture["providerCommands"]
        .as_array()
        .expect("providerCommands");
    assert_eq!(vectors.len(), 9);

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let args = &v["args"];
        let wire = v["wire"].as_object().expect("wire object");
        let builder = v["builder"].as_str().unwrap();
        let positive = |key| Some(u64_arg(args, key)).filter(|n| *n > 0);

        let mut expected = match wire["cmd"].as_str().unwrap() {
            "status" => {
                let revision = positive("revision");
                let expiry = positive("expiresAt");
                let mut request = HostRequest::status_with_renewal(
                    args["diagnostics"].as_bool().unwrap_or(false),
                    revision,
                    expiry,
                );
                // Legacy IPC can carry an expiry alone. Both providers ignore it for renewal.
                if revision.is_none() && expiry.is_some() {
                    assert_eq!(request.expires_at, None);
                    request.expires_at = expiry;
                }
                request
            }
            "reload" => HostRequest::reload(
                args["yaml"].as_str().unwrap().to_owned(),
                u64_arg(args, "revision"),
                args["diagnostics"].as_bool().unwrap_or(false),
                u64_arg(args, "expiresAt"),
            ),
            other => panic!("[{name}] unexpected cmd {other}"),
        };
        // Only the iOS builder correlates; it always forwards sessionEpoch (0 = unknown).
        if builder.starts_with("DingoHostProviderIPC") {
            expected.request_id = positive("requestId");
            expected.session_epoch = Some(u64_arg(args, "sessionEpoch"));
        }

        // `cmd` is the provider spelling of `action`; `collect` is provider-only.
        let collect = args
            .get("collect")
            .or_else(|| args.get("includeStatusFields"));
        assert_eq!(wire.get("collect"), collect, "[{name}] collect");
        let mut as_request: Map<String, Value> = wire.clone();
        as_request.remove("collect");
        let cmd = as_request.remove("cmd").unwrap();
        as_request.insert("action".to_owned(), cmd);
        let as_request = Value::Object(as_request);

        assert_eq!(
            serde_json::to_value(&expected).unwrap(),
            as_request,
            "[{name}]"
        );
        assert_eq!(
            serde_json::from_value::<HostRequest>(as_request).unwrap(),
            expected,
            "[{name}]"
        );
    }
}

#[test]
fn provider_replies_match_host_response_and_control_plane_status() {
    let fixture = fixture();
    for case in fixture["providerReplies"]
        .as_array()
        .expect("providerReplies")
    {
        let name = case["name"].as_str().unwrap();
        let response: HostResponse = serde_json::from_value(case["reply"].clone()).unwrap();
        let status: ControlPlaneStatus = serde_json::from_value(case["expect"].clone()).unwrap();

        assert_eq!(response.request_id, status.request_id, "[{name}] requestId");
        assert_eq!(
            response.session_epoch, status.session_epoch,
            "[{name}] sessionEpoch"
        );
        assert_eq!(response.state, status.state, "[{name}] state");
        assert_eq!(response.uploaded, status.uploaded, "[{name}] uploaded");
        assert_eq!(
            response.downloaded, status.downloaded,
            "[{name}] downloaded"
        );
        assert_eq!(
            response.connected_at, status.connected_at,
            "[{name}] connectedAt"
        );
        assert_eq!(response.revision, status.revision, "[{name}] revision");
        assert_eq!(response.error, status.error, "[{name}] error");
        assert_eq!(response.error_kind, status.error_kind, "[{name}] errorKind");

        // A provider-signalled stale session is the only reply the host must reject.
        let stale = status.error_kind == Some(ControlErrorKind::StaleSession);
        assert_eq!(
            case["accepted"].as_bool().unwrap(),
            !stale,
            "[{name}] accepted"
        );
    }
}

fn flow_row(i: usize) -> Value {
    serde_json::json!({
        "id": format!("flow-{i}"),
        "domain": format!("host{i}.example.com"),
        "startedAt": 1_700_000_000_000u64,
        "uploaded": 1,
        "downloaded": 2,
    })
}

#[test]
fn error_kind_normalization_matches_wire_vocabulary() {
    let fixture = fixture();
    for case in fixture["errorKinds"].as_array().expect("errorKinds") {
        let wire = case["wire"].as_str().unwrap();
        let code = case["cCode"].as_u64().unwrap() as usize;
        let kind = ControlErrorKind::from_wire(wire).expect(wire);
        assert_eq!(
            ControlErrorKind::ALL[code - 1],
            kind,
            "[{wire}] C code order"
        );
        assert_eq!(kind.as_str(), wire);
        assert_eq!(serde_json::to_value(kind).unwrap(), wire);
    }
    assert_eq!(
        ControlErrorKind::ALL.len(),
        fixture["errorKinds"].as_array().unwrap().len()
    );

    for case in fixture["errorKindNormalization"]
        .as_array()
        .expect("errorKindNormalization")
    {
        let name = case["name"].as_str().unwrap();
        let expected = case["kind"].as_str().and_then(ControlErrorKind::from_wire);
        assert_eq!(expected.is_some(), case["kind"].is_string(), "[{name}]");
        // An unknown or mistyped kind must never reject the whole reply.
        let reply = serde_json::json!({ "state": "error", "errorKind": case["raw"] });
        let response = HostResponse::from_json(&reply.to_string()).expect(name);
        assert_eq!(response.error_kind, expected, "[{name}]");
    }
}

#[test]
fn flow_bounds_match_the_apple_host_filter() {
    let fixture = fixture();
    let bounds = &fixture["flowBounds"];
    assert_eq!(
        bounds["maxRows"].as_u64().unwrap() as usize,
        dingo_core::types::MAX_STATUS_FLOW_ROWS
    );
    for case in bounds["cases"].as_array().expect("flowBounds.cases") {
        let name = case["name"].as_str().unwrap();
        let count = case["count"].as_u64().unwrap() as usize;
        let reply = serde_json::json!({
            "state": "connected",
            "flows": (0..count).map(flow_row).collect::<Vec<_>>(),
            "partial": case["replyPartial"],
        });
        let response = HostResponse::from_ios_json(&reply.to_string()).expect(name);
        assert_eq!(
            response.flows.len(),
            case["keep"].as_u64().unwrap() as usize,
            "[{name}] kept rows"
        );
        assert_eq!(
            response.partial,
            case["partial"].as_bool().unwrap(),
            "[{name}] partial"
        );
        // The head is kept in order; only the tail is dropped.
        assert_eq!(response.flows[0].id, "flow-0", "[{name}]");
    }
}

#[test]
fn desktop_status_preserves_the_windows_service_capacity() {
    let reply = serde_json::json!({
        "state": "connected",
        "flows": (0..256).map(flow_row).collect::<Vec<_>>(),
    });
    let response = HostResponse::from_json(&reply.to_string()).unwrap();
    assert_eq!(response.flows.len(), 256);
    assert!(!response.partial);
}

#[test]
fn provider_correlation_matches_the_host_reply_guard() {
    let fixture = fixture();
    for case in fixture["providerCorrelation"]
        .as_array()
        .expect("providerCorrelation")
    {
        let name = case["name"].as_str().unwrap();
        let mut reply = case["reply"].clone();
        reply["state"] = "connected".into();
        let response = HostResponse::from_json(&reply.to_string()).expect(name);
        let expect = &case["expect"];
        assert_eq!(
            response.answers(
                u64_arg(expect, "requestId"),
                u64_arg(expect, "sessionEpoch")
            ),
            case["accepted"].as_bool().unwrap(),
            "[{name}]"
        );
    }
}
