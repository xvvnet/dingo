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
