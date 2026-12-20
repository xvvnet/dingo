//! Policy-only static library for host-side iOS provider tests
//! (`scripts/test-ios-provider.sh`).
//!
//! Compiles the *production* `provider_policy` and `provider_policy_ffi` sources from
//! `dingo-tunnel-control` verbatim (no second implementation) but, unlike
//! `libdingo_tunnel_control.a`, exports no `dingo_tunnel_control_*` symbols. The Objective-C
//! test binary mocks that control-plane ABI itself, so linking the full library would produce
//! duplicate symbols.

#[path = "../../dingo-tunnel-control/src/provider_policy.rs"]
pub mod provider_policy;
#[path = "../../dingo-tunnel-control/src/provider_policy_ffi.rs"]
pub mod provider_policy_ffi;
