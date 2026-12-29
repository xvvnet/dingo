# Vendored meow-config

`src/` is copied from `crates/meow-config/src` of
[meow-rs](https://github.com/meow-rs/meow-rs) v0.32.0
(`1409ded27b5c4c61ef68e96b4387102c9fc995d8`), MIT licensed (`LICENSE`).
`Cargo.toml` is the upstream manifest with workspace inheritance resolved and every
sibling crate pinned to the same commit.

Only the sources needed to build are included. The upstream test-only files
(`lib_tests.rs`, `proxy_parser/tests.rs`, `test_support.rs`, `tests/`) and
dev-dependencies are left out, so run upstream's own tests in an upstream checkout.

Windows and Android let Cargo fetch meow-rs directly and have no patch step, so all four
platforms replace the crate through `[patch."https://github.com/meow-rs/meow-rs"]`.
Dingo tests the changes from `crates/dingo-engine`.

To update, copy the new upstream sources in one commit, then reapply the Dingo changes in
another. `diff -r` against the upstream directory must show only the Dingo changes.

## Dingo changes

`src/resource_source.rs` lets the host choose where rule sets and GEOIP/ASN/GeoSite files are
downloaded from. `rule_provider.rs`, `geodata.rs` and `lib.rs` call it instead of picking a
proxy, `MATCH` or a direct fallback, and their messages name only the resource host.
`internal_http.rs` only exposes its request function to that module.

`src/flow_detail.rs` derives the `detail` object of Dingo's flow rows from connection
notes, typed dial errors and a flow's first bytes, for `engine/diagnostics.rs` and
`crates/dingo-engine` alike. `WrappedProxy` in `proxy_parser.rs` runs every node's dial
through its `note_node`, so a flow names the node its group really dialed.
