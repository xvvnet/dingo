# Dingo engine

[pin.env](pin.env) pins meow-rs v0.29.0 and the meow-ios FFI revision.
The [patches](patches/) enable proxy health checks, collect connection statistics
and track SOCKS5 UDP flows. See [upstream licenses](THIRD_PARTY_LICENSES.md).

From the repository root on macOS with Xcode, Rust and CMake installed:

```sh
./scripts/build-engine.sh
./engine/smoke/run.sh
```
