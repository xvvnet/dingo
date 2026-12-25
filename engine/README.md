# Dingo engine

[pin.env](pin.env) pins meow-rs v0.32.0 (`1409ded27b5c4c61ef68e96b4387102c9fc995d8`) and the meow-ios FFI revision.
The [patches](patches/) enable proxy health checks, collect connection statistics
and track SOCKS5 UDP flows. See [upstream licenses](THIRD_PARTY_LICENSES.md).

Every platform builds the copy of meow-config in [meow-config](meow-config/README.md). It
downloads rule sets and GEOIP/ASN/GeoSite files from the source the host selects: the
signed-in instance (`dingo`) or the origin (`direct`), always over the physical network and
without falling back to the other. A running iOS tunnel picks up a changed setting within
about two seconds; the other hosts are told at once.

From the repository root on macOS with Xcode, Rust and CMake installed:

```sh
./scripts/build-engine.sh
./engine/smoke/run.sh
```
