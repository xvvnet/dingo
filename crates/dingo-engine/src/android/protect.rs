//! Bridge from the host's `VpnService.protect(fd)` callback to meow-rs'
//! process-wide `SocketProtector`.
//!
//! Every outbound socket meow-rs opens (proxy adapters, DIRECT dials, the
//! meow-dns upstream sockets, rule-provider/ASN fetches) calls the protector
//! *before* `connect()` / `bind()`, so even the first SYN / UDP datagram
//! bypasses the VPN and can never loop back into the TUN fd.
//!
//! meow-common only compiles the `SocketProtector` registry for
//! `target_os = "android"`; elsewhere this module degrades to a no-op guard so
//! the crate still type-checks and unit-tests on a developer host.

use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

/// The host callback: `VpnService.protect(fd)`; `true` when the socket is now
/// excluded from the VPN. Called on engine worker threads, once per outbound
/// socket, and must not block for long.
pub type ProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

#[cfg(target_os = "android")]
struct HostProtector(ProtectFn);

#[cfg(target_os = "android")]
impl meow_common::SocketProtector for HostProtector {
    fn protect(&self, fd: RawFd) -> std::io::Result<()> {
        // A panicking host callback must fail this one dial, never unwind
        // through a Tokio worker or leave the socket unprotected.
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)(fd)))
            .map_err(|_| std::io::Error::other("host protect(fd) callback panicked"))?;
        if ok {
            Ok(())
        } else {
            // Fail closed: an unprotected socket would route into our own TUN.
            Err(std::io::Error::other(format!(
                "VpnService.protect({fd}) returned false"
            )))
        }
    }
}

/// Installs the process-wide protector and removes it on drop.
#[derive(Debug)]
pub(crate) struct ProtectGuard(());

impl ProtectGuard {
    pub(crate) fn install(protect: &ProtectFn) -> Self {
        #[cfg(target_os = "android")]
        meow_common::set_socket_protector(Arc::new(HostProtector(Arc::clone(protect))));
        #[cfg(not(target_os = "android"))]
        let _ = protect;
        Self(())
    }
}

impl Drop for ProtectGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "android")]
        meow_common::clear_socket_protector();
    }
}

/// Fail-closed self-test of the host callback: protect one fresh, never-bound
/// UDP socket. A host whose `protect` is broken (no VpnService, revoked
/// permission) would otherwise let every proxy dial loop into the TUN, so the
/// engine refuses to start instead.
pub(crate) fn probe(protect: &ProtectFn) -> Result<(), String> {
    // SAFETY: plain socket(2); the returned fd is wrapped in OwnedFd at once.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if raw < 0 {
        return Err(format!(
            "cannot create a probe socket for protect(fd): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw` is a fresh descriptor we exclusively own.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let raw: RawFd = std::os::fd::AsRawFd::as_raw_fd(&sock);
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| protect(raw)))
        .map_err(|_| "host protect(fd) callback panicked".to_string())?;
    if ok {
        Ok(())
    } else {
        Err(
            "host protect(fd) callback refused a probe socket; refusing to start \
             without socket protection (traffic would loop into the TUN)"
                .to_string(),
        )
    }
}
