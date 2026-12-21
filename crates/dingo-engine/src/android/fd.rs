//! Rust-owned Android TUN fd as a [`PacketDevice`].
//!
//! The fd arrives as an [`OwnedFd`] (the host `detachFd()`s the
//! `ParcelFileDescriptor`), so Rust is its only owner: it is closed exactly
//! once, when the last pump task holding the device is dropped. Packets never
//! cross JNI — the reader/writer pumps move whole IP packets between this fd
//! and the lwIP stack entirely in native code.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::netstack::PacketDevice;

/// A non-blocking TUN fd registered with the Tokio reactor.
pub struct TunFd {
    fd: AsyncFd<OwnedFd>,
}

impl TunFd {
    /// Take ownership of `fd`, validate it, make it non-blocking and close-on-exec
    /// and register it with the current Tokio reactor (must be called inside a
    /// runtime context). On any error `fd` is closed.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        validate_tun_like(raw)?;
        set_nonblocking_cloexec(raw)?;
        // SAFETY: `fd` is an `OwnedFd` that this `AsyncFd` now owns exclusively
        // for its whole life, so the descriptor stays valid while registered.
        let fd = unsafe {
            AsyncFd::register_with_interest(fd, Interest::READABLE | Interest::WRITABLE)
        }?;
        Ok(Self { fd })
    }

    /// The raw fd number (diagnostics only; never `close` it).
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Reject fds that can never be a TUN: regular files, directories, block
/// devices and symlinks. TUN devices are character devices; the host-side test
/// harnesses use datagram sockets.
fn validate_tun_like(fd: RawFd) -> io::Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is a valid out-pointer; `fd` is a live descriptor owned by the caller.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG | libc::S_IFDIR | libc::S_IFBLK | libc::S_IFLNK => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN fd is not a character device, socket or pipe",
        )),
        _ => Ok(()),
    }
}

fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl on a live descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fdflags = libc::fcntl(fd, libc::F_GETFD);
        if fdflags < 0 || libc::fcntl(fd, libc::F_SETFD, fdflags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` writable bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` readable bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Errors from a single TUN write that only mean "this packet was refused"
/// (oversize, malformed, queue full); the data channel itself is still alive.
fn is_per_packet_write_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM | libc::EPERM)
    )
}

impl PacketDevice for TunFd {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| read_fd(inner.as_raw_fd(), buf)) {
                // A TUN never yields a zero-length read; it means the descriptor
                // reached EOF (peer/interface gone). Report it so the host can
                // reconnect instead of the pump spinning or idling forever.
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN fd reached EOF",
                    ));
                }
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| write_fd(inner.as_raw_fd(), packet)) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) if is_per_packet_write_error(&e) => {
                    tracing::debug!("android tun: dropped one refused packet: {e}");
                    return Ok(());
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
    }
}
