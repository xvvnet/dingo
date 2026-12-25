//! Bounds how long a client that stops reading can keep a connection.
//!
//! A response body cannot do this itself: while a socket write is blocked, the HTTP layer does not
//! poll the body, so neither an error nor the end of the stream reaches it. The limit therefore sits
//! on the socket. A handler hands its resource to [`Connection::hold`]; it is kept until the
//! response has been written to the socket, or the connection is gone. Meanwhile a write that makes
//! no progress for the given time, or is still pending at the deadline, resets the connection.
//!
//! Connections holding nothing are not limited.

use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::extract::connect_info::{ConnectInfo, Connected, IntoMakeServiceWithConnectInfo};
use axum::middleware::AddExtension;
use axum::serve::{IncomingStream, Listener, Serve};
use axum::Router;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};

/// Unsent bytes the kernel may queue on a guarded connection. Without this a slow reader frees a
/// multi-megabyte send buffer so rarely that it looks stalled. Data in flight is not limited.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNSENT_LOW_WATER: u32 = 128 * 1024;

struct Hold {
    _resource: Box<dyn Send>,
    body_done: Arc<AtomicBool>,
    stall: Duration,
    deadline: Instant,
}

#[derive(Default)]
struct State {
    holds: Vec<Hold>,
    closed: bool,
}

/// The connection a request arrived on, available as `ConnectInfo<Connection>`.
#[derive(Clone, Default)]
pub struct Connection(Arc<Mutex<State>>);

/// Belongs to the response body; dropping it says that no more of the body will be produced.
pub(crate) struct BodyGuard(Arc<AtomicBool>);

impl Drop for BodyGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Connection {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn hold(
        &self,
        resource: impl Send + 'static,
        stall: Duration,
        deadline: Instant,
    ) -> BodyGuard {
        let body_done = Arc::new(AtomicBool::new(false));
        let mut state = self.state();
        if !state.closed {
            state.holds.push(Hold {
                _resource: Box::new(resource),
                body_done: body_done.clone(),
                stall,
                deadline,
            });
        }
        BodyGuard(body_done)
    }
}

impl Connected<IncomingStream<'_, GuardedListener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, GuardedListener>) -> Self {
        stream.io().connection.clone()
    }
}

/// A TCP listener whose connections can be guarded.
pub struct GuardedListener(TcpListener);

impl Listener for GuardedListener {
    type Io = GuardedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (tcp, addr) = Listener::accept(&mut self.0).await;
        let stream = GuardedStream {
            tcp,
            connection: Connection::default(),
            tuned: false,
            stalled: None,
        };
        (stream, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

pub struct GuardedStream {
    tcp: TcpStream,
    connection: Connection,
    tuned: bool,
    /// Runs while a guarded write is pending.
    stalled: Option<Pin<Box<Sleep>>>,
}

impl GuardedStream {
    fn tune(&mut self) {
        if !self.tuned && !self.connection.state().holds.is_empty() {
            self.tuned = true;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let _ = SockRef::from(&self.tcp).set_tcp_notsent_lowat(UNSENT_LOW_WATER);
        }
    }

    /// Passes a write result on, or fails a pending one that has run out of time.
    fn watch(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.stalled = None;
            return written;
        }
        let limit = {
            let state = self.connection.state();
            let stall = state.holds.iter().map(|hold| hold.stall).min();
            let deadline = state.holds.iter().map(|hold| hold.deadline).min();
            stall.zip(deadline)
        };
        let Some((stall, deadline)) = limit else {
            return Poll::Pending;
        };
        let timer = self.stalled.get_or_insert_with(|| {
            Box::pin(tokio::time::sleep_until(
                deadline.min(Instant::now() + stall),
            ))
        });
        ready!(timer.as_mut().poll(cx));
        // Reset on close, so the kernel does not go on holding what the client will not read.
        let _ = SockRef::from(&self.tcp).set_linger(Some(Duration::ZERO));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "client stopped reading",
        )))
    }
}

impl Drop for GuardedStream {
    fn drop(&mut self) {
        let mut state = self.connection.state();
        state.closed = true;
        state.holds.clear();
    }
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.tune();
        let written = Pin::new(&mut self.tcp).poll_write(cx, buf);
        self.watch(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.tune();
        let written = Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs);
        self.watch(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    /// The HTTP layer flushes the socket only once its own buffer has been written out, so a
    /// finished body is by then entirely with the kernel.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.tcp).poll_flush(cx))?;
        self.stalled = None;
        self.connection
            .state()
            .holds
            .retain(|hold| !hold.body_done.load(Ordering::Acquire));
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

type Service = AddExtension<Router, ConnectInfo<Connection>>;

/// `axum::serve` with guarded connections.
pub fn serve(
    listener: TcpListener,
    app: Router,
) -> Serve<GuardedListener, IntoMakeServiceWithConnectInfo<Router, Connection>, Service> {
    axum::serve(
        GuardedListener(listener),
        app.into_make_service_with_connect_info::<Connection>(),
    )
}
