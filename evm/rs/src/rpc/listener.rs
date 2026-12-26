//! Guarded TCP listener enforcing connection caps, idle timeouts, and write-stall deadlines.

use crate::rpc::{
    limits::{ClientKey, Held, PerClient},
    metrics::{Limit, Metrics},
};
use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use std::{
    future::Future as _,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::{Instant, Sleep},
};

pub(crate) const WRITE_STALL: Duration = Duration::from_secs(30);
const ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Peer(pub(crate) SocketAddr);

impl Connected<IncomingStream<'_, Guarded>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Guarded>) -> Self {
        Self(*stream.remote_addr())
    }
}

#[derive(Debug)]
pub(crate) struct Guarded {
    listener: TcpListener,
    slots: Arc<PerClient>,
    metrics: Arc<Metrics>,
    idle: Duration,
    stall: Duration,
}

impl Guarded {
    pub(crate) const fn new(
        listener: TcpListener,
        slots: Arc<PerClient>,
        metrics: Arc<Metrics>,
        idle: Duration,
    ) -> Self {
        Self {
            listener,
            slots,
            metrics,
            idle,
            stall: WRITE_STALL,
        }
    }
}

impl Listener for Guarded {
    type Io = Conn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Conn, SocketAddr) {
        loop {
            let (stream, peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    accept_failed(&err).await;
                    continue;
                }
            };
            let Some(slot) = self.slots.acquire(ClientKey::of(peer.ip())) else {
                self.metrics.refuse(Limit::Connections);
                tracing::debug!(%peer, "connection refused: at the connection cap");
                continue;
            };
            let _ = stream.set_nodelay(true);
            return (Conn::new(stream, slot, self.idle, self.stall), peer);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

async fn accept_failed(err: &io::Error) {
    let peer_went_away = matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    );
    if !peer_went_away {
        tracing::error!(%err, "accept failed");
        tokio::time::sleep(ACCEPT_BACKOFF).await;
    }
}

#[derive(Debug)]
pub(crate) struct Conn {
    stream: TcpStream,
    _slot: Held,
    idle: Duration,
    stall: Duration,
    heard: Instant,
    received_any: bool,
    idle_timer: Pin<Box<Sleep>>,
    stall_timer: Option<Pin<Box<Sleep>>>,
}

impl Conn {
    fn new(stream: TcpStream, slot: Held, idle: Duration, stall: Duration) -> Self {
        let initial = idle.min(HEADER_READ_TIMEOUT);
        Self {
            stream,
            _slot: slot,
            idle,
            stall,
            heard: Instant::now(),
            received_any: false,
            idle_timer: Box::pin(tokio::time::sleep(initial)),
            stall_timer: None,
        }
    }

    fn idle(&mut self, cx: &mut Context<'_>) -> bool {
        let limit = if self.received_any {
            self.idle
        } else {
            self.idle.min(HEADER_READ_TIMEOUT)
        };
        loop {
            if self.idle_timer.as_mut().poll(cx).is_pending() {
                return false;
            }
            let Some(deadline) = self.heard.checked_add(limit) else {
                return false;
            };
            if deadline <= Instant::now() {
                return true;
            }
            self.idle_timer.as_mut().reset(deadline);
        }
    }

    fn written<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stall_timer = None;
            return result;
        }
        let stall = self.stall;
        let timer = self
            .stall_timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(stall)));
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer stopped reading",
            )));
        }
        Poll::Pending
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.stream).poll_read(cx, buf) {
            Poll::Ready(result) => {
                this.heard = Instant::now();
                if result.is_ok() && !buf.filled().is_empty() {
                    this.received_any = true;
                }
                Poll::Ready(result)
            }
            Poll::Pending if this.idle(cx) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the connection was idle",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.written(cx, result)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.written(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
