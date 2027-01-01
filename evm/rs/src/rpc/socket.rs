//! WebSocket upgrades, and the read side of a connection, which bounds messages that have not arrived
//! in full.

use crate::rpc::{
    limits::Held,
    server::{held_for, FRAGMENT},
};
use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use std::{
    future::Future as _,
    io,
    pin::Pin,
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead as _, AsyncRead, AsyncWrite, BufReader, ReadBuf},
    time::{sleep, Sleep},
};
use tokio_tungstenite::{
    tungstenite::{
        handshake::server::create_response_with_body,
        protocol::{
            frame::{
                coding::{Data, OpCode},
                FrameHeader,
            },
            Role, WebSocketConfig,
        },
    },
    WebSocketStream,
};

/// Largest payload of a frame that the WebSocket library sees. A multiple of four, so that the mask
/// of a frame fits each piece of it.
const PIECE: usize = 16 * 1024;
/// How often a message that waits for memory asks for it again.
const MEMORY_WAIT: Duration = Duration::from_millis(50);
/// Most bytes that wait to be sent in the buffer of the library: a frame of ours, a few small ones
/// before it, and pongs. A pong that finds no room waits outside, and the next one takes its place.
const MAX_UNSENT: usize = 2 * FRAGMENT + PIECE;

pub(crate) type Socket = WebSocketStream<Inbound<TokioIo<Upgraded>>>;

/// Answers a WebSocket handshake. The socket opens once the answer is sent.
#[allow(clippy::result_large_err)]
pub(crate) fn handshake(request: &mut Request) -> Result<(Response, OnUpgrade), Response> {
    let response = create_response_with_body(request, Body::empty)
        .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()).into_response())?;
    let upgrade = request.extensions_mut().remove::<OnUpgrade>();
    let upgrade = upgrade.ok_or_else(|| {
        let why = "the connection cannot be upgraded";
        (StatusCode::UPGRADE_REQUIRED, why).into_response()
    })?;
    Ok((response, upgrade))
}

/// Opens the socket of a client whose handshake was answered. A message may have `max` bytes, and may
/// take `timeout`. What has arrived of it is held in `held`, which holds nothing yet.
pub(crate) async fn open(upgraded: Upgraded, max: usize, held: Held, timeout: Duration) -> Socket {
    let config = WebSocketConfig::default()
        .read_buffer_size(PIECE)
        .write_buffer_size(PIECE)
        .max_write_buffer_size(MAX_UNSENT)
        .max_message_size(Some(max))
        .max_frame_size(Some(max));
    let io = Inbound::new(TokioIo::new(upgraded), held, timeout);
    WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await
}

/// The bytes of a client, with large frames cut into pieces:
///
/// ```text
/// from the client   [head 40 KiB | payload                                    ]
/// passed on         [head 16 KiB | payload][head 16 KiB | payload][head 8 KiB | payload]
/// ```
///
/// The WebSocket library makes room for a whole frame in the buffer of the connection, and that buffer
/// stays as large when the message is gone. It collects the pieces of a message in a buffer of the
/// message instead.
///
/// Each piece is held against the memory limits before it is read, until the message is complete. If
/// there is no memory, the client is not read until there is. A message that is not complete ends the
/// connection when the server has waited for it, or for memory, for as long as a message may take.
/// Control frames in between change nothing.
#[derive(Debug)]
pub(crate) struct Inbound<S> {
    io: BufReader<S>,
    /// What has arrived of the head of the next frame.
    head: Vec<u8>,
    /// Head of the current frame, and the payload that is in no piece yet. `None` after its last piece.
    frame: Option<(FrameHeader, u64)>,
    /// What was not passed on yet of the current piece: its head, and the size of the rest.
    piece_head: Vec<u8>,
    piece: usize,
    /// Whether a message has begun, and whether the current piece is its last.
    message: bool,
    last: bool,
    held: Held,
    timeout: Duration,
    /// Set when the server first waits for the message.
    expires: Option<Pin<Box<Sleep>>>,
    retry: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Inbound<S> {
    fn new(io: S, held: Held, timeout: Duration) -> Self {
        Self {
            io: BufReader::with_capacity(PIECE, io),
            head: Vec::new(),
            frame: None,
            piece_head: Vec::new(),
            piece: 0,
            message: false,
            last: false,
            held,
            timeout,
            expires: None,
            retry: None,
        }
    }

    /// Passes on more, or reads the head of a frame. Returns `false` at the end of the stream.
    fn step(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<bool>> {
        if !self.piece_head.is_empty() {
            let len = self.piece_head.len().min(buf.remaining());
            buf.put_slice(&self.piece_head[..len]);
            self.piece_head.drain(..len);
            return Poll::Ready(Ok(true));
        }
        if self.piece == 0 && self.frame.is_some() {
            return self.next_piece(cx).map_ok(|()| true);
        }
        let mut io = Pin::new(&mut self.io);
        let arrived = ready!(io.as_mut().poll_fill_buf(cx))?;
        if arrived.is_empty() {
            return Poll::Ready(Ok(false));
        }
        if self.piece > 0 {
            let len = self.piece.min(arrived.len()).min(buf.remaining());
            buf.put_slice(&arrived[..len]);
            io.consume(len);
            self.piece -= len;
            return Poll::Ready(Ok(true));
        }
        let mut len = 0;
        for byte in arrived {
            self.head.push(*byte);
            len += 1;
            let parsed = FrameHeader::parse(&mut io::Cursor::new(&self.head));
            let parsed = parsed.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            if let Some((head, payload)) = parsed {
                self.message |= matches!(head.opcode, OpCode::Data(_));
                self.frame = Some((head, payload));
                self.head.clear();
                break;
            }
        }
        io.consume(len);
        Poll::Ready(Ok(true))
    }

    /// Starts the next piece of the current frame once there is memory for it.
    fn next_piece(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some((head, payload)) = &mut self.frame else {
            return Poll::Ready(Ok(()));
        };
        let piece = usize::try_from(*payload).map_or(PIECE, |payload| payload.min(PIECE));
        let data = matches!(head.opcode, OpCode::Data(_));
        if data && self.held.grow(held_for(piece)).is_err() {
            let retry = self.retry.insert(Box::pin(sleep(MEMORY_WAIT)));
            ready!(retry.as_mut().poll(cx));
            return Poll::Ready(Ok(()));
        }
        *payload -= piece as u64;
        let ends = *payload == 0;
        let piece_head = FrameHeader {
            is_final: head.is_final && ends,
            ..head.clone()
        };
        piece_head
            .format(piece as u64, &mut self.piece_head)
            .map_err(io::Error::other)?;
        self.piece = piece;
        self.last = data && piece_head.is_final;
        if ends {
            self.frame = None;
        } else {
            head.opcode = OpCode::Data(Data::Continue);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Inbound<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let late = || {
            let why = "a message took too long to arrive";
            Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, why)))
        };
        // Also if the rest is there by now.
        if let Some(expires) = &mut this.expires {
            if expires.as_mut().poll(cx).is_ready() {
                return late();
            }
        }
        let before = buf.filled().len();
        while buf.remaining() > 0 {
            match this.step(cx, buf) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => break,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if buf.filled().len() > before => break,
                Poll::Pending if this.message => {
                    let timeout = this.timeout;
                    let expires = this.expires.get_or_insert_with(|| Box::pin(sleep(timeout)));
                    ready!(expires.as_mut().poll(cx));
                    return late();
                }
                Poll::Pending => return Poll::Pending,
            }
            if this.last && this.piece == 0 && this.piece_head.is_empty() {
                // The request holds the message from here on.
                this.held.shrink(this.held.amount());
                this.message = false;
                this.last = false;
                this.expires = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Inbound<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::limits::PerClient;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        time::advance,
    };

    /// A message that is late is refused, also if the rest of it has arrived when the server looks.
    #[tokio::test(start_paused = true)]
    async fn a_late_message_is_refused() {
        const TIMEOUT: Duration = Duration::from_secs(30);
        let head = FrameHeader {
            opcode: OpCode::Data(Data::Text),
            mask: Some([0; 4]),
            ..FrameHeader::default()
        };
        let mut message = Vec::new();
        head.format(100, &mut message).unwrap();
        message.extend([b' '; 100]);
        let (first, rest) = message.split_at(50);

        for (wait, late) in [(TIMEOUT / 2, false), (TIMEOUT * 2, true)] {
            let (io, mut client) = tokio::io::duplex(1_000);
            let held = PerClient::new(1_000, 1_000).hold(None, 0).unwrap();
            let mut inbound = Inbound::new(io, held, TIMEOUT);
            let mut read = vec![0; first.len()];
            client.write_all(first).await.unwrap();
            inbound.read_exact(&mut read).await.unwrap();
            assert!(futures::poll!(Box::pin(inbound.read_u8())).is_pending());
            client.write_all(rest).await.unwrap();
            advance(wait).await;
            assert_eq!(inbound.read_u8().await.is_err(), late, "after {wait:?}");
        }
    }
}
