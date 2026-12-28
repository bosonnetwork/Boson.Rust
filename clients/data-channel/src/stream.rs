// Copyright (c) 2026 bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! QUIC stream handles implementing Tokio [`AsyncRead`] and [`AsyncWrite`] with
//! end-to-end flow-control backpressure.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::error::{ChannelError, ErrorCode};

const DEFAULT_WRITE_HIGH_WATER: usize = 256 * 1024;
const INITIAL_READ_RING_BYTES: usize = 32 * 1024;

/// Wakeup signal sent from stream handles to the channel driver task.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StreamWake {
    WriteReady(u64),
    ReadReady(u64),
    StreamAccepted(u64),
    Reset { stream_id: u64, error_code: u64 },
    StopSending { stream_id: u64, error_code: u64 },
}

/// Shared bounded stream buffer state coordinated between a stream handle and the
/// single-owner channel driver task.
pub(crate) struct StreamShared {
    pub(crate) id: u64,
    pub(crate) bidirectional: bool,
    pub(crate) locally_initiated: bool,
    pub(crate) accepted: bool,
    pub(crate) readable: bool,
    pub(crate) writable: bool,
    pub(crate) max_read_buffer: usize,
    pub(crate) write_high_water: usize,

    // Read direction (owned when `readable` is true)
    pub(crate) read_ring: Vec<u8>,
    pub(crate) read_head: usize,
    pub(crate) read_len: usize,
    pub(crate) remote_fin: bool,
    pub(crate) read_stopped: bool,
    pub(crate) read_backpressured: bool,
    pub(crate) read_error: Option<ChannelError>,
    pub(crate) read_waker: Option<Waker>,

    // Write direction (owned when `writable` is true)
    pub(crate) write_buf: BytesMut,
    pub(crate) local_fin_queued: bool,
    pub(crate) local_fin_sent: bool,
    pub(crate) write_reset: bool,
    pub(crate) write_notified_driver: bool,
    pub(crate) write_error: Option<ChannelError>,
    pub(crate) write_waker: Option<Waker>,
}

impl StreamShared {
    pub(crate) fn new(
        id: u64,
        bidirectional: bool,
        locally_initiated: bool,
        max_read_buffer: usize,
    ) -> Self {
        let readable = bidirectional || !locally_initiated;
        let writable = bidirectional || locally_initiated;
        Self {
            id,
            bidirectional,
            locally_initiated,
            accepted: locally_initiated,
            readable,
            writable,
            max_read_buffer: max_read_buffer.max(1024),
            write_high_water: DEFAULT_WRITE_HIGH_WATER,
            read_ring: Vec::new(),
            read_head: 0,
            read_len: 0,
            remote_fin: !readable,
            read_stopped: !readable,
            read_backpressured: false,
            read_error: None,
            read_waker: None,
            write_buf: BytesMut::new(),
            local_fin_queued: !writable,
            local_fin_sent: !writable,
            write_reset: !writable,
            write_notified_driver: false,
            write_error: None,
            write_waker: None,
        }
    }

    /// Returns a contiguous writable slice inside the stream's read ring buffer for
    /// direct `quiche::Connection::stream_recv`, or `None` when the read side is closed,
    /// not yet accepted (unless `allow_unaccepted` is `true` for teardown draining), or
    /// backpressured at `max_read_buffer`.
    pub(crate) fn read_writable_slice(&mut self, allow_unaccepted: bool) -> Option<&mut [u8]> {
        if !self.readable
            || (!self.accepted && !allow_unaccepted)
            || self.remote_fin
            || self.read_stopped
            || self.read_error.is_some()
        {
            return None;
        }
        if self.read_len >= self.max_read_buffer {
            self.read_backpressured = true;
            return None;
        }
        if self.read_ring.is_empty() {
            let initial = self.max_read_buffer.min(INITIAL_READ_RING_BYTES);
            self.read_ring.resize(initial, 0);
            self.read_head = 0;
            self.read_len = 0;
        } else if self.read_len == self.read_ring.len() {
            let old_cap = self.read_ring.len();
            let new_cap = old_cap.saturating_mul(2).min(self.max_read_buffer);
            let mut next = vec![0u8; new_cap];
            let first = (old_cap - self.read_head).min(self.read_len);
            next[..first].copy_from_slice(&self.read_ring[self.read_head..self.read_head + first]);
            let second = self.read_len - first;
            if second > 0 {
                next[first..self.read_len].copy_from_slice(&self.read_ring[..second]);
            }
            self.read_ring = next;
            self.read_head = 0;
        }

        if self.read_len == 0 {
            self.read_head = 0;
            let limit = self.read_ring.len().min(self.max_read_buffer);
            return Some(&mut self.read_ring[..limit]);
        }

        let cap = self.read_ring.len();
        let tail = (self.read_head + self.read_len) % cap;
        let contiguous = if tail >= self.read_head {
            cap - tail
        } else {
            self.read_head - tail
        };
        let allowed = (self.max_read_buffer - self.read_len).min(contiguous);
        Some(&mut self.read_ring[tail..tail + allowed])
    }

    /// Commits `n` bytes written into the slice returned by [`Self::read_writable_slice`]
    /// and/or `fin`, returning any reader waker that should be woken after unlocking.
    pub(crate) fn commit_read_bytes(&mut self, n: usize, fin: bool) -> Option<Waker> {
        // Record FIN before waking so an inline channel close never turns EOF into Closed.
        if fin {
            self.remote_fin = true;
        }
        if n > 0 && !self.read_stopped {
            self.read_len += n;
            debug_assert!(self.read_len <= self.read_ring.len());
            debug_assert!(self.read_len <= self.max_read_buffer);
        }
        if self.remote_fin && self.read_len == 0 {
            self.read_ring = Vec::new();
            self.read_head = 0;
        }
        if self.remote_fin || self.read_len > 0 {
            self.read_waker.take()
        } else {
            None
        }
    }

    /// Records a read-direction error (only when readable and not already finished with FIN).
    pub(crate) fn fail_read(&mut self, err: ChannelError) -> Option<Waker> {
        if !self.readable || self.remote_fin || self.read_error.is_some() {
            return None;
        }
        self.read_error = Some(err);
        self.read_waker.take()
    }

    /// Records a write-direction error (only when writable and not already finished with FIN).
    pub(crate) fn fail_write(&mut self, err: ChannelError) -> Option<Waker> {
        if !self.writable || self.local_fin_sent || self.write_error.is_some() {
            return None;
        }
        self.write_buf = BytesMut::new();
        self.write_error = Some(err);
        self.write_waker.take()
    }

    /// Records terminal channel teardown error on active (non-completed) directions only.
    pub(crate) fn fail_all(&mut self, err: &ChannelError) -> (Option<Waker>, Option<Waker>) {
        let rw = self.fail_read(err.clone());
        let ww = self.fail_write(err.clone());
        (rw, ww)
    }

    /// Returns `true` when the driver has pending write bytes or a pending FIN to flush.
    pub(crate) fn has_pending_write(&self) -> bool {
        self.writable
            && !self.write_reset
            && self.write_error.is_none()
            && (!self.write_buf.is_empty() || (self.local_fin_queued && !self.local_fin_sent))
    }

    /// Returns `true` when the channel driver no longer needs to track this stream.
    ///
    /// Note: any already-buffered unread chunks remain inside `Arc<Mutex<StreamShared>>`
    /// so `RecvStream` continues draining them cleanly to EOF even after driver eviction.
    pub(crate) fn is_driver_done(&self) -> bool {
        let read_done =
            !self.readable || self.remote_fin || self.read_stopped || self.read_error.is_some();
        let write_done =
            !self.writable || self.local_fin_sent || self.write_reset || self.write_error.is_some();
        read_done && write_done
    }
}

/// Receive half of a QUIC [`DataStream`], implementing [`AsyncRead`].
pub struct RecvStream {
    shared: Arc<Mutex<StreamShared>>,
    wake_tx: mpsc::UnboundedSender<StreamWake>,
    id: u64,
    bidirectional: bool,
    locally_initiated: bool,
    readable: bool,
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStream")
            .field("id", &self.id)
            .field("bidirectional", &self.bidirectional)
            .field("locally_initiated", &self.locally_initiated)
            .finish()
    }
}

impl RecvStream {
    pub(crate) fn new(
        shared: Arc<Mutex<StreamShared>>,
        wake_tx: mpsc::UnboundedSender<StreamWake>,
        id: u64,
        bidirectional: bool,
        locally_initiated: bool,
        readable: bool,
    ) -> Self {
        Self {
            shared,
            wake_tx,
            id,
            bidirectional,
            locally_initiated,
            readable,
        }
    }

    /// Returns the QUIC stream identifier.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` if the underlying stream is bidirectional.
    pub const fn is_bidirectional(&self) -> bool {
        self.bidirectional
    }

    /// Returns `true` if this stream was opened by the local peer.
    pub const fn is_locally_initiated(&self) -> bool {
        self.locally_initiated
    }

    /// Sends a QUIC `STOP_SENDING` frame with `error_code`, aborting further reads.
    pub fn stop_sending(&self, error_code: u64) {
        if !self.readable {
            return;
        }
        let mut notify = false;
        if let Ok(mut guard) = self.shared.lock()
            && !guard.read_stopped
            && !guard.remote_fin
        {
            guard.read_stopped = true;
            guard.read_ring = Vec::new();
            guard.read_head = 0;
            guard.read_len = 0;
            if let Some(w) = guard.read_waker.take() {
                w.wake();
            }
            notify = true;
        }
        if notify {
            let _ = self.wake_tx.send(StreamWake::StopSending {
                stream_id: self.id,
                error_code,
            });
        }
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.readable || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut notify_driver = false;
        let result = {
            let Ok(mut guard) = self.shared.lock() else {
                return Poll::Ready(Err(io::Error::other("stream state lock poisoned")));
            };

            if guard.read_len > 0 {
                let cap = guard.read_ring.len();
                let mut copied = 0usize;
                while guard.read_len > 0 && buf.remaining() > 0 {
                    let first = (cap - guard.read_head).min(guard.read_len);
                    let to_copy = first.min(buf.remaining());
                    buf.put_slice(&guard.read_ring[guard.read_head..guard.read_head + to_copy]);
                    guard.read_head += to_copy;
                    if guard.read_head == cap {
                        guard.read_head = 0;
                    }
                    guard.read_len -= to_copy;
                    copied += to_copy;
                }
                if guard.read_len == 0 {
                    guard.read_head = 0;
                    if guard.remote_fin || guard.read_stopped {
                        guard.read_ring = Vec::new();
                    }
                }
                if copied > 0
                    && guard.read_backpressured
                    && guard.read_len <= guard.max_read_buffer / 2
                {
                    guard.read_backpressured = false;
                    notify_driver = true;
                }
                Poll::Ready(Ok(()))
            } else if guard.remote_fin || guard.read_stopped {
                Poll::Ready(Ok(()))
            } else if let Some(ref err) = guard.read_error {
                Poll::Ready(Err(channel_err_to_io(err)))
            } else {
                guard.read_waker = Some(cx.waker().clone());
                if guard.read_backpressured {
                    guard.read_backpressured = false;
                    notify_driver = true;
                }
                Poll::Pending
            }
        };

        if notify_driver {
            let _ = self.wake_tx.send(StreamWake::ReadReady(self.id));
        }
        result
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        if self.readable {
            self.stop_sending(0);
        }
    }
}

/// Send half of a QUIC [`DataStream`], implementing [`AsyncWrite`].
pub struct SendStream {
    shared: Arc<Mutex<StreamShared>>,
    wake_tx: mpsc::UnboundedSender<StreamWake>,
    id: u64,
    bidirectional: bool,
    locally_initiated: bool,
    writable: bool,
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream")
            .field("id", &self.id)
            .field("bidirectional", &self.bidirectional)
            .field("locally_initiated", &self.locally_initiated)
            .finish()
    }
}

impl SendStream {
    pub(crate) fn new(
        shared: Arc<Mutex<StreamShared>>,
        wake_tx: mpsc::UnboundedSender<StreamWake>,
        id: u64,
        bidirectional: bool,
        locally_initiated: bool,
        writable: bool,
    ) -> Self {
        Self {
            shared,
            wake_tx,
            id,
            bidirectional,
            locally_initiated,
            writable,
        }
    }

    /// Returns the QUIC stream identifier.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` if the underlying stream is bidirectional.
    pub const fn is_bidirectional(&self) -> bool {
        self.bidirectional
    }

    /// Returns `true` if this stream was opened by the local peer.
    pub const fn is_locally_initiated(&self) -> bool {
        self.locally_initiated
    }

    /// Abruptly resets the send side with QUIC `RESET_STREAM` carrying `error_code`.
    pub fn reset(&self, error_code: u64) {
        if !self.writable {
            return;
        }
        let mut notify = false;
        let waker = if let Ok(mut guard) = self.shared.lock() {
            if !guard.write_reset && !guard.local_fin_sent {
                guard.write_reset = true;
                guard.write_buf = BytesMut::new();
                if guard.write_error.is_none() {
                    guard.write_error = Some(ChannelError::stream_reset(
                        error_code,
                        format!("Stream {} reset locally with code {error_code}", self.id),
                    ));
                }
                notify = true;
                guard.write_waker.take()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(w) = waker {
            w.wake();
        }
        if notify {
            let _ = self.wake_tx.send(StreamWake::Reset {
                stream_id: self.id,
                error_code,
            });
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.writable {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Stream is receive-only",
            )));
        }

        let mut notify_driver = false;
        let result = {
            let Ok(mut guard) = self.shared.lock() else {
                return Poll::Ready(Err(io::Error::other("stream state lock poisoned")));
            };

            if let Some(ref err) = guard.write_error {
                return Poll::Ready(Err(channel_err_to_io(err)));
            }
            if guard.local_fin_queued || guard.write_reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Stream write side is already finished",
                )));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }

            let available = guard.write_high_water.saturating_sub(guard.write_buf.len());
            if available == 0 {
                guard.write_waker = Some(cx.waker().clone());
                if !guard.write_notified_driver {
                    guard.write_notified_driver = true;
                    notify_driver = true;
                }
                Poll::Pending
            } else {
                let to_copy = buf.len().min(available);
                guard.write_buf.extend_from_slice(&buf[..to_copy]);
                if !guard.write_notified_driver {
                    guard.write_notified_driver = true;
                    notify_driver = true;
                }
                Poll::Ready(Ok(to_copy))
            }
        };

        if notify_driver {
            let _ = self.wake_tx.send(StreamWake::WriteReady(self.id));
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.writable {
            return Poll::Ready(Ok(()));
        }

        let mut notify_driver = false;
        let result = {
            let Ok(mut guard) = self.shared.lock() else {
                return Poll::Ready(Err(io::Error::other("stream state lock poisoned")));
            };
            if let Some(ref err) = guard.write_error {
                return Poll::Ready(Err(channel_err_to_io(err)));
            }
            if guard.write_buf.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                guard.write_waker = Some(cx.waker().clone());
                if !guard.write_notified_driver {
                    guard.write_notified_driver = true;
                    notify_driver = true;
                }
                Poll::Pending
            }
        };

        if notify_driver {
            let _ = self.wake_tx.send(StreamWake::WriteReady(self.id));
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.writable {
            return Poll::Ready(Ok(()));
        }

        let mut notify_driver = false;
        let result = {
            let Ok(mut guard) = self.shared.lock() else {
                return Poll::Ready(Err(io::Error::other("stream state lock poisoned")));
            };
            if let Some(ref err) = guard.write_error {
                return Poll::Ready(Err(channel_err_to_io(err)));
            }
            if guard.local_fin_sent {
                Poll::Ready(Ok(()))
            } else {
                let first_fin = !guard.local_fin_queued;
                guard.local_fin_queued = true;
                guard.write_waker = Some(cx.waker().clone());
                if first_fin || !guard.write_notified_driver {
                    guard.write_notified_driver = true;
                    notify_driver = true;
                }
                Poll::Pending
            }
        };

        if notify_driver {
            let _ = self.wake_tx.send(StreamWake::WriteReady(self.id));
        }
        result
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if !self.writable {
            return;
        }
        let mut notify_fin = false;
        if let Ok(mut guard) = self.shared.lock()
            && !guard.local_fin_queued
            && !guard.local_fin_sent
            && !guard.write_reset
            && guard.write_error.is_none()
        {
            guard.local_fin_queued = true;
            if !guard.write_notified_driver {
                guard.write_notified_driver = true;
                notify_fin = true;
            }
        }
        if notify_fin {
            let _ = self.wake_tx.send(StreamWake::WriteReady(self.id));
        }
    }
}

/// Bidirectional or unidirectional QUIC stream implementing Tokio [`AsyncRead`] and [`AsyncWrite`].
///
/// Can be split into independent [`RecvStream`] and [`SendStream`] halves via [`Self::into_split`].
#[derive(Debug)]
pub struct DataStream {
    recv: RecvStream,
    send: SendStream,
}

impl DataStream {
    pub(crate) fn from_shared(
        shared: Arc<Mutex<StreamShared>>,
        wake_tx: mpsc::UnboundedSender<StreamWake>,
    ) -> Self {
        let (id, bidirectional, locally_initiated, readable, writable) = {
            let guard = shared.lock().expect("fresh StreamShared lock");
            (
                guard.id,
                guard.bidirectional,
                guard.locally_initiated,
                guard.readable,
                guard.writable,
            )
        };
        Self {
            recv: RecvStream::new(
                shared.clone(),
                wake_tx.clone(),
                id,
                bidirectional,
                locally_initiated,
                readable,
            ),
            send: SendStream::new(
                shared,
                wake_tx,
                id,
                bidirectional,
                locally_initiated,
                writable,
            ),
        }
    }

    /// Returns the QUIC stream identifier.
    pub const fn id(&self) -> u64 {
        self.recv.id()
    }

    pub(crate) fn mark_accepted(&self) {
        if let Ok(mut guard) = self.recv.shared.lock() {
            guard.accepted = true;
        }
    }

    /// Returns `true` if this stream is bidirectional.
    pub const fn is_bidirectional(&self) -> bool {
        self.recv.is_bidirectional()
    }

    /// Returns `true` if this stream was opened by the local peer.
    pub const fn is_locally_initiated(&self) -> bool {
        self.recv.is_locally_initiated()
    }

    /// Returns `true` if the local peer can read from this stream.
    pub const fn is_readable(&self) -> bool {
        self.recv.readable
    }

    /// Returns `true` if the local peer can write to this stream.
    pub const fn is_writable(&self) -> bool {
        self.send.writable
    }

    /// Splits this stream into owned [`RecvStream`] and [`SendStream`] halves.
    pub fn into_split(self) -> (RecvStream, SendStream) {
        (self.recv, self.send)
    }

    /// Abruptly resets the send side with QUIC `RESET_STREAM` carrying `error_code`.
    pub fn reset(&self, error_code: u64) {
        self.send.reset(error_code);
    }

    /// Sends a QUIC `STOP_SENDING` frame with `error_code`, aborting further reads.
    pub fn stop_sending(&self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }
}

impl AsyncRead for DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn channel_err_to_io(err: &ChannelError) -> io::Error {
    let kind = match err.code() {
        ErrorCode::StreamReset => io::ErrorKind::ConnectionReset,
        ErrorCode::Closed => io::ErrorKind::BrokenPipe,
        ErrorCode::Timeout => io::ErrorKind::TimedOut,
        ErrorCode::AuthFailed | ErrorCode::Rejected => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err.clone())
}
