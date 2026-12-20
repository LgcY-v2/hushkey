//! Opens compressed replies, so the check for the real key can read them.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZstdDecoder};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};

use crate::vault::Fail;

/// The plain body, or nothing for a compression this does not know.
pub fn decode(encoding: &str, body: Incoming) -> Option<BoxBody<Bytes, Fail>> {
    let body = Reader {
        body,
        chunk: Bytes::new(),
    };
    Some(match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => {
            let mut body = GzipDecoder::new(body);
            body.multiple_members(true);
            Read(body).boxed()
        }
        "br" => Read(BrotliDecoder::new(body)).boxed(),
        "zstd" => {
            let mut body = ZstdDecoder::new(body);
            body.multiple_members(true);
            Read(body).boxed()
        }
        _ => return None,
    })
}

/// A body to read from.
struct Reader {
    body: Incoming,
    chunk: Bytes,
}

impl AsyncBufRead for Reader {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        while this.chunk.is_empty() {
            match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
                None => break,
                Some(frame) => {
                    if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                        this.chunk = data;
                    }
                }
            }
        }
        Poll::Ready(Ok(&this.chunk))
    }

    fn consume(mut self: Pin<&mut Self>, amount: usize) {
        self.chunk.advance(amount);
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let amount = data.len().min(buf.remaining());
        buf.put_slice(&data[..amount]);
        self.consume(amount);
        Poll::Ready(Ok(()))
    }
}

/// A body made of what a reader gives.
struct Read<R>(R);

impl<R: AsyncRead + Unpin> Body for Read<R> {
    type Data = Bytes;
    type Error = Fail;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Fail>>> {
        let mut space = [0u8; 16 * 1024];
        let mut buf = ReadBuf::new(&mut space);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(match buf.filled() {
            [] => None,
            data => Some(Ok(Frame::data(Bytes::copy_from_slice(data)))),
        })
    }
}
