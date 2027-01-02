// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The items of a reply body, each with its length before it.

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

/// The length prefix of an item: a little-endian `u64`, followed by that many bytes. It counts
/// for the `max_response_bytes` of a route.
pub const ITEM_LENGTH_BYTES: usize = 8;
/// The largest chunk of a body the crate hands to hyper.
pub(crate) const BODY_CHUNK_BYTES: usize = 64 * 1024;

/// The first size of the buffer of an item that spans chunks, unless the item is smaller.
const FIRST_BUFFER_BYTES: usize = 1024 * 1024;

/// The length prefix of an item of `length` bytes.
pub(crate) fn item_prefix(length: usize) -> [u8; ITEM_LENGTH_BYTES] {
    (length as u64).to_le_bytes()
}

/// A body that is in memory, handed to hyper in chunks of at most `BODY_CHUNK_BYTES`.
#[derive(Debug, Default)]
pub(crate) struct ChunkedBody(Bytes);

impl ChunkedBody {
    pub(crate) fn new(bytes: Bytes) -> Self {
        Self(bytes)
    }
}

impl Body for ChunkedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.0.is_empty() {
            return Poll::Ready(None);
        }
        let take = self.0.len().min(BODY_CHUNK_BYTES);
        Poll::Ready(Some(Ok(Frame::data(self.0.split_to(take)))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.len() as u64)
    }
}

/// Why a reply body cannot be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// The body is above the byte limit, or an item is above the limit for one.
    TooLarge,
    /// The body ended inside a length prefix or inside an item.
    Malformed,
}

/// An item that spans chunks.
struct Partial {
    buffer: Vec<u8>,
    /// The bytes the item still lacks.
    missing: usize,
}

/// Turns the chunks of a reply body into items.
pub(crate) struct ItemDecoder {
    /// The body bytes the limit still allows after the item being read.
    allowed: u64,
    max_item_bytes: u64,
    /// The rest of the chunk being decoded.
    input: Bytes,
    prefix: [u8; ITEM_LENGTH_BYTES],
    prefix_len: usize,
    /// The length of an item whose prefix has been read and none of whose bytes have been.
    length: Option<usize>,
    partial: Option<Partial>,
}

impl ItemDecoder {
    /// A decoder for a body of at most `max_bytes` bytes, of items of at most `max_item_bytes`.
    pub(crate) fn new(max_bytes: u64, max_item_bytes: u64) -> Self {
        Self {
            allowed: max_bytes,
            max_item_bytes,
            input: Bytes::new(),
            prefix: [0; ITEM_LENGTH_BYTES],
            prefix_len: 0,
            length: None,
            partial: None,
        }
    }

    /// Takes the next chunk of the body, once `next` has returned `None` for the previous one.
    pub(crate) fn feed(&mut self, chunk: Bytes) {
        debug_assert!(self.input.is_empty());
        self.input = chunk;
    }

    /// The length of the item that starts next, or `None` if its prefix takes more of the body.
    /// Nothing is kept for the item before `next` is called.
    pub(crate) fn next_length(&mut self) -> Result<Option<usize>, DecodeError> {
        if self.length.is_none() && self.partial.is_none() {
            self.length = self.read_prefix()?;
        }
        Ok(self.length)
    }

    /// The next whole item, or `None` if it takes more of the body.
    pub(crate) fn next(&mut self) -> Result<Option<Bytes>, DecodeError> {
        if self.partial.is_none() {
            let Some(length) = self.next_length()? else { return Ok(None) };
            self.length = None;
            // An item that lies within the chunk is a slice of it.
            if self.input.len() >= length {
                return Ok(Some(self.input.split_to(length)));
            }
            self.partial = Some(Partial { buffer: Vec::new(), missing: length });
        }
        let Some(partial) = &mut self.partial else { return Ok(None) };

        let take = partial.missing.min(self.input.len());
        let received = partial.buffer.len() + take;
        if partial.buffer.capacity() < received {
            // The declared length is the peer's word: the buffer grows with what has arrived, by
            // doubling, and never beyond the item.
            let declared = partial.buffer.len() + partial.missing;
            let capacity = declared.min(FIRST_BUFFER_BYTES.max(received.saturating_mul(2)));
            partial.buffer.reserve_exact(capacity - partial.buffer.len());
        }
        partial.buffer.extend_from_slice(&self.input.split_to(take));
        partial.missing -= take;
        if partial.missing > 0 {
            return Ok(None);
        }
        Ok(self.partial.take().map(|partial| Bytes::from(partial.buffer)))
    }

    /// Reads a length prefix from the input, checks the length against the limit for an item,
    /// and charges the prefix and its item to the limit of the body. `None` if it takes more of
    /// the body.
    fn read_prefix(&mut self) -> Result<Option<usize>, DecodeError> {
        if self.input.is_empty() {
            return Ok(None);
        }
        let take = (ITEM_LENGTH_BYTES - self.prefix_len).min(self.input.len());
        self.charge(take as u64)?;
        self.prefix[self.prefix_len..][..take].copy_from_slice(&self.input.split_to(take));
        self.prefix_len += take;
        if self.prefix_len < ITEM_LENGTH_BYTES {
            return Ok(None);
        }
        self.prefix_len = 0;

        let length = u64::from_le_bytes(self.prefix);
        if length > self.max_item_bytes {
            return Err(DecodeError::TooLarge);
        }
        self.charge(length)?;
        usize::try_from(length).map(Some).map_err(|_| DecodeError::TooLarge)
    }

    fn charge(&mut self, bytes: u64) -> Result<(), DecodeError> {
        self.allowed = self.allowed.checked_sub(bytes).ok_or(DecodeError::TooLarge)?;
        Ok(())
    }

    /// Checks, at the end of the body, that it did not end inside an item.
    pub(crate) fn finish(&self) -> Result<(), DecodeError> {
        if self.prefix_len > 0 || self.partial.is_some() || self.length.is_some_and(|length| length > 0) {
            return Err(DecodeError::Malformed);
        }
        Ok(())
    }

    /// How many bytes have arrived of the item that spans chunks: 0 if there is none.
    pub(crate) fn received(&self) -> usize {
        self.partial.as_ref().map_or(0, |partial| partial.buffer.len())
    }

    #[cfg(test)]
    fn buffer_capacity(&self) -> usize {
        self.partial.as_ref().map_or(0, |partial| partial.buffer.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{TWO_ITEMS, frames};

    /// Feeds `chunks` to `decoder` and returns the items it yields.
    fn feed_all(decoder: &mut ItemDecoder, chunks: &[&[u8]]) -> Result<Vec<Bytes>, DecodeError> {
        let mut items = Vec::new();
        for chunk in chunks {
            decoder.feed(Bytes::copy_from_slice(chunk));
            while let Some(item) = decoder.next()? {
                items.push(item);
            }
        }
        Ok(items)
    }

    /// Decodes a whole body that arrives as `chunks`.
    fn decode(max_bytes: u64, chunks: &[&[u8]]) -> Result<Vec<Bytes>, DecodeError> {
        let mut decoder = ItemDecoder::new(max_bytes, max_bytes);
        let items = feed_all(&mut decoder, chunks)?;
        decoder.finish()?;
        Ok(items)
    }

    #[test]
    fn wire_constants() {
        assert_eq!(ITEM_LENGTH_BYTES, 8);
        assert_eq!(BODY_CHUNK_BYTES, 65536);
    }

    #[test]
    fn items_known_answer() {
        let encoded = [&item_prefix(2)[..], b"ab", &item_prefix(0)[..], b""].concat();
        assert_eq!(encoded, TWO_ITEMS);
    }

    #[tokio::test]
    async fn chunked_body_hands_out_at_most_64_kib() {
        let bytes: Bytes = (0..200 * 1024 + 3).map(|i| i as u8).collect();
        let mut body = ChunkedBody::new(bytes.clone());
        assert_eq!(body.size_hint().exact(), Some(bytes.len() as u64));

        let (received, largest) = frames(&mut body).await;
        assert_eq!(received, bytes);
        assert_eq!(largest, BODY_CHUNK_BYTES);
        assert!(body.is_end_stream() && ChunkedBody::default().is_end_stream());
    }

    #[test]
    fn decoder_accepts_any_chunking() {
        let expected = Ok(vec![Bytes::from_static(b"ab"), Bytes::new()]);
        assert_eq!(decode(1000, &[&TWO_ITEMS]), expected);

        let bytewise: Vec<&[u8]> = TWO_ITEMS.chunks(1).collect();
        assert_eq!(decode(1000, &bytewise), expected);

        for at in 0..=TWO_ITEMS.len() {
            let (head, tail) = TWO_ITEMS.split_at(at);
            assert_eq!(decode(1000, &[head, tail]), expected, "split at {at}");
        }
    }

    #[test]
    fn decoder_end_inside_prefix_is_malformed() {
        assert_eq!(decode(1000, &[&TWO_ITEMS[..5]]), Err(DecodeError::Malformed));
        assert_eq!(decode(1000, &[&TWO_ITEMS[..15]]), Err(DecodeError::Malformed));
    }

    #[test]
    fn decoder_end_inside_item_is_malformed() {
        assert_eq!(decode(1000, &[&TWO_ITEMS[..8]]), Err(DecodeError::Malformed));
        assert_eq!(decode(1000, &[&TWO_ITEMS[..9]]), Err(DecodeError::Malformed));
    }

    #[test]
    fn decoder_empty_body_is_no_items() {
        assert_eq!(decode(1000, &[]), Ok(vec![]));
        assert_eq!(decode(0, &[&[]]), Ok(vec![]));
    }

    #[test]
    fn decoder_enforces_the_byte_limit() {
        assert_eq!(decode(18, &[&TWO_ITEMS]).map(|items| items.len()), Ok(2));

        // The first item is read; the second prefix is the byte too many.
        let mut decoder = ItemDecoder::new(17, 17);
        decoder.feed(Bytes::from_static(&TWO_ITEMS));
        assert_eq!(decoder.next(), Ok(Some(Bytes::from_static(b"ab"))));
        assert_eq!(decoder.next(), Err(DecodeError::TooLarge));

        // A declared length above the limit fails with none of the item received.
        assert_eq!(decode(1 << 30, &[&u64::MAX.to_le_bytes()]), Err(DecodeError::TooLarge));
        assert_eq!(decode(17, &[&10u64.to_le_bytes()]), Err(DecodeError::TooLarge));
    }

    #[test]
    fn decoder_does_not_allocate_from_the_declared_length() {
        let mut decoder = ItemDecoder::new(1 << 30, 1 << 30);
        let items = feed_all(&mut decoder, &[&(512u64 << 20).to_le_bytes(), &[7; 10]]);
        assert_eq!(items, Ok(vec![]));
        assert!((10..=2 * 10 + FIRST_BUFFER_BYTES).contains(&decoder.buffer_capacity()));
    }

    #[test]
    fn decoder_tells_the_length_before_it_keeps_the_item() {
        let mut decoder = ItemDecoder::new(1000, 1000);
        assert_eq!(decoder.next_length(), Ok(None));
        decoder.feed(Bytes::from_static(&TWO_ITEMS[..5]));
        assert_eq!(decoder.next_length(), Ok(None));

        // The prefix and the first byte of the item.
        decoder.feed(Bytes::from_static(&TWO_ITEMS[5..9]));
        assert_eq!(decoder.next_length(), Ok(Some(2)));
        assert_eq!(decoder.next_length(), Ok(Some(2)));
        assert_eq!(decoder.buffer_capacity(), 0);
        assert_eq!(decoder.finish(), Err(DecodeError::Malformed));

        // The item is being assembled.
        assert_eq!(decoder.received(), 0);
        assert_eq!(decoder.next(), Ok(None));
        assert!(decoder.buffer_capacity() > 0);
        assert_eq!(decoder.received(), 1);
        assert_eq!(decoder.next_length(), Ok(None));
        decoder.feed(Bytes::from_static(&TWO_ITEMS[9..]));
        assert_eq!(decoder.next(), Ok(Some(Bytes::from_static(b"ab"))));
        assert_eq!(decoder.received(), 0);
        assert_eq!(decoder.next_length(), Ok(Some(0)));
        assert_eq!(decoder.next(), Ok(Some(Bytes::new())));
        assert_eq!(decoder.next_length(), Ok(None));
        assert_eq!(decoder.finish(), Ok(()));

        // A length above the limit.
        let mut decoder = ItemDecoder::new(17, 17);
        decoder.feed(Bytes::copy_from_slice(&10u64.to_le_bytes()));
        assert_eq!(decoder.next_length(), Err(DecodeError::TooLarge));
    }

    #[test]
    fn decoder_enforces_the_item_limit() {
        // The longer item of `TWO_ITEMS` has two bytes.
        let mut decoder = ItemDecoder::new(1000, 2);
        assert_eq!(feed_all(&mut decoder, &[&TWO_ITEMS]).map(|items| items.len()), Ok(2));

        // A length above the limit fails when it has arrived, whichever call reads it, and
        // nothing is kept for the item.
        let body = [&item_prefix(3)[..], &[7; 3]].concat();
        for by_length in [true, false] {
            let mut decoder = ItemDecoder::new(1000, 2);
            decoder.feed(Bytes::copy_from_slice(&body[..7]));
            assert_eq!(decoder.next(), Ok(None));
            decoder.feed(Bytes::copy_from_slice(&body[7..]));
            let failed = if by_length { decoder.next_length().map(drop) } else { decoder.next().map(drop) };
            assert_eq!(failed, Err(DecodeError::TooLarge));
            assert_eq!((decoder.received(), decoder.buffer_capacity()), (0, 0));
        }
    }

    #[test]
    fn decoder_growth_is_amortized() {
        let item = vec![7u8; 64 << 20];
        let body = [&item_prefix(item.len())[..], &item].concat();
        let mut decoder = ItemDecoder::new(1 << 30, 1 << 30);

        // At most one growth per chunk, so each shows as a new capacity after it.
        let (mut growths, mut capacity, mut received, mut items) = (0, 0, 0, Vec::new());
        for chunk in body.chunks(BODY_CHUNK_BYTES) {
            items.extend(feed_all(&mut decoder, &[chunk]).unwrap());
            received += chunk.len();
            let now = decoder.buffer_capacity();
            assert!(now <= 2 * received + FIRST_BUFFER_BYTES);
            if now != 0 && now != capacity {
                growths += 1;
                capacity = now;
            }
        }
        assert!((1..=10).contains(&growths), "{growths} growths");
        assert_eq!(capacity, item.len());
        assert!(items == [Bytes::from(item)]);
    }

    #[test]
    fn decoder_assembles_an_item_that_outgrows_its_first_buffer() {
        let item: Vec<u8> = (0..3 * FIRST_BUFFER_BYTES + 5).map(|i| i as u8).collect();
        let body = [&item_prefix(item.len())[..], &item].concat();
        let chunks: Vec<&[u8]> = body.chunks(16 * 1024).collect();
        assert_eq!(decode(1 << 30, &chunks), Ok(vec![Bytes::from(item)]));
    }
}
