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

use crate::Event;
use snarkvm::prelude::{FromBytes, Network, ToBytes};

use bytes::{Buf, BufMut, BytesMut};
use core::marker::PhantomData;
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};
use tracing::*;

/// The maximum size of an event that can be transmitted in the network.
const MAX_EVENT_SIZE: usize = 256 * 1024 * 1024; // 256 MiB
/// The integer type of a frame's length prefix.
///
/// The decoder is configured with this via `length_field_type`, and the encoder writes the prefix
/// as one of these, so the two cannot disagree about the framing.
type FrameLength = u32;
/// The width of a frame's length prefix, in bytes.
const LENGTH_FIELD_LEN: usize = size_of::<FrameLength>();

/// Reassembles a single V25 block response from consecutive length-delimited frames.
/// Each fragment carries the reserved ID, the total message length and its byte offset.
/// A connection may have only one incomplete response. Ordinary frames keep their original layout.
#[derive(Default)]
pub struct BlockFragments {
    total: usize,
    data: BytesMut,
}

static IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Drop for BlockFragments {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(self.data.len(), std::sync::atomic::Ordering::Relaxed);
    }
}

impl BlockFragments {
    const CHUNK: usize = 4 << 20;
    const ENVELOPE: usize = Self::PREFIX + size_of::<u16>();
    const HEADER: usize = size_of::<u16>() + 2 * size_of::<u32>();
    // The ledger's Data envelope is limited to 1 GiB.
    const MAX: usize = 1 << 30;
    // The prefix holds the message ID, version marker, start and end heights, Data version and payload length.
    const PREFIX: usize = size_of::<u16>() + 4 * size_of::<u32>() + size_of::<u8>();
    const TAG: u16 = u16::MAX;

    /// Writes a single oversized response in bounded frames.
    pub fn write(message: &[u8], dst: &mut BytesMut) -> std::io::Result<()> {
        if message.len() > Self::MAX {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Block response exceeds the data limit"));
        }
        for (index, chunk) in message.chunks(Self::CHUNK).enumerate() {
            dst.put_u32_le((chunk.len() + Self::HEADER) as u32);
            dst.put_u16_le(Self::TAG);
            dst.put_u32_le(message.len() as u32);
            dst.put_u32_le((index * Self::CHUNK) as u32);
            dst.extend_from_slice(chunk);
        }
        Ok(())
    }

    /// Returns whether a frame is part of a response, including a continuation in progress.
    pub fn pending_or_tagged(&self, bytes: &[u8]) -> bool {
        self.total != 0 || bytes.starts_with(&Self::TAG.to_le_bytes())
    }

    /// Checks the version marker, message ID and requested range before buffering a single block.
    pub fn accept(
        &mut self,
        mut frame: BytesMut,
        response_id: u16,
        limit: usize,
        active: impl FnOnce(u32) -> bool,
    ) -> std::io::Result<Option<BytesMut>> {
        use std::io::{Error, ErrorKind};
        let invalid = || Error::new(ErrorKind::InvalidData, "Invalid block response fragment");
        if frame.len() <= Self::HEADER || frame.get_u16_le() != Self::TAG {
            return Err(invalid());
        }
        let total = frame.get_u32_le() as usize;
        let offset = frame.get_u32_le() as usize;
        if total <= limit
            || total > Self::MAX
            || offset != self.data.len()
            || offset >= total
            || frame.len() != (total - offset).min(Self::CHUNK)
        {
            return Err(invalid());
        }
        if offset == 0 {
            let mut bytes = frame.as_ref();
            if total <= Self::ENVELOPE
                || bytes.len() <= Self::PREFIX
                || bytes.get_u16_le() != response_id
                || bytes.get_u32_le() != 0
            {
                return Err(invalid());
            }
            let height = bytes.get_u32_le();
            if height.checked_add(1) != Some(bytes.get_u32_le()) || !active(height) {
                return Err(invalid());
            }
            // The versioned Data envelope holds one block and ends before the u16 consensus version.
            if bytes.get_u8() != 1 || bytes.get_u32_le() as usize != total - Self::ENVELOPE || bytes.get_u8() != 1 {
                return Err(invalid());
            }
            self.total = total;
        } else if total != self.total {
            return Err(invalid());
        }
        // Charge received bytes only. A length prefix never reserves the declared response size.
        use std::sync::atomic::Ordering::Relaxed;
        IN_FLIGHT
            .fetch_update(Relaxed, Relaxed, |n| n.checked_add(frame.len()).filter(|&n| n <= 2 * Self::MAX))
            .map_err(|_| Error::new(ErrorKind::OutOfMemory, "Block reassembly budget exhausted"))?;
        self.data.extend_from_slice(&frame);
        if self.data.len() == self.total {
            IN_FLIGHT.fetch_sub(self.total, Relaxed);
            self.total = 0;
            return Ok(Some(std::mem::take(&mut self.data)));
        }
        Ok(None)
    }
}

/// The codec used to decode and encode network `Event`s.
pub struct EventCodec<N: Network> {
    codec: LengthDelimitedCodec,
    fragments: BlockFragments,
    _phantom: PhantomData<N>,
}

impl<N: Network> Default for EventCodec<N> {
    fn default() -> Self {
        Self {
            codec: LengthDelimitedCodec::builder()
                .max_frame_length(MAX_EVENT_SIZE)
                .length_field_type::<FrameLength>()
                .little_endian()
                .new_codec(),
            fragments: BlockFragments::default(),
            _phantom: Default::default(),
        }
    }
}

impl<N: Network> Encoder<Event<N>> for EventCodec<N> {
    type Error = std::io::Error;

    fn encode(&mut self, event: Event<N>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        // Reserve the frame's length prefix, remembering where it has to be written.
        //
        // The length is not known until the event has been serialized, so the alternative is to
        // serialize the event elsewhere and copy the result in once its size is known. Writing the
        // event straight into `dst` and filling in the length afterwards avoids that copy.
        //
        // Note that `dst` is the connection's write buffer and is not necessarily empty: it still
        // holds any frames that have not been flushed yet. Everything below is therefore relative
        // to where this frame starts, not to the start of the buffer.
        let frame_offset = dst.len();
        dst.extend_from_slice(&[0u8; LENGTH_FIELD_LEN]);

        // Serialize the event directly into the destination buffer.
        if let Err(error) = event.write_le(&mut dst.writer()) {
            // Leave the buffer as it was found, so a failed encode cannot corrupt the stream.
            dst.truncate(frame_offset);
            error!("Failed to serialize an event: {error}");
            // This error should never happen, the conversion is for greater compatibility.
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "serialization error"));
        }

        // Determine the length of what was just written, and ensure it is a permitted frame size.
        let frame_len = dst.len() - frame_offset - LENGTH_FIELD_LEN;
        if frame_len > self.codec.max_frame_length() {
            if let Event::BlockResponse(response) = &event
                && response.request.start_height.checked_add(1) == Some(response.request.end_height)
                && N::identities_active(response.request.start_height)
            {
                let message = dst.split_off(frame_offset);
                return BlockFragments::write(&message[LENGTH_FIELD_LEN..], dst);
            }
            dst.truncate(frame_offset);
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame size too big"));
        }

        // Fill in the length prefix, in the same little-endian `FrameLength` framing that
        // `self.codec` is built to decode. The `event_roundtrip` test covers that agreement.
        let frame_len = FrameLength::try_from(frame_len)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame size too big"))?;
        dst[frame_offset..frame_offset + LENGTH_FIELD_LEN].copy_from_slice(&frame_len.to_le_bytes());

        Ok(())
    }
}

impl<N: Network> Decoder for EventCodec<N> {
    type Error = std::io::Error;
    type Item = Event<N>;

    fn decode(&mut self, source: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // Decode a frame containing bytes belonging to an event.
        let bytes = loop {
            let Some(frame) = self.codec.decode(source)? else { return Ok(None) };
            if !self.fragments.pending_or_tagged(&frame) {
                break frame;
            }
            if let Some(bytes) = self.fragments.accept(frame, 4, MAX_EVENT_SIZE, N::identities_active)? {
                break bytes;
            }
        };

        // Convert the bytes to an event, or fail if it is not valid.
        let reader = bytes.reader();
        match Event::read_le(reader) {
            Ok(event) => Ok(Some(event)),
            Err(error) => {
                error!("Failed to deserialize an event: {}", error);
                Err(std::io::ErrorKind::InvalidData.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prop_tests::any_event;
    use proptest::prelude::ProptestConfig;
    use test_strategy::proptest;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    #[test]
    fn block_fragments_are_ordered_bounded_and_scoped() -> std::io::Result<()> {
        let mut payload = BytesMut::new();
        payload.put_u16_le(4);
        payload.put_u32_le(0);
        payload.put_u32_le(300);
        payload.put_u32_le(301);
        payload.put_u8(1);
        payload.put_u32_le((BlockFragments::CHUNK + 10) as u32);
        payload.put_u8(1);
        payload.resize(BlockFragments::CHUNK + 29, 42);
        payload.put_u16_le(25);
        let mut frames = BytesMut::new();
        BlockFragments::write(&payload, &mut frames)?;
        let mut fragments = BlockFragments::default();
        let first = frames.split_to(BlockFragments::CHUNK + BlockFragments::HEADER + 4);
        let active = |height| height >= 300;
        for (id, enabled) in [(1, true), (4, false)] {
            assert!(BlockFragments::default().accept(first[4..].into(), id, 1024, |_| enabled).is_err());
        }
        assert!(BlockFragments::default().accept(first[4..].into(), 4, payload.len(), active).is_err());
        for index in [2, 10, 14, 15, 19] {
            let mut malformed = BytesMut::from(&first[4..]);
            malformed[BlockFragments::HEADER + index] ^= 1;
            assert!(BlockFragments::default().accept(malformed, 4, 1024, active).is_err());
        }
        assert!(fragments.accept(first[4..].into(), 4, 1024, active)?.is_none());
        assert!(fragments.accept(first[4..].into(), 4, 1024, active).is_err());
        let mut changed_total = BytesMut::from(&frames[4..]);
        changed_total[2..6].copy_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
        changed_total.put_u8(0);
        assert!(fragments.accept(changed_total, 4, 1024, active).is_err());
        assert_eq!(fragments.accept(frames[4..].into(), 4, 1024, active)?, Some(payload));
        assert!(fragments.accept(frames[4..].into(), 4, 1024, active).is_err());
        let mut too_long = first[4..].to_vec();
        too_long[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(fragments.accept(too_long.as_slice().into(), 4, 1024, active).is_err());
        Ok(())
    }

    fn assert_roundtrip(msg: Event<CurrentNetwork>) {
        let mut codec: EventCodec<CurrentNetwork> = Default::default();
        let mut encoded_event = BytesMut::new();

        assert!(codec.encode(msg.clone(), &mut encoded_event).is_ok());
        let decoded = codec.decode(&mut encoded_event).unwrap().unwrap();
        assert_eq!(decoded.to_bytes_le().unwrap(), msg.to_bytes_le().unwrap());
    }

    #[proptest(ProptestConfig { cases: 128, ..ProptestConfig::default() })]
    fn event_roundtrip(#[strategy(any_event())] event: Event<CurrentNetwork>) {
        assert_roundtrip(event)
    }

    #[proptest(ProptestConfig { cases: 128, ..ProptestConfig::default() })]
    fn events_encoded_into_a_shared_buffer_stay_separate(
        #[strategy(any_event())] first: Event<CurrentNetwork>,
        #[strategy(any_event())] second: Event<CurrentNetwork>,
    ) {
        // Encoding into a buffer that already holds a frame is what a sink does when it is fed
        // several events before being flushed; each one must remain a frame of its own.
        let mut codec: EventCodec<CurrentNetwork> = Default::default();
        let mut buffer = BytesMut::new();

        codec.encode(first.clone(), &mut buffer).unwrap();
        codec.encode(second.clone(), &mut buffer).unwrap();

        for expected in [first, second] {
            let decoded = codec.decode(&mut buffer).unwrap().unwrap();
            assert_eq!(decoded.to_bytes_le().unwrap(), expected.to_bytes_le().unwrap());
        }
        assert!(buffer.is_empty());
    }
}
