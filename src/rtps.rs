//! The RTPS message as a datagram carries it: a header naming the protocol,
//! its version, the vendor and the sender's GUID prefix, then submessages —
//! each an identifier, flags and a length — of which this crate carries
//! `INFO_TS`, `DATA` with a sample whole, and `DATA_FRAG` with a run of
//! fragments of one. A sample is an octet sequence in CDR, little-endian,
//! behind the encapsulation header.
//!
//! A submessage is a view of the bytes it was read from or is written from:
//! reading a datagram copies nothing until a sample is kept.

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU16;

use net::MAX_BODY;
use net::ceiling;
use transport::error::{Result, protocol_error};

/// Version 2.3 of the wire protocol.
pub const VERSION: [u8; 2] = [2, 3];
/// The vendor identifier nobody was assigned.
const VENDOR_UNKNOWN: [u8; 2] = [0, 0];
/// The reader every writer may address.
const ENTITYID_UNKNOWN: [u8; 4] = [0; 4];
/// A user-defined writer with a key.
pub const WRITER_WITH_KEY: [u8; 4] = [0x00, 0x00, 0x01, 0x02];
/// How many bytes one fragment holds.
const FRAGMENT_SIZE: u16 = 1024;
/// How many fragments one `DATA_FRAG` submessage carries: sixty-three of
/// them stay inside one datagram.
const FRAGMENTS_PER_SUBMESSAGE: u16 = 63;
/// The bytes of a sample one `DATA_FRAG` submessage carries.
const PER_SUBMESSAGE: usize = FRAGMENT_SIZE as usize * FRAGMENTS_PER_SUBMESSAGE as usize;
/// The most serialized payload a `DATA` submessage carries in one datagram:
/// udp's datagram less the message header, the timestamp and the
/// submessage's own header.
const MAX_DATA_PAYLOAD: usize = udp::MAX_DATAGRAM - 20 - 12 - 24;

/// CDR, little-endian, no options.
const CDR_LE: [u8; 4] = [0x00, 0x01, 0x00, 0x00];
const INFO_TS: u8 = 0x09;
const DATA: u8 = 0x15;
const DATA_FRAG: u8 = 0x16;
/// The endianness flag: little.
const FLAG_ENDIAN: u8 = 0x01;
/// `DATA` carries serialized data.
const FLAG_DATA: u8 = 0x04;
/// What `DATA` and `DATA_FRAG` hold before their payload.
const DATA_HEADER: usize = 20;
const DATA_FRAG_HEADER: usize = 32;
/// What `INFO_TS` holds.
const INFO_TS_BODY: usize = 8;

/// One submessage, its payload a view of the bytes it came in or goes out
/// from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submessage<'a> {
    InfoTimestamp {
        seconds: i32,
        fraction: u32,
    },
    Data {
        writer_id: [u8; 4],
        sequence: i64,
        payload: &'a [u8],
    },
    DataFrag {
        writer_id: [u8; 4],
        sequence: i64,
        /// The first fragment carried, counted from one.
        starting: u32,
        count: u16,
        size: u16,
        sample_size: u32,
        payload: &'a [u8],
    },
}

/// One message: who sent it, and what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub guid_prefix: [u8; 12],
    pub submessages: Vec<Submessage<'a>>,
}

/// A sequence number as RTPS writes it: its high half, then its low, each
/// little-endian.
fn sequence_bytes(sequence: i64) -> [u8; 8] {
    let mut bytes = sequence.to_le_bytes();
    bytes.rotate_left(4);
    bytes
}

/// The sequence number `bytes` write, as [`sequence_bytes`] wrote it.
fn sequence_of(mut bytes: [u8; 8]) -> i64 {
    bytes.rotate_left(4);
    i64::from_le_bytes(bytes)
}

/// What `DATA` and `DATA_FRAG` open with — extra flags, the offset to the
/// inline `QoS` and the reader's id, none of which this crate reads, then the
/// writer's id and the sequence number — and what follows.
fn opening(body: &[u8]) -> Option<([u8; 4], i64, &[u8])> {
    let (_, rest) = body.split_first_chunk::<8>()?;
    let (writer_id, rest) = rest.split_first_chunk::<4>()?;
    let (sequence, rest) = rest.split_first_chunk::<8>()?;
    Some((*writer_id, sequence_of(*sequence), rest))
}

/// Append what `DATA` and `DATA_FRAG` open with: no extra flags, the inline
/// `QoS` `to_inline_qos` bytes on (where none is), any reader, the writer and
/// the sequence number.
fn write_opening(out: &mut Vec<u8>, to_inline_qos: u8, writer_id: [u8; 4], sequence: i64) {
    out.extend_from_slice(&[0, 0, to_inline_qos, 0]);
    out.extend_from_slice(&ENTITYID_UNKNOWN);
    out.extend_from_slice(&writer_id);
    out.extend_from_slice(&sequence_bytes(sequence));
}

/// Append a submessage's header: `id`, `flags` and the length of a body of
/// `fixed` bytes followed by `payload`.
///
/// # Errors
/// A body over what the 16-bit length holds.
fn write_header(out: &mut Vec<u8>, id: u8, flags: u8, fixed: usize, payload: &[u8]) -> Result<()> {
    let length = fixed
        .checked_add(payload.len())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| protocol_error("a submessage over what its 16-bit length holds"))?;
    out.extend_from_slice(&[id, flags]);
    out.extend_from_slice(&length.to_le_bytes());
    Ok(())
}

impl<'a> Submessage<'a> {
    /// Append the submessage to `out`.
    ///
    /// # Errors
    /// A body over what the submessage's 16-bit length holds.
    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match *self {
            Self::InfoTimestamp { seconds, fraction } => {
                write_header(out, INFO_TS, FLAG_ENDIAN, INFO_TS_BODY, &[])?;
                out.extend_from_slice(&seconds.to_le_bytes());
                out.extend_from_slice(&fraction.to_le_bytes());
            }
            Self::Data {
                writer_id,
                sequence,
                payload,
            } => {
                write_header(out, DATA, FLAG_ENDIAN | FLAG_DATA, DATA_HEADER, payload)?;
                write_opening(out, 16, writer_id, sequence);
                out.extend_from_slice(payload);
            }
            Self::DataFrag {
                writer_id,
                sequence,
                starting,
                count,
                size,
                sample_size,
                payload,
            } => {
                write_header(out, DATA_FRAG, FLAG_ENDIAN, DATA_FRAG_HEADER, payload)?;
                write_opening(out, 28, writer_id, sequence);
                out.extend_from_slice(&starting.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&sample_size.to_le_bytes());
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }

    fn decode(id: u8, flags: u8, body: &'a [u8]) -> Result<Option<Self>> {
        if flags & FLAG_ENDIAN == 0 {
            return Err(protocol_error(
                "a big-endian submessage this crate does not read",
            ));
        }
        let cut = || protocol_error("a submessage cut off inside its header");
        match id {
            INFO_TS => {
                let (seconds, rest) = body.split_first_chunk::<4>().ok_or_else(cut)?;
                let fraction = rest.first_chunk::<4>().ok_or_else(cut)?;
                Ok(Some(Self::InfoTimestamp {
                    seconds: i32::from_le_bytes(*seconds),
                    fraction: u32::from_le_bytes(*fraction),
                }))
            }
            DATA => {
                let (writer_id, sequence, payload) = opening(body).ok_or_else(cut)?;
                if flags & FLAG_DATA == 0 {
                    return Err(protocol_error("a DATA without data"));
                }
                Ok(Some(Self::Data {
                    writer_id,
                    sequence,
                    payload,
                }))
            }
            DATA_FRAG => {
                let (writer_id, sequence, rest) = opening(body).ok_or_else(cut)?;
                let (starting, rest) = rest.split_first_chunk::<4>().ok_or_else(cut)?;
                let (count, rest) = rest.split_first_chunk::<2>().ok_or_else(cut)?;
                let (size, rest) = rest.split_first_chunk::<2>().ok_or_else(cut)?;
                let (sample_size, payload) = rest.split_first_chunk::<4>().ok_or_else(cut)?;
                Ok(Some(Self::DataFrag {
                    writer_id,
                    sequence,
                    starting: u32::from_le_bytes(*starting),
                    count: u16::from_le_bytes(*count),
                    size: u16::from_le_bytes(*size),
                    sample_size: u32::from_le_bytes(*sample_size),
                    payload,
                }))
            }
            // A submessage this crate does not read is skipped, as the
            // specification says a reader must.
            _ => Ok(None),
        }
    }
}

impl<'a> Message<'a> {
    /// Append the message to `out` as the datagram carries it.
    ///
    /// # Errors
    /// A submessage over what its 16-bit length holds.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        out.extend_from_slice(b"RTPS");
        out.extend_from_slice(&VERSION);
        out.extend_from_slice(&VENDOR_UNKNOWN);
        out.extend_from_slice(&self.guid_prefix);
        for submessage in &self.submessages {
            submessage.encode(out)?;
        }
        Ok(())
    }

    /// The message `bytes` carry, submessages this crate does not read
    /// skipped.
    ///
    /// # Errors
    /// Not an RTPS 2 header, or a submessage cut off.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let cut = || protocol_error("a message cut off inside its header");
        let (protocol, rest) = bytes.split_first_chunk::<4>().ok_or_else(cut)?;
        let (&[major, _], rest) = rest.split_first_chunk::<2>().ok_or_else(cut)?;
        let (_vendor, rest) = rest.split_first_chunk::<2>().ok_or_else(cut)?;
        let (guid_prefix, mut rest) = rest.split_first_chunk::<12>().ok_or_else(cut)?;
        if protocol != b"RTPS" || major != 2 {
            return Err(protocol_error("not an RTPS 2 message"));
        }
        let mut submessages = Vec::new();
        while !rest.is_empty() {
            let (&[id, flags, low, high], after) = rest
                .split_first_chunk::<4>()
                .ok_or_else(|| protocol_error("a submessage cut off inside its header"))?;
            // A length of zero means the submessage runs to the end.
            let length = match u16::from_le_bytes([low, high]) {
                0 => after.len(),
                length => usize::from(length),
            };
            let (body, after) = after
                .split_at_checked(length)
                .ok_or_else(|| protocol_error("a submessage cut off before its length"))?;
            if let Some(submessage) = Submessage::decode(id, flags, body)? {
                submessages.push(submessage);
            }
            rest = after;
        }
        Ok(Self {
            guid_prefix: *guid_prefix,
            submessages,
        })
    }
}

/// `bytes` as a CDR octet sequence behind the encapsulation header, padded
/// to four.
///
/// # Errors
/// More bytes than the sequence's 32-bit length holds.
pub fn serialize(bytes: &[u8]) -> Result<Vec<u8>> {
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the number did not fit, which the error says"
    )]
    let length = u32::try_from(bytes.len())
        .map_err(|_| protocol_error("a sample over what CDR's 32-bit length holds"))?;
    // The encapsulation's eight bytes, the sample and at most three of
    // padding.
    let mut out = Vec::with_capacity(bytes.len().saturating_add(11));
    out.extend_from_slice(&CDR_LE);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(bytes);
    out.resize(out.len().next_multiple_of(4), 0);
    Ok(out)
}

/// The octet sequence a serialized payload carries, a view of it.
///
/// # Errors
/// Not CDR little-endian, or a length past the payload.
pub fn deserialize(serialized: &[u8]) -> Result<&[u8]> {
    let cut = || protocol_error("a payload cut off inside its encapsulation");
    let (encapsulation, rest) = serialized.split_first_chunk::<4>().ok_or_else(cut)?;
    let (length, rest) = rest.split_first_chunk::<4>().ok_or_else(cut)?;
    if *encapsulation != CDR_LE {
        return Err(protocol_error("an encapsulation this crate does not read"));
    }
    usize::try_from(u32::from_le_bytes(*length))
        .ok()
        .and_then(|length| rest.get(..length))
        .ok_or_else(|| protocol_error("a length past the payload"))
}

/// The messages that carry `serialized` as sample `sequence` from
/// `writer_id`: one `DATA` where it fits a datagram, else `DATA_FRAG`s.
/// Each borrows its run of `serialized`.
///
/// # Errors
/// A sample over what a `DATA_FRAG`'s 32-bit sample size holds.
pub fn messages(
    guid_prefix: [u8; 12],
    writer_id: [u8; 4],
    sequence: i64,
    serialized: &[u8],
) -> Result<Vec<Message<'_>>> {
    let stamp = Submessage::InfoTimestamp {
        seconds: 0,
        fraction: 0,
    };
    if serialized.len() <= MAX_DATA_PAYLOAD {
        return Ok(vec![Message {
            guid_prefix,
            submessages: vec![
                stamp,
                Submessage::Data {
                    writer_id,
                    sequence,
                    payload: serialized,
                },
            ],
        }]);
    }
    let over = || protocol_error("a sample over what a DATA_FRAG's 32-bit sample size holds");
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the number did not fit, which the error says"
    )]
    let sample_size = u32::try_from(serialized.len()).map_err(|_| over())?;
    serialized
        .chunks(PER_SUBMESSAGE)
        .enumerate()
        .map(|(index, run)| {
            // A run is at most FRAGMENTS_PER_SUBMESSAGE fragments, and the
            // sample's size is held to 32 bits above, so both fit.
            let starting = index
                .checked_mul(usize::from(FRAGMENTS_PER_SUBMESSAGE))
                .and_then(|first| first.checked_add(1))
                .and_then(|starting| u32::try_from(starting).ok())
                .ok_or_else(over)?;
            #[expect(
                clippy::map_err_ignore,
                reason = "a TryFromIntError says only that the number did not fit, which the \
                          error says"
            )]
            let count = u16::try_from(run.len().div_ceil(usize::from(FRAGMENT_SIZE)))
                .map_err(|_| over())?;
            Ok(Message {
                guid_prefix,
                submessages: vec![
                    stamp,
                    Submessage::DataFrag {
                        writer_id,
                        sequence,
                        starting,
                        count,
                        size: FRAGMENT_SIZE,
                        sample_size,
                        payload: run,
                    },
                ],
            })
        })
        .collect()
}

/// One sample being put back together from its fragments.
#[derive(Debug, Default)]
pub struct Reassembly {
    /// The sample under way, where one is.
    sample: Option<Fragmented>,
}

/// A sample whose fragments are arriving.
struct Fragmented {
    sequence: i64,
    /// The fragment size and the sample size every `DATA_FRAG` of it names.
    size: NonZeroU16,
    sample_size: u32,
    bytes: Vec<u8>,
    /// Which fragments arrived, by number counted from zero.
    arrived: Vec<bool>,
    /// How many have not.
    missing: usize,
}

impl fmt::Debug for Fragmented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The bytes and the fragments' flags run to megabytes: their sizes say
        // enough.
        f.debug_struct("Fragmented")
            .field("sequence", &self.sequence)
            .field("size", &self.size)
            .field("sample_size", &self.sample_size)
            .field("fragments", &self.arrived.len())
            .field("missing", &self.missing)
            .finish_non_exhaustive()
    }
}

impl Fragmented {
    /// Sample `sequence`, of `sample_size` bytes in fragments of `size`.
    ///
    /// # Errors
    /// A sample size over `net::MAX_BODY`, allocated only under it.
    fn new(sequence: i64, size: NonZeroU16, sample_size: u32) -> Result<Self> {
        #[expect(
            clippy::map_err_ignore,
            reason = "a size no usize holds says no more than the message does"
        )]
        let length = usize::try_from(sample_size)
            .map_err(|_| protocol_error("a sample size over what this machine addresses"))?;
        ceiling::within(length, MAX_BODY, "Xmip reads in one sample")?;
        let fragments = length.div_ceil(usize::from(size.get()));
        Ok(Self {
            sequence,
            size,
            sample_size,
            bytes: vec![0; length],
            arrived: vec![false; fragments],
            missing: fragments,
        })
    }

    /// Put the run of `count` fragments from `first`, counted from zero, in
    /// place; whether the sample is now whole. A fragment that arrived before
    /// is written again and counts once; what the payload holds past the run
    /// is padding.
    ///
    /// # Errors
    /// Sizes other than the sample's, a run past the sample's size, or a
    /// payload shorter than its run.
    fn place(
        &mut self,
        first: u32,
        count: u16,
        size: NonZeroU16,
        sample_size: u32,
        payload: &[u8],
    ) -> Result<bool> {
        if (size, sample_size) != (self.size, self.sample_size) {
            return Err(protocol_error(
                "a fragment whose sizes are not its sample's",
            ));
        }
        let past = || protocol_error("a fragment past the sample's size");
        let fragments = usize::try_from(first)
            .ok()
            .and_then(|first| Some(first..first.checked_add(usize::from(count))?))
            .ok_or_else(past)?;
        let size = usize::from(size.get());
        let at = fragments.start.checked_mul(size).ok_or_else(past)?;
        let until = fragments
            .end
            .checked_mul(size)
            .ok_or_else(past)?
            .min(self.bytes.len());
        let arrived = self.arrived.get_mut(fragments).ok_or_else(past)?;
        let slot = self.bytes.get_mut(at..until).ok_or_else(past)?;
        let run = payload
            .get(..slot.len())
            .ok_or_else(|| protocol_error("a fragment run shorter than its fragments"))?;
        slot.copy_from_slice(run);
        let fresh = arrived.iter().filter(|arrived| !**arrived).count();
        arrived.fill(true);
        // Only fragments not arrived before count, so this never passes zero.
        self.missing = self.missing.saturating_sub(fresh);
        Ok(self.missing == 0)
    }
}

impl Reassembly {
    /// One submessage; the serialized sample when this completes it, a view
    /// of the submessage's own bytes where it came whole. A timestamp
    /// completes nothing.
    ///
    /// # Errors
    /// A fragment numbered 0 or of size 0, a sample size over
    /// `net::MAX_BODY` (allocated only under it), sizes other than the
    /// sample's, or a run past the sample's size or shorter than its
    /// fragments.
    pub fn take<'a>(&mut self, submessage: Submessage<'a>) -> Result<Option<Cow<'a, [u8]>>> {
        match submessage {
            Submessage::InfoTimestamp { .. } => Ok(None),
            Submessage::Data { payload, .. } => Ok(Some(Cow::Borrowed(payload))),
            Submessage::DataFrag {
                sequence,
                starting,
                count,
                size,
                sample_size,
                payload,
                ..
            } => {
                let first = starting.checked_sub(1).ok_or_else(|| {
                    protocol_error("a fragment numbered 0, where RTPS numbers them from 1")
                })?;
                let size =
                    NonZeroU16::new(size).ok_or_else(|| protocol_error("a fragment size of 0"))?;
                let sample = match &mut self.sample {
                    Some(sample) if sample.sequence == sequence => sample,
                    other => other.insert(Fragmented::new(sequence, size, sample_size)?),
                };
                if !sample.place(first, count, size, sample_size, payload)? {
                    return Ok(None);
                }
                Ok(self.sample.take().map(|whole| Cow::Owned(whole.bytes)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const PREFIX: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn encoded(message: &Message<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        message.encode(&mut out).expect("encoded");
        out
    }

    #[test]
    fn a_small_sample_is_one_data_submessage_that_reads_back() {
        let serialized = serialize(b"hello").expect("serialized");
        assert_eq!(&serialized[..8], &[0, 1, 0, 0, 5, 0, 0, 0]);
        assert_eq!(serialized.len(), 16, "padded to four");
        assert_eq!(deserialize(&serialized).expect("deserialize"), b"hello");
        let sent = messages(PREFIX, WRITER_WITH_KEY, 7, &serialized).expect("messages");
        assert_eq!(sent.len(), 1);
        let bytes = encoded(&sent[0]);
        assert_eq!(&bytes[..8], b"RTPS\x02\x03\x00\x00");
        assert_eq!(&bytes[20..24], &[INFO_TS, 0x01, 8, 0]);
        assert_eq!(&bytes[32..36], &[DATA, 0x05, 36, 0]);
        let read = Message::decode(&bytes).expect("decode");
        assert_eq!(read, sent[0]);
        let mut reassembly = Reassembly::default();
        let [stamp, data] = <[Submessage<'_>; 2]>::try_from(read.submessages).expect("two");
        assert_eq!(reassembly.take(stamp).expect("stamp"), None);
        let whole = reassembly.take(data).expect("data");
        assert_matches!(whole, Some(Cow::Borrowed(_)), "a DATA is read in place");
        assert_eq!(whole.as_deref(), Some(serialized.as_slice()));
    }

    #[test]
    fn a_sequence_number_reads_back_as_written() {
        for sequence in [0, 1, -1, i64::MAX, i64::MIN, 0x1234_5678_9abc_def0] {
            assert_eq!(sequence_of(sequence_bytes(sequence)), sequence);
        }
        assert_eq!(sequence_bytes((1 << 32) | 2), [1, 0, 0, 0, 2, 0, 0, 0]);
    }

    #[test]
    fn a_large_sample_is_fragments_that_come_back_together() {
        let sample: Vec<u8> = (0..251u8).cycle().take(200_000).collect();
        let serialized = serialize(&sample).expect("serialized");
        let sent = messages(PREFIX, WRITER_WITH_KEY, 8, &serialized).expect("messages");
        assert_eq!(sent.len(), 4, "200 008 bytes in runs of 64 512");
        assert!(sent.iter().all(|m| encoded(m).len() <= udp::MAX_DATAGRAM));
        let mut reassembly = Reassembly::default();
        let mut whole = None;
        for message in &sent {
            let bytes = encoded(message);
            let read = Message::decode(&bytes).expect("decode");
            assert_eq!(read, *message);
            for submessage in read.submessages {
                assert_matches!(whole, None, "not before the last");
                whole = reassembly
                    .take(submessage)
                    .expect("fragment")
                    .map(Cow::into_owned);
            }
        }
        assert_eq!(whole.as_deref(), Some(serialized.as_slice()));
        assert_eq!(deserialize(&serialized).expect("deserialize"), sample);
        assert_matches!(
            sent[1].submessages[1],
            Submessage::DataFrag {
                starting: 64,
                count: 63,
                ..
            }
        );
    }

    /// Fragment `starting` of sample 4, ten bytes in fragments of four.
    fn fragment(starting: u32, payload: &[u8]) -> Submessage<'_> {
        Submessage::DataFrag {
            writer_id: WRITER_WITH_KEY,
            sequence: 4,
            starting,
            count: 1,
            size: 4,
            sample_size: 10,
            payload,
        }
    }

    #[test]
    fn a_sample_is_whole_only_when_each_fragment_arrived() {
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.take(fragment(1, b"abcd")).expect("first"), None);
        for _ in 0..2 {
            assert_eq!(
                reassembly.take(fragment(1, b"abcd")).expect("again"),
                None,
                "a fragment that arrives again is no new one"
            );
        }
        assert_eq!(
            reassembly
                .take(fragment(3, b"ij\0\0"))
                .expect("the last, padded"),
            None
        );
        let whole = reassembly.take(fragment(2, b"efgh")).expect("the middle");
        assert_eq!(whole.as_deref(), Some(&b"abcdefghij"[..]));

        let zero = Reassembly::default()
            .take(fragment(0, b"abcd"))
            .expect_err("fragment 0");
        assert!(zero.message.contains("numbered 0"), "{}", zero.message);
        let mut reassembly = Reassembly::default();
        assert_eq!(reassembly.take(fragment(1, b"abcd")).expect("first"), None);
        let resized = Submessage::DataFrag {
            writer_id: WRITER_WITH_KEY,
            sequence: 4,
            starting: 2,
            count: 1,
            size: 5,
            sample_size: 10,
            payload: b"fghij",
        };
        assert_matches!(reassembly.take(resized), Err(_), "another fragment size");
        assert_matches!(
            reassembly.take(fragment(2, b"ef")),
            Err(_),
            "shorter than its fragment"
        );
        assert_matches!(
            reassembly.take(fragment(4, b"klmn")),
            Err(_),
            "past the end"
        );
        let unsized_fragment = Submessage::DataFrag {
            writer_id: WRITER_WITH_KEY,
            sequence: 5,
            starting: 1,
            count: 1,
            size: 0,
            sample_size: 10,
            payload: b"abcd",
        };
        assert_matches!(reassembly.take(unsized_fragment), Err(_), "size 0");
    }

    #[test]
    fn what_is_not_a_message_is_refused_and_the_unknown_is_skipped() {
        let serialized = serialize(b"x").expect("serialized");
        let sent = messages(PREFIX, WRITER_WITH_KEY, 1, &serialized).expect("messages");
        let bytes = encoded(&sent[0]);
        assert_matches!(Message::decode(&bytes[..19]), Err(_), "cut off");
        assert_matches!(Message::decode(&bytes[..30]), Err(_), "inside a submessage");
        let mut bad = bytes.clone();
        bad[4] = 1;
        assert_matches!(Message::decode(&bad), Err(_), "RTPS 1");
        let mut bad = bytes.clone();
        bad[21] = 0x00;
        assert_matches!(Message::decode(&bad), Err(_), "big-endian");
        let mut heartbeat = bytes[..20].to_vec();
        heartbeat.extend_from_slice(&[0x07, 0x01, 4, 0, 0, 0, 0, 0]);
        let read = Message::decode(&heartbeat).expect("skipped");
        assert_eq!(read.submessages, [] as [Submessage<'_>; 0]);
        assert_matches!(
            deserialize(&[0, 1, 0, 0, 9, 0, 0, 0, 1]),
            Err(_),
            "length past"
        );
        assert_matches!(
            deserialize(&[0, 0, 0, 0, 0, 0, 0, 0]),
            Err(_),
            "big-endian CDR"
        );
        let stray = Submessage::DataFrag {
            writer_id: WRITER_WITH_KEY,
            sequence: 2,
            starting: 9,
            count: 1,
            size: 1024,
            sample_size: 100,
            payload: &[0; 10],
        };
        assert_matches!(Reassembly::default().take(stray), Err(_), "past the size");
        let claimed = Submessage::DataFrag {
            writer_id: WRITER_WITH_KEY,
            sequence: 3,
            starting: 1,
            count: 1,
            size: 1024,
            sample_size: u32::MAX,
            payload: &[0; 10],
        };
        let refused = Reassembly::default()
            .take(claimed)
            .expect_err("four gigabytes");
        assert!(refused.message.contains("over the"), "{}", refused.message);
    }
}
