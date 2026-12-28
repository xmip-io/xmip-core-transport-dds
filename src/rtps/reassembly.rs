//! The reader's reassembly: samples put back together from their `DATA_FRAG`
//! fragments, each by its writer and sequence number, or taken whole from a
//! `DATA`.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroU16;

use net::MAX_BODY;
use net::ceiling;
use transport::error::{Result, fitting, protocol_error};

use super::Submessage;

/// A writer as its samples name it: its GUID prefix and its own id.
type Writer = ([u8; 12], [u8; 4]);

/// The most samples under way at once, each another writer's.
const MOST: usize = 64;

/// The samples being put back together from their fragments.
#[derive(Debug, Default)]
pub struct Reassembly {
    /// Those under way, one for each writer, the one longest without a
    /// fragment first.
    under_way: VecDeque<Fragmented>,
}

/// A sample whose fragments are arriving.
struct Fragmented {
    writer: Writer,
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
            .field("writer", &self.writer)
            .field("sequence", &self.sequence)
            .field("size", &self.size)
            .field("sample_size", &self.sample_size)
            .field("fragments", &self.arrived.len())
            .field("missing", &self.missing)
            .finish_non_exhaustive()
    }
}

impl Fragmented {
    /// Sample `sequence` of `writer`, of `sample_size` bytes in fragments of `size`.
    ///
    /// # Errors
    /// A sample size over `net::MAX_BODY`, allocated only under it.
    fn new(writer: Writer, sequence: i64, size: NonZeroU16, sample_size: u32) -> Result<Self> {
        let length: usize = fitting(
            sample_size,
            "a sample size over what this machine addresses",
        )?;
        ceiling::within(length, MAX_BODY, "Xmip reads in one sample")?;
        let fragments = length.div_ceil(usize::from(size.get()));
        Ok(Self {
            writer,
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
    /// One submessage of a message from `guid_prefix`; the serialized sample
    /// when this completes it, a view of the submessage's own bytes where it
    /// came whole. A timestamp completes nothing, and neither does a fragment
    /// of a sample older than the one its writer has under way.
    ///
    /// # Errors
    /// A fragment numbered 0 or of size 0, a sample size over
    /// `net::MAX_BODY` (allocated only under it), sizes other than the
    /// sample's, or a run past the sample's size or shorter than its
    /// fragments.
    pub fn take<'a>(
        &mut self,
        guid_prefix: [u8; 12],
        submessage: Submessage<'a>,
    ) -> Result<Option<Cow<'a, [u8]>>> {
        match submessage {
            Submessage::InfoTimestamp { .. } => Ok(None),
            Submessage::Data { payload, .. } => Ok(Some(Cow::Borrowed(payload))),
            Submessage::DataFrag {
                writer_id,
                sequence,
                starting,
                count,
                size,
                sample_size,
                payload,
            } => {
                let first = starting.checked_sub(1).ok_or_else(|| {
                    protocol_error("a fragment numbered 0, where RTPS numbers them from 1")
                })?;
                let size =
                    NonZeroU16::new(size).ok_or_else(|| protocol_error("a fragment size of 0"))?;
                let writer = (guid_prefix, writer_id);
                let at = self.under_way.iter().position(|one| one.writer == writer);
                let under_way = at.and_then(|at| self.under_way.get(at));
                if under_way.is_some_and(|one| one.sequence > sequence) {
                    return Ok(None);
                }
                let mut sample = if under_way.is_some_and(|one| one.sequence == sequence) {
                    at.and_then(|at| self.under_way.remove(at))
                } else {
                    None
                }
                .map_or_else(|| Fragmented::new(writer, sequence, size, sample_size), Ok)?;
                let placed = sample.place(first, count, size, sample_size, payload);
                if matches!(placed, Ok(true)) {
                    return Ok(Some(Cow::Owned(sample.bytes)));
                }
                self.keep(sample);
                placed.map(|_| None)
            }
        }
    }

    /// `sample` under way, in the place of what its writer had: a best-effort
    /// writer repairs nothing, so an older sample's fragments are lost. Where
    /// all together would be over what Xmip reads in one body, or more than
    /// [`MOST`], those longest without a fragment are let go.
    fn keep(&mut self, sample: Fragmented) {
        self.under_way.retain(|one| one.writer != sample.writer);
        self.under_way.push_back(sample);
        let mut held: usize = self.under_way.iter().map(|one| one.bytes.len()).sum();
        while held > MAX_BODY || self.under_way.len() > MOST {
            let Some(oldest) = self.under_way.pop_front() else {
                return;
            };
            held = held.saturating_sub(oldest.bytes.len());
        }
    }

    /// Let go of every sample under way; whether there was one.
    pub fn let_go(&mut self) -> bool {
        let some = !self.under_way.is_empty();
        self.under_way.clear();
        some
    }
}
