//! The reader's reassembly: a sample put back together from its `DATA_FRAG`
//! fragments by sequence number, or taken whole from a `DATA`.

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU16;

use net::MAX_BODY;
use net::ceiling;
use transport::error::{Result, fitting, protocol_error};

use super::Submessage;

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
        let length: usize = fitting(
            sample_size,
            "a sample size over what this machine addresses",
        )?;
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
