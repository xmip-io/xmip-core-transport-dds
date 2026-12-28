#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads RTPS a Party sent: a length or offset that does not fit is refused, never \
                  a panic; the tests index bytes they wrote themselves"
    )
)]

//! Streams that arrive over DDS. One sample is one Stream: a `DATA`
//! submessage where it fits a datagram, else a run of `DATA_FRAG`
//! submessages put back together by sequence number at the reader.
//!
//! DDS is the data bus of the vehicle, the robot and the control room:
//! writers publish samples to topics, readers take them, and RTPS is the
//! wire beneath — messages of submessages over UDP, unicast to a locator or
//! multicast for discovery. What is here is the RTPS message, a sample as
//! a CDR octet sequence, the fragmentation, and the reader's reassembly. A
//! Send Location is a writer addressing a reader's unicast locator; a
//! Receive Location is a reader on one. Discovery is not here: the locator
//! is given, as a Location names it.
//!
//! The datagram is udp's ([`udp::MAX_DATAGRAM`] long), read into one buffer
//! for every datagram of a sample; the far end is in-process:
//! [`DdsTransport::receive`] is a reader on a UDP socket, and the loopback
//! pair is a writer and that reader on this machine. The origin URI names
//! the writer: `dds://127.0.0.1:49152/<guid>?sn=1`.
//!
//! **Acceptance is at-most-once here** ([`AT_MOST_ONCE`]): the writer is
//! best-effort RTPS — no HEARTBEAT, no ACKNACK — so nothing is said back to
//! it and it is never told how the receive cycle ended. Reliable RTPS,
//! whose ACKNACK could carry the verdict, is not here. Each sample arrives
//! whole, its fragments put back together first.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`], the read window and the socket's hold it takes unless
//! told otherwise among it. The code is behind the default feature, udp's
//! datagram with it.

#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod rtps;

#[cfg(feature = "default")]
use std::net::UdpSocket;
#[cfg(feature = "default")]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
use codec::hex;
#[cfg(feature = "default")]
use declaration::{BUFFER, TIMEOUT};
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use rtps::{Message, Reassembly, Submessage};
#[cfg(feature = "default")]
use transport::bound::{Bound, Reading};
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Taken, Transport};
#[cfg(feature = "default")]
use transport::{ArrivalIdentity, kept::Kept, sender::Sender, socket};
#[cfg(feature = "default")]
use xcore::{
    lock::Locked,
    settings::{Read, Settings},
};

/// Why a DDS sample cannot be acknowledged after the receive cycle.
#[cfg(feature = "default")]
pub const AT_MOST_ONCE: &str = "the writer here is best-effort RTPS: it sends no HEARTBEAT and \
                                waits for no ACKNACK, so it is never told how the receive cycle \
                                ended";

/// A writer at one locator, or a reader on one.
#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct DdsTransport {
    bind: String,
    locator: String,
    guid_prefix: [u8; 12],
    /// The sequence number the next sample is written under, shared by the
    /// transport's clones.
    sequence: Arc<AtomicI64>,
    timeout: Duration,
    buffer: usize,
    /// The socket every datagram a write sends leaves from, bound once and
    /// shared by the transport's clones.
    sender: Sender,
    /// The reader's socket its open binds, and every receive reads.
    receiving: Kept<UdpSocket>,
    /// The samples whose fragments are arriving on it, kept between receives.
    arriving: Arc<Mutex<Reassembly>>,
}

#[cfg(feature = "default")]
impl DdsTransport {
    /// Bound at `bind`, writing to the reader at `locator`, with a GUID
    /// prefix drawn from the process and the bind address.
    #[must_use]
    pub fn new(bind: impl Into<String>, locator: impl Into<String>) -> Self {
        let bind = bind.into();
        let mut guid_prefix = [0u8; 12];
        let (process, mixed) = guid_prefix.split_at_mut(4);
        process.copy_from_slice(&std::process::id().to_le_bytes());
        for run in bind.as_bytes().chunks(mixed.len()) {
            for (slot, byte) in mixed.iter_mut().zip(run) {
                *slot ^= byte;
            }
        }
        Self {
            bind,
            locator: locator.into(),
            guid_prefix,
            sequence: Arc::new(AtomicI64::new(1)),
            timeout: TIMEOUT,
            buffer: BUFFER as usize,
            sender: Sender::new(),
            receiving: Kept::new(),
            arriving: Arc::default(),
        }
    }

    /// Hold `bytes` of datagrams in the reader's socket.
    #[must_use]
    pub const fn holding(mut self, bytes: usize) -> Self {
        self.buffer = bytes;
        self
    }

    /// Bind the reader's socket, holding the bytes a sample's fragments
    /// take, and report the locator actually assigned.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(UdpSocket, String)> {
        let (socket, locator) = socket::bind_udp(&self.bind, Some(self.timeout))?;
        socket::hold(&socket, self.buffer)?;
        Ok((socket, locator))
    }

    /// Write `bytes` as one sample to the reader at `locator`, each datagram
    /// built in the one buffer and sent from the one socket the transport
    /// keeps. Until 2026-12-09 every write bound a socket of its own.
    ///
    /// # Errors
    /// Where a sample is over what RTPS frames, or a datagram could not be
    /// sent.
    pub fn write(&self, locator: &str, bytes: &[u8]) -> Result<()> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let serialized = rtps::serialize(bytes)?;
        let mut datagram = Vec::new();
        for message in rtps::messages(
            self.guid_prefix,
            rtps::WRITER_WITH_KEY,
            sequence,
            &serialized,
        )? {
            datagram.clear();
            message.encode(&mut datagram)?;
            self.sender.send_to(&datagram, locator)?;
        }
        Ok(())
    }

    /// Take one sample on an already-bound socket, whole, or `None` when
    /// nothing arrived in time, each writer's fragments kept in `arriving`
    /// until its sample is whole. Acceptance is at-most-once
    /// ([`AT_MOST_ONCE`]).
    ///
    /// # Errors
    /// Where a datagram could not be read, a message does not read, or the
    /// fragments stopped coming.
    pub fn read_one(socket: &UdpSocket, arriving: &mut Reassembly) -> Result<Option<Arrived>> {
        // One buffer for every datagram of the sample, on the heap: 64 KiB
        // is over what a stack array is let take.
        let mut buffer = vec![0u8; udp::MAX_DATAGRAM];
        loop {
            // A window gone quiet part way through a sample is a fragment
            // lost, never one late: the writer sends them back to back and
            // repairs nothing, and the socket holds them all (`bind`).
            let (datagram, peer) = match socket::receive_datagram(socket, &mut buffer) {
                Ok(received) => received,
                Err(error) if error.retryable && !arriving.let_go() => return Ok(None),
                Err(error) => return Err(error.at("the fragments stopped coming")),
            };
            let message = Message::decode(datagram)?;
            for submessage in message.submessages {
                // A timestamp completes nothing.
                let (writer_id, sequence) = match submessage {
                    Submessage::Data {
                        writer_id,
                        sequence,
                        ..
                    }
                    | Submessage::DataFrag {
                        writer_id,
                        sequence,
                        ..
                    } => (writer_id, sequence),
                    Submessage::InfoTimestamp { .. } => continue,
                };
                if let Some(serialized) = arriving.take(message.guid_prefix, submessage)? {
                    let origin = format!(
                        "dds://{peer}/{}{}?sn={sequence}",
                        hex::encode(&message.guid_prefix),
                        hex::encode(&writer_id)
                    );
                    // The one copy: the sample leaves the datagram, or the
                    // fragments' buffer, as the Stream's bytes.
                    let sample = rtps::deserialize(&serialized)?.to_vec();
                    return Ok(Some(
                        Arrived::whole(origin, sample, Acknowledgement::at_most_once(AT_MOST_ONCE))
                            .observing_peer(peer),
                    ));
                }
            }
        }
    }
}

#[cfg(feature = "default")]
impl Transport for DdsTransport {
    fn name(&self) -> &'static str {
        "dds"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Unordered("each datagram is its own")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("a read of the socket waits for a sample until the timeout")
    }

    /// RTPS samples arrive as UDP datagrams.
    fn listens_over(&self) -> transport::Carrier {
        transport::Carrier::Udp
    }

    /// No writer writing is not an error: an empty vector. Read from the
    /// socket its open bound and kept, so a sample written between
    /// two receives waits in its buffer. Acceptance is at-most-once here:
    /// the writer is best-effort ([`AT_MOST_ONCE`]).
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let socket = self.receiving.listener()?;
        let taken = Self::read_one(socket, &mut self.arriving.locked())?;
        Ok(taken.into_iter().collect())
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one RTPS DATA submessage carries the whole sample")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole(
            "a sample is put together from its fragments before it is handed over",
        )
    }

    /// `target` may name the reader's locator, `dds://host:7411`, overriding
    /// the transport's.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        match Target::under(Self::SCHEMES, target).map(|named| (named.authority(), named.path())) {
            Some((locator, _)) if !locator.is_empty() => self.write(locator, bytes),
            _ => self.write(&self.locator, bytes),
        }
    }
}

#[cfg(feature = "default")]
impl Configured for DdsTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        // A reader writes nowhere: it has no locator to write to.
        Ok(
            Self::new(address, settings.optional_text("locator").unwrap_or("")).holding(
                settings
                    .optional_integer("buffer")
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .unwrap_or(BUFFER as usize),
            ),
        )
    }

    /// The socket every receive takes from, bound where a Receive Location
    /// reads its topic's samples.
    fn listening(&self) -> Result<Option<&str>> {
        self.receiving.listening(|| self.bind())
    }
}

#[cfg(feature = "default")]
impl DdsTransport {
    /// Both ends on this machine: an ephemeral local port each, the
    /// loopback timeout on the reader.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "127.0.0.1:0").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Reading for DdsTransport {
    /// A reader bound at its locator, waiting for its one sample.
    fn take_one(self, socket: &UdpSocket) -> Result<Taken> {
        Self::read_one(socket, &mut Reassembly::default())?
            .ok_or_else(|| protocol_error("no sample arrived"))?
            .taken()
    }
}

#[cfg(feature = "default")]
impl Loopback for DdsTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::PEER
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Bound::new(self.clone(), self.bind()?)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::new("127.0.0.1:0", address)
            .timing_out_after(self.timeout)
            .send("", payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use transport::payload::{edge_payloads, patterned};
    use udp::UdpTransport;
    use xcore::settings::{Applies, given};

    #[test]
    fn every_receive_reads_the_socket_the_first_bound() {
        let receiver = DdsTransport::loopback();
        receiver.receiving.bound(|| receiver.bind()).expect("bound");
        let address = receiver.receiving.address().expect("address");
        let writer = DdsTransport::loopback();
        transport::kept::held_across_receives(&receiver, address, 5, move |at, payload| {
            writer.write(at, payload)
        });
    }

    #[test]
    fn dds_declares_its_settings_and_reads_through_them() {
        DdsTransport::SETTINGS.assert_sound();
        let settings = [given("locator", "10.0.0.7:7411")];
        let writer = DdsTransport::open("0.0.0.0:0", Applies::Send, &settings).expect("writer");
        assert_eq!(writer.locator, "10.0.0.7:7411");
        assert_eq!(writer.timeout, TIMEOUT);
        let settings = [given("timeout", "1s")];
        let reader =
            DdsTransport::open("0.0.0.0:7411", Applies::Receive, &settings).expect("reader");
        assert_eq!(reader.timeout, Duration::from_secs(1));
        assert_eq!(reader.buffer, BUFFER as usize);
        assert_eq!(
            reader.listens_over(),
            transport::Carrier::Udp,
            "RTPS over UDP"
        );
        let Err(refused) = DdsTransport::open("0.0.0.0:0", Applies::Send, &[]) else {
            panic!("locator is required on a Send Location");
        };
        assert!(
            refused.message.contains("\"locator\""),
            "{}",
            refused.message
        );
    }

    /// The shapes a protocol breaks on, as the System Tests list them.
    fn payloads() -> Vec<(&'static str, Vec<u8>)> {
        let mut payloads = edge_payloads();
        payloads.extend([
            ("udp maximum", patterned(65_507)),
            ("sixteen bits plus one", patterned(65_537)),
            ("a mebibyte", patterned(1 << 20)),
        ]);
        payloads
    }

    #[test]
    fn a_loopback_round_writes_a_sample_the_reader_takes() {
        let loopback = DdsTransport::loopback();
        let arrived = loopback.round(b"{\"speed\": 12.5}").expect("round");
        assert_eq!(arrived.bytes, b"{\"speed\": 12.5}");
        assert!(
            arrived.origin_uri.starts_with("dds://127.0.0.1:"),
            "{}",
            arrived.origin_uri
        );
        assert!(
            arrived.origin_uri.ends_with("00000102?sn=1"),
            "{}",
            arrived.origin_uri
        );
        let second = loopback.round(b"again").expect("round");
        assert!(
            second.origin_uri.ends_with("?sn=1"),
            "a fresh writer each round"
        );
        assert_matches!(loopback.ceiling(), None);
        assert_matches!(loopback.refuses(b"anything"), None);
        assert_eq!(loopback.name(), "dds");
        assert!(loopback.directions().receives() && loopback.directions().sends());
        // A claim is a trait object without Debug, so its absence is asked.
        assert!(loopback.claims().is_none());
    }

    #[test]
    fn the_loopback_returns_the_edges_whole() {
        let loopback = DdsTransport::loopback();
        for (name, bytes) in payloads() {
            let arrived = loopback
                .round(&bytes)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(arrived.bytes, bytes, "{name}");
        }
    }

    #[test]
    fn a_writer_counts_its_samples_and_a_target_names_the_locator() {
        let reader = DdsTransport::loopback();
        let (socket, locator) = reader.bind().expect("binding");
        let writer = DdsTransport::loopback();
        let target = format!("dds://{locator}");
        let writing = std::thread::spawn(move || {
            writer
                .send(&target, b"one")
                .and_then(|()| writer.send(&target, b"two"))
        });
        let first = DdsTransport::read_one(&socket, &mut Reassembly::default())
            .expect("reading")
            .expect("one");
        assert!(!first.defers(), "a best-effort sample is at-most-once");
        let first = first.taken().expect("taken");
        let second = DdsTransport::read_one(&socket, &mut Reassembly::default())
            .expect("reading")
            .expect("two");
        let second = second.taken().expect("taken");
        writing.join().expect("thread").expect("writing");
        assert_eq!(first.bytes, b"one");
        assert_eq!(second.bytes, b"two");
        assert!(first.origin_uri.ends_with("?sn=1") && second.origin_uri.ends_with("?sn=2"));
        // Nobody writing is proved by a read that does not wait: the socket
        // a receive keeps, non-blocking, says at once that nothing is there.
        reader
            .receiving
            .bound(|| reader.bind())
            .expect("bound")
            .set_nonblocking(true)
            .expect("non-blocking");
        assert!(
            reader.receive().expect("nobody").is_empty(),
            "nobody is not an error"
        );
    }

    #[test]
    fn a_datagram_that_is_not_rtps_is_refused_by_the_reader() {
        let reader = DdsTransport::loopback();
        let (socket, locator) = reader.bind().expect("binding");
        UdpTransport::new("127.0.0.1:0")
            .send(&locator, b"not rtps at all")
            .expect("sending");
        assert_matches!(
            DdsTransport::read_one(&socket, &mut Reassembly::default()),
            Err(_)
        );
    }
}
