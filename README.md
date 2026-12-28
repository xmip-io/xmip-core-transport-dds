# xmip-core-transport-dds

The Data Distribution Service (DDS) over its wire protocol, Real-Time Publish-Subscribe (RTPS), on the User Datagram Protocol (UDP): one sample is one Stream, a `DATA` submessage where it fits a datagram, else a run of `DATA_FRAG` submessages put back together by sequence number. A Receive Location is a reader at a unicast locator, its address the socket it binds; a Send Location is a writer sending a sample to the reader's locator its `locator` setting names, or a target's, `dds://host:7411`. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

What is here is the RTPS message, a sample as a Common Data Representation (CDR) octet sequence, the fragmentation and the reader's reassembly. The datagram is the udp technology's, and the peer a datagram came from is read by `udp::peer_of`. The origin URI names the writer, `dds://127.0.0.1:49152/<guid>?sn=1`.

A Receive Location's open binds its socket and keeps it (`transport::kept::Kept`). That socket holds `buffer` bytes of datagrams, 4 MiB by default (`transport::socket::hold`): a sample's fragments arrive back to back and best-effort RTPS repairs none, so a fragment the socket cannot hold loses the sample. Linux caps the buffer at `net.core.rmem_max`.

## Acknowledgement

Acceptance is at most once (`AT_MOST_ONCE`). The writer is best-effort RTPS: it sends no HEARTBEAT and waits for no ACKNACK, so nothing is said back to it and it is never told how the receive cycle ended; a crash before the Stream is durable loses the sample. Each sample arrives whole, its fragments put back together first, each writer's apart by its GUID and sequence number.

## Security

- **The wire.** In the clear, both ways: UDP datagrams.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** DDS Security, the Object Management Group's authentication, access control and cryptography plugins for RTPS (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `dds`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The default read window and socket hold, `declaration::TIMEOUT` and `BUFFER`, are declared there, and the code takes them from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `locator` | send | required | the reader's locator, host and port, written to by default |
| `timeout` | receive | 5 s | a reader's wait for a sample or a further fragment |
| `buffer` | receive | 4194304 | the reader's socket buffer in bytes, 64 KiB to 1 GiB |

## Not built yet

- Discovery: a Location names the locator.
- Reliable RTPS, whose ACKNACK could carry the verdict.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
