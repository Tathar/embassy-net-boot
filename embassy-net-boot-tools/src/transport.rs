//! PC-side UDP transport, based on `std::net::UdpSocket` (synchronous, with
//! read timeouts). Frame serialization/deserialization is delegated to the
//! `protocol` module of the `embassy-net-boot` crate (single binary reference of
//! the protocol, compiled without features on the PC side).

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use embassy_net_boot::protocol::{Header, Packet, PacketType, RX_BUF};

use crate::error::ClientError;

/// Unwrap a packet construction, mapping a refused payload (beyond
/// `MAX_PAYLOAD`, see [`Packet::new`]) to [`ClientError::InvalidConfig`].
///
/// All payloads built by this crate are statically bounded by the protocol
/// maximum; this only fires on invalid configuration (e.g. a chunk size or
/// device identifier beyond `MAX_PAYLOAD`), never on run-time data.
pub fn packet_or_config_error(pkt: Option<Packet<'_>>) -> Result<Packet<'_>, ClientError> {
    pkt.ok_or_else(|| ClientError::InvalidConfig("payload exceeds MAX_PAYLOAD".into()))
}

/// Received packet, owned (payload copied into a `Vec`).
#[derive(Debug, Clone)]
pub struct OwnedPacket {
    /// Deserialized header.
    pub header: Header,
    /// Copied payload.
    pub payload: Vec<u8>,
}

impl OwnedPacket {
    /// Packet type.
    pub fn ptype(&self) -> PacketType {
        self.header.ptype
    }

    /// Borrowed view, compatible with the `embassy_net_boot::protocol::Packet` API.
    pub fn as_packet(&self) -> Packet<'_> {
        Packet {
            header: self.header,
            payload: &self.payload,
        }
    }

    /// Deserialize from the wire (verifies magic, version, length, and CRC).
    ///
    /// # Return
    /// - `Some(OwnedPacket)` if the frame is valid.
    /// - `None` if the frame is malformed or the CRC is invalid.
    pub fn from_wire(buf: &[u8]) -> Option<Self> {
        Packet::read_from(buf).map(|p| Self {
            header: p.header,
            payload: p.payload.to_vec(),
        })
    }
}

/// `true` if the I/O error corresponds to an expired read timeout (or an
/// ICMP "port unreachable" on a connected socket, treated as a timeout).
fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
    )
}

/// Synchronous UDP transport: a locally bound socket, connected to the target.
///
/// The source port chosen at bind is the one the board will use as the
/// destination for the entire session (logs + OTA): the same `UdpTransport`
/// must therefore be kept for the whole session.
pub struct UdpTransport {
    /// std UDP socket.
    socket: UdpSocket,
}

impl UdpTransport {
    /// Bind the socket to `local` (e.g. `"0.0.0.0:0"` for an ephemeral port).
    ///
    /// # Errors
    /// - Bind I/O error.
    pub fn bind(local: &str) -> io::Result<Self> {
        UdpSocket::bind(local).map(|socket| Self { socket })
    }

    /// Connect the socket to `target`: only datagrams from this source will
    /// be received (kernel-side filter, like the board's "single connection"
    /// rule).
    ///
    /// # Errors
    /// - Connect I/O error.
    pub fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.socket.connect(target)
    }

    /// Local address of the socket (IP + source port seen by the board).
    ///
    /// # Errors
    /// - I/O error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Address of the connected target.
    ///
    /// # Errors
    /// - I/O error if the socket is not connected.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// Serialize and send a packet. Returns the number of bytes emitted.
    ///
    /// # Errors
    /// - `InvalidInput` if the packet exceeds `RX_BUF` (cannot happen: the
    ///   payload is bounded to `MAX_PAYLOAD` by `Packet::new`).
    /// - Send I/O error.
    pub fn send_packet(&self, pkt: &Packet<'_>) -> io::Result<usize> {
        let mut buf = [0u8; RX_BUF];
        let n = pkt.wire_size();
        let slice = buf
            .get_mut(..n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        pkt.write_to(slice)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "serialization failed"))?;
        self.send_raw(&buf[..n])
    }

    /// Send already-serialized raw bytes. Returns the number of bytes emitted.
    ///
    /// # Errors
    /// - Send I/O error.
    pub fn send_raw(&self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send(bytes)
    }

    /// Receive a valid packet for at most `timeout`. Invalid frames (magic,
    /// version, length, or CRC) are ignored, as the protocol provides
    /// (rejected packet without response).
    ///
    /// # Return
    /// - `Ok(Some(pkt))`: valid packet received.
    /// - `Ok(None)`: timeout expired without a valid packet.
    ///
    /// # Errors
    /// - I/O error other than timeout.
    pub fn recv_packet(&self, timeout: Duration) -> io::Result<Option<OwnedPacket>> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; RX_BUF];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            self.socket.set_read_timeout(Some(deadline - now))?;
            match self.socket.recv_from(&mut buf) {
                Ok((n, _src)) => {
                    let s: &[u8] = &buf;
                    if let Some(pkt) = s.get(..n).and_then(Packet::read_from) {
                        return Ok(Some(OwnedPacket {
                            header: pkt.header,
                            payload: pkt.payload.to_vec(),
                        }));
                    }
                    // Invalid frame (CRC, magic...): ignore and keep waiting
                    // until the global deadline.
                }
                Err(e) if is_timeout(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    /// Receive a raw frame into caller-provided `buf`, for at most `timeout`.
    /// Returns the deserialized packet (borrowing `buf`) and the sender.
    ///
    /// # Return
    /// - `Ok(Some((pkt, src)))`: valid frame.
    /// - `Ok(None)`: timeout expired, or invalid frame (CRC/magic) rejected.
    ///
    /// # Errors
    /// - I/O error other than timeout.
    pub fn recv_into<'a>(
        &self,
        timeout: Duration,
        buf: &'a mut [u8],
    ) -> io::Result<Option<(Packet<'a>, SocketAddr)>> {
        self.socket.set_read_timeout(Some(timeout))?;
        match self.socket.recv_from(buf) {
            Ok((n, src)) => {
                let s: &'a [u8] = &*buf;
                Ok(s.get(..n).and_then(Packet::read_from).map(|p| (p, src)))
            }
            Err(e) if is_timeout(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// Two transports on loopback, connected to each other.
    fn pair() -> (UdpTransport, UdpTransport) {
        let a = UdpTransport::bind("127.0.0.1:0").expect("bind a");
        let b = UdpTransport::bind("127.0.0.1:0").expect("bind b");
        let a_addr = a.local_addr().expect("addr a");
        let b_addr = b.local_addr().expect("addr b");
        a.connect(b_addr).expect("connect a");
        b.connect(a_addr).expect("connect b");
        (a, b)
    }

    #[test]
    fn send_recv_roundtrip() {
        let (a, b) = pair();
        let pkt = Packet::new(PacketType::Data, 42, b"hello").expect("payload within MAX_PAYLOAD");
        let n = a.send_packet(&pkt).expect("send");
        assert_eq!(n, pkt.wire_size());
        let got = b.recv_packet(Duration::from_secs(1)).expect("recv");
        let got = got.expect("packet received");
        assert_eq!(got.header.ptype, PacketType::Data);
        assert_eq!(got.header.seq, 42);
        assert_eq!(got.payload, b"hello");
        assert_eq!(got.as_packet(), pkt);
    }

    #[test]
    fn recv_timeout_returns_none() {
        let (_a, b) = pair();
        let got = b.recv_packet(Duration::from_millis(50)).expect("recv");
        assert!(got.is_none());
    }

    #[test]
    fn corrupted_frame_ignored() {
        let (a, b) = pair();
        // Send a valid frame whose payload is corrupted after serialization.
        let pkt = Packet::new(PacketType::Data, 1, &[1, 2, 3, 4]).expect("payload within MAX_PAYLOAD");
        let mut buf = [0u8; RX_BUF];
        let n = pkt.wire_size();
        pkt.write_to(&mut buf[..n]).expect("write");
        buf[embassy_net_boot::protocol::HEADER_SIZE] ^= 0xFF; // invalid CRC
        a.send_raw(&buf[..n]).expect("send");
        let got = b.recv_packet(Duration::from_millis(100)).expect("recv");
        assert!(got.is_none(), "a frame with a bad CRC must be ignored");
    }

    #[test]
    fn recv_into_with_external_buffer() {
        let (a, b) = pair();
        let pkt = Packet::new(PacketType::Log, 7, b"abc").expect("payload within MAX_PAYLOAD");
        a.send_packet(&pkt).expect("send");
        let mut buf = [0u8; RX_BUF];
        let (got, _src) = b
            .recv_into(Duration::from_secs(1), &mut buf)
            .expect("recv")
            .expect("packet");
        assert_eq!(got.header.seq, 7);
        assert_eq!(got.payload, b"abc");
    }

    #[test]
    fn recv_into_buffer_too_small() {
        let (a, b) = pair();
        let pkt = Packet::new(PacketType::Data, 0, &[0u8; 100]).expect("payload within MAX_PAYLOAD");
        a.send_packet(&pkt).expect("send");
        let mut small = [0u8; 20];
        // The datagram (114 B) is truncated in `small`: read_from fails
        // (inconsistent len).
        let got = b
            .recv_into(Duration::from_secs(1), &mut small)
            .expect("recv");
        assert!(got.is_none());
    }

    #[test]
    fn source_filter_after_connect() {
        // After connect(), a packet from another sender is not received.
        let (a, b) = pair();
        let c = UdpTransport::bind("127.0.0.1:0").expect("bind c");
        let b_addr = b.local_addr().expect("addr b");
        c.connect(b_addr).expect("connect c"); // c sends to b, but b is connected to a
        let pkt = Packet::new(PacketType::Keepalive, 0, &[]).expect("payload within MAX_PAYLOAD");
        c.send_packet(&pkt).expect("send c");
        let got = b.recv_packet(Duration::from_millis(100)).expect("recv");
        assert!(got.is_none(), "packet from another sender filtered");
        // But a is accepted.
        a.send_packet(&pkt).expect("send a");
        let got = b.recv_packet(Duration::from_secs(1)).expect("recv");
        assert!(got.is_some());
    }

    #[test]
    fn send_in_thread_does_not_panic() {
        let (a, b) = pair();
        let handle = thread::spawn(move || {
            for i in 0..10u32 {
                let pkt = Packet::new(PacketType::Data, i, b"x").expect("payload within MAX_PAYLOAD");
                a.send_packet(&pkt).expect("send");
            }
        });
        handle.join().expect("join");
        for i in 0..10u32 {
            let got = b.recv_packet(Duration::from_secs(1)).expect("recv");
            assert_eq!(got.expect("pkt").header.seq, i);
        }
    }
}
