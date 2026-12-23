//! Mock board shared between integration tests (loopback + CLI): implements
//! the `embassy-net-boot` protocol on the server side with `std::net`.

// Some items are only used by a subset of tests.
#![allow(dead_code)]

use std::net::{SocketAddr, UdpSocket};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fw_flash_lib::crc32::crc32_ieee;
use fw_flash_lib::protocol::{next_seq, Packet, PacketType, RX_BUF, BOOT_PENDING_MARKER};
use fw_flash_lib::protocol::{decode_candidate, firmware_content_len};

/// Configurable behavior of the mock board.
#[derive(Default)]
pub struct MockConfig {
    /// Simulated ACTIVE partition; `None` accepts any candidate. If provided,
    /// comparison truncates trailing `0xFF` like on the board.
    pub active_firmware: Option<Vec<u8>>,
    /// Number of first `Data` packets lost (no response).
    pub drop_first_data: u32,
    /// Seq whose `Ok` is "lost" (chunk accepted but not acknowledged).
    pub drop_ack_for: Option<u32>,
    /// Number of first NACKs lost (no response), including the responses to
    /// the PC's empty-payload probes.
    pub drop_first_nacks: u32,
    /// If true, the `Fin` is rejected (Error code 4 = BadCrc).
    pub reject_fin: bool,
    /// If true, the `Fin` is processed but its ACK is lost.
    pub drop_fin_ack: bool,
    /// Number of `Log` packets sent when opening the log session.
    pub logs_on_open: u32,
    /// Number of `Log` packets sent just after the OTA handshake.
    pub logs_during_ota: u32,
    /// If true, the logs are sent *before* the handshake `Ack` (models UDP
    /// reordering: a `Log` can overtake the `Ack` on the network).
    pub logs_before_ack: bool,
    /// If true, the mock remains available after `Fin` until the `Validate`
    /// packet.
    pub wait_for_validate: bool,
    /// If true, the post-Fin OTA ACK announces a pending swap.
    pub boot_pending_after_fin: bool,
    /// Duration during which the mock ignores the post-swap handshake.
    pub reboot_delay: Duration,
    /// Simulated verification delay before acknowledging the `Fin` packet.
    pub fin_delay: Duration,
    /// If true, the mock emits OTA `Received`/`Verifying` statuses before the
    /// final `Ok` and waits for their acknowledgement by the PC.
    pub send_statuses: bool,
    /// Simulate an invalid ACTIVE range: non-fatal Error 14 then Ack.
    pub invalid_active_range: bool,
    /// Emit the Error 14 warning after the Ack instead of before.
    pub warning_after_ack: bool,
    /// Lose the Error 14 warning while continuing the flash.
    pub drop_warning: bool,
    /// Keep the mock available after SameFirmware to serve SessionLogs.
    pub wait_for_logs_after_same_firmware: bool,
    /// If true, the mock's boot validation window is open: `Validate` is
    /// acknowledged and the post-Fin OTA ACK announces the pending swap until
    /// a `Validate` is received (like the real firmware). With false (default),
    /// the mock is an ordinary image: it refuses `Validate` with silence.
    pub validate_window_open: bool,
    /// If true, the first `Validate` ACK is lost (the board validated but the
    /// PC saw nothing): models the lost-ACK scenario.
    pub drop_first_validate_ack: bool,
    /// Reject the `Data` packet carrying this seq with the given error code
    /// (error-code form: `header.seq` = 0, like the real firmware). Models a
    /// persistent processing error (e.g. flash write failure): the chunk is
    /// never accepted, whatever the retransmission.
    pub fail_data: Option<(u32, u32)>,
    /// If true, the mock keeps serving after a `Validate`: retransmitted
    /// `Validate` frames are still acknowledged while the window is open.
    pub stay_after_validate: bool,
}

/// Result returned by the mock board at the end of its thread.
pub struct MockOutcome {
    /// `true` if the candidate handshake was refused as identical image.
    pub same_firmware: bool,
    /// Bytes received via `Data` packets (reconstructed firmware).
    pub received: Vec<u8>,
    /// `true` if a valid `Fin` was acknowledged.
    pub fin_ok: bool,
    /// `true` if a `Validate` frame was received.
    pub validated: bool,
    /// Seq of packets acknowledged by `Ok`.
    pub acked: Vec<u32>,
    /// OTA status codes acknowledged by the PC (payload of received `Ack`s).
    pub status_acks: Vec<u8>,
    /// `true` if the invalid range warning was emitted.
    pub warning_sent: bool,
    /// `true` if a log session was opened.
    pub logs_opened: bool,
}

/// Mock board (thread + UDP socket on loopback).
pub struct MockCard {
    /// Address to connect the client to.
    pub addr: SocketAddr,
    /// Handle of the board thread.
    handle: JoinHandle<MockOutcome>,
}

impl MockCard {
    /// Consume the handle and return the board result.
    pub fn join(self) -> MockOutcome {
        self.handle.join().expect("join mock")
    }
}

/// Send a serialized packet to `from`.
fn send_pkt(socket: &UdpSocket, pkt: &Packet<'_>, from: SocketAddr) {
    let mut buf = [0u8; RX_BUF];
    let n = pkt.wire_size();
    if pkt.write_to(&mut buf[..n]).is_some() {
        let _ = socket.send_to(&buf[..n], from);
    }
}

/// Send `count` log packets with payloads `{prefix}{i}` (seq = i).
fn send_logs(socket: &UdpSocket, from: SocketAddr, count: u32, prefix: &str) {
    for i in 0..count {
        let payload = format!("{prefix}{i}");
        let log = Packet::new(PacketType::Log, i, payload.as_bytes());
        send_pkt(socket, &log, from);
    }
}

/// Compare a candidate payload to the simulated ACTIVE partition.
///
/// # Parameters
/// - `active`: active partition, including trailing `0xFF` padding.
/// - `payload`: useful length and CRC received in `SessionOta`.
///
/// # Return
/// `Some(true)` if both useful fingerprints match, `Some(false)` if they
/// differ, or `None` if the payload/size is invalid.
fn candidate_matches(active: &[u8], payload: &[u8]) -> Option<bool> {
    let (len, crc) = decode_candidate(payload)?;
    let len = usize::try_from(len).ok()?;
    if len == 0 {
        return None;
    }
    let active_len = firmware_content_len(active);
    // Useful length is part of identity: a prefix is not enough.
    if active_len != len {
        return Some(false);
    }
    Some(crc32_ieee(active.get(..active_len)?) == crc)
}

/// Start a mock board on `127.0.0.1:0`.
pub fn spawn_mock(cfg: MockConfig) -> MockCard {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mock");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("set_read_timeout");
    let addr = socket.local_addr().expect("local_addr mock");
    let handle = thread::spawn(move || {
        let mut ota_open = false;
        let mut expected: u32 = 0;
        let mut received: Vec<u8> = Vec::new();
        let mut dropped: u32 = 0;
        let mut nacks_dropped: u32 = 0;
        let mut fin_ok = false;
        let mut fin_at = None;
        let mut validated = false;
        let mut validate_acks: u32 = 0;
        let mut same_firmware = false;
        let mut acked: Vec<u32> = Vec::new();
        let mut status_acks: Vec<u8> = Vec::new();
        let mut warning_sent = false;
        let mut logs_opened = false;
        // Exit: Fin acknowledged, or 1.5 s of inactivity after serving a session.
        let mut last_activity = Instant::now();
        let mut served = false;
        loop {
            if (validated && !cfg.stay_after_validate)
                || (same_firmware && (!cfg.wait_for_logs_after_same_firmware || logs_opened))
                || (fin_ok && !cfg.wait_for_validate)
            {
                break;
            }
            let idle_limit = if fin_ok && cfg.wait_for_validate {
                cfg.reboot_delay + Duration::from_secs(3)
            } else {
                Duration::from_millis(1500)
            };
            if served && last_activity.elapsed() > idle_limit {
                break;
            }
            let mut buf = [0u8; RX_BUF];
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            last_activity = Instant::now();
            let Some(pkt) = Packet::read_from(&buf[..n]) else {
                continue; // invalid frame: ignored without response (like the real board)
            };
            served = true;
            match pkt.header.ptype {
                PacketType::SessionOta => {
                    if cfg.invalid_active_range && !pkt.payload.is_empty() {
                        if !cfg.warning_after_ack && !cfg.drop_warning {
                            let code = 14u32.to_le_bytes();
                            let error = Packet::new(PacketType::Error, 0, &code);
                            send_pkt(&socket, &error, from);
                            warning_sent = true;
                        }
                    } else if let Some(active) = cfg.active_firmware.as_deref()
                        && !pkt.payload.is_empty()
                    {
                        match candidate_matches(active, pkt.payload) {
                            Some(true) => {
                                let code = 13u32.to_le_bytes();
                                let error = Packet::new(PacketType::Error, 0, &code);
                                send_pkt(&socket, &error, from);
                                same_firmware = true;
                                continue;
                            }
                            Some(false) => {}
                            None => {
                                let code = 3u32.to_le_bytes();
                                let error = Packet::new(PacketType::Error, 0, &code);
                                send_pkt(&socket, &error, from);
                                continue;
                            }
                        }
                    }
                    if fin_ok && fin_at.is_some_and(|at: Instant| at.elapsed() < cfg.reboot_delay) {
                        continue;
                    }
                    if !fin_ok {
                        ota_open = true;
                        expected = 0;
                        received.clear();
                    }
                    // Pending marker announced only while the validation is
                    // awaited: window open and no Validate received yet, like
                    // the real firmware (armed from boot with
                    // `validate_window_open`, or post-Fin with
                    // `boot_pending_after_fin`).
                    let window_open =
                        cfg.validate_window_open || (fin_ok && cfg.boot_pending_after_fin);
                    let payload: &[u8] = if window_open && !validated && (fin_ok || cfg.validate_window_open) {
                        &BOOT_PENDING_MARKER
                    } else {
                        &[]
                    };
                    let ack = Packet::new(PacketType::Ack, pkt.header.seq, payload);
                    if cfg.logs_before_ack {
                        send_logs(&socket, from, cfg.logs_during_ota, "ota-log-");
                    }
                    send_pkt(&socket, &ack, from);
                    if cfg.invalid_active_range
                        && cfg.warning_after_ack
                        && !cfg.drop_warning
                        && !pkt.payload.is_empty()
                    {
                        let code = 14u32.to_le_bytes();
                        let error = Packet::new(PacketType::Error, 0, &code);
                        send_pkt(&socket, &error, from);
                        warning_sent = true;
                    }
                    if !cfg.logs_before_ack {
                        send_logs(&socket, from, cfg.logs_during_ota, "ota-log-");
                    }
                }
                PacketType::SessionLogs => {
                    logs_opened = true;
                    let ack = Packet::new(PacketType::Ack, pkt.header.seq, &[]);
                    if !cfg.logs_before_ack {
                        send_pkt(&socket, &ack, from);
                    }
                    send_logs(&socket, from, cfg.logs_on_open, "log-");
                    if cfg.logs_before_ack {
                        send_pkt(&socket, &ack, from);
                    }
                }
                PacketType::Keepalive => {}
                PacketType::Validate => {
                    // Like the real firmware: Validate is acknowledged only
                    // while the validation window is open; an ordinary image
                    // stays silent (the PC must not mistake it for a validated
                    // new image).
                    let window_open =
                        cfg.validate_window_open || (fin_ok && cfg.boot_pending_after_fin);
                    if !window_open {
                        continue;
                    }
                    validated = true;
                    validate_acks += 1;
                    if cfg.drop_first_validate_ack && validate_acks == 1 {
                        // First ACK lost: the board validated but the PC saw
                        // nothing and will retransmit.
                        continue;
                    }
                    let ack = Packet::new(PacketType::Ack, pkt.header.seq, &[]);
                    send_pkt(&socket, &ack, from);
                }
                PacketType::Data => {
                    if !ota_open {
                        continue;
                    }
                    // Empty chunk: rejected like the real board
                    // (Error::InvalidPacket) with a NACK carrying the expected
                    // seq. This is the PC's probe before a fallback shrink:
                    // it must never be accepted, and it is not counted as a
                    // lost chunk (drop_first_data models lost big chunks).
                    if pkt.payload.is_empty() {
                        if nacks_dropped < cfg.drop_first_nacks {
                            nacks_dropped += 1;
                            continue; // "lost" NACK: no response
                        }
                        let b = expected.to_le_bytes();
                        let nack = Packet::new(PacketType::Error, expected, &b);
                        send_pkt(&socket, &nack, from);
                        continue;
                    }
                    // Persistent processing error on a given seq: error-code
                    // form (header.seq = 0), never a NACK — even when the
                    // code numerically equals the seq.
                    if let Some((fail_seq, code)) = cfg.fail_data
                        && pkt.header.seq == fail_seq
                    {
                        let b = code.to_le_bytes();
                        let err = Packet::new(PacketType::Error, 0, &b);
                        send_pkt(&socket, &err, from);
                        continue;
                    }
                    if dropped < cfg.drop_first_data {
                        dropped += 1;
                        continue; // "lost" packet: no response
                    }
                    if pkt.header.seq == expected {
                        received.extend_from_slice(pkt.payload);
                        expected = next_seq(expected);
                        if cfg.drop_ack_for == Some(pkt.header.seq) {
                            continue; // Ok lost on the network side
                        }
                        let ok = Packet::new(PacketType::Ok, pkt.header.seq, &[]);
                        send_pkt(&socket, &ok, from);
                        acked.push(pkt.header.seq);
                    } else {
                        // NACK: expected seq in u32 LE (seq and payload = expected).
                        if nacks_dropped < cfg.drop_first_nacks {
                            nacks_dropped += 1;
                            continue; // "lost" NACK: no response
                        }
                        let b = expected.to_le_bytes();
                        let nack = Packet::new(PacketType::Error, expected, &b);
                        send_pkt(&socket, &nack, from);
                    }
                }
                PacketType::Fin => {
                    let crc_ok = pkt.payload == crc32_ieee(&received).to_le_bytes();
                    if !cfg.reject_fin && crc_ok && pkt.header.seq == expected {
                        if !cfg.fin_delay.is_zero() {
                            thread::sleep(cfg.fin_delay);
                        }
                        // Optional OTA statuses: emitted with a distinct seq
                        // (Fin seq + offset), each waits for its `Ack` from the
                        // PC (same seq) before moving to the next, like the
                        // real board.
                        if cfg.send_statuses {
                            for (code, offset) in [(1u8, 0u32), (2u8, 1u32)] {
                                let seq = pkt.header.seq.wrapping_add(offset);
                                let payload = [code];
                                let st = Packet::new(PacketType::OtaStatus, seq, &payload);
                                send_pkt(&socket, &st, from);
                                // Wait for the PC's Ack carrying this seq (500 ms max).
                                let deadline = Instant::now() + Duration::from_millis(500);
                                loop {
                                    if Instant::now() >= deadline {
                                        break;
                                    }
                                    let mut b2 = [0u8; RX_BUF];
                                    let Ok((n2, _)) = socket.recv_from(&mut b2) else {
                                        continue; // socket timeout: re-evaluate
                                    };
                                    let Some(p2) = Packet::read_from(&b2[..n2]) else {
                                        continue;
                                    };
                                    if p2.header.ptype == PacketType::Ack
                                        && p2.header.seq == seq
                                    {
                                        status_acks.push(code);
                                        break;
                                    }
                                }
                            }
                        }
                        if !cfg.drop_fin_ack {
                            let ok = Packet::new(PacketType::Ok, pkt.header.seq, &[]);
                            send_pkt(&socket, &ok, from);
                            acked.push(pkt.header.seq);
                        }
                        fin_ok = true;
                        fin_at = Some(Instant::now());
                    } else {
                        // Error code 4 (BadCrc), error-code form: header.seq = 0
                        // (NACK discriminant), like the real firmware.
                        let code = 4u32.to_le_bytes();
                        let err = Packet::new(PacketType::Error, 0, &code);
                        send_pkt(&socket, &err, from);
                    }
                }
                _ => {}
            }
        }
        MockOutcome {
            same_firmware,
            received,
            fin_ok,
            validated,
            acked,
            status_acks,
            warning_sent,
            logs_opened,
        }
    });
    MockCard { addr, handle }
}

/// Fast options for tests (short retransmit).
pub fn test_opts() -> fw_flash_lib::FlashOptions {
    fw_flash_lib::FlashOptions {
        retransmit: Duration::from_millis(60),
        fin_ack_timeout: Duration::from_millis(300),
        handshake_timeout: Duration::from_millis(300),
        handshake_retries: 5,
        ..Default::default()
    }
}

/// Deterministic test firmware.
pub fn test_fw(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}
