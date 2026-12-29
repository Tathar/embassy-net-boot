//! Integration tests on loopback (127.0.0.1): a mocked "board" (see
//! `common/mod.rs`) implements the `embassy-net-boot` protocol on the server side,
//! and we verify the PC client behavior (complete OTA flash, retransmissions,
//! resync, fallback, Fin rejection, logs, validate).

use std::net::SocketAddr;
use std::time::Duration;

use embassy_net_boot_tools::crc32::crc32_ieee;
use embassy_net_boot_tools::protocol::OtaStatus;
use embassy_net_boot_tools::{BlNetClient, ClientError, ClientWarning};

mod common;
use common::{MockConfig, spawn_mock, test_fw, test_opts};

#[test]
fn flash_nominal_multi_chunks() {
    let mock = spawn_mock(MockConfig::default());
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500); // 1024 + 1024 + 452 -> 3 chunks
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.bytes, 2500);
    assert_eq!(report.chunks, 3);
    assert_eq!(report.retries, 0);
    assert!(!report.fallback_used);
    assert_eq!(report.global_crc, crc32_ieee(&fw));
    assert_eq!(report.fin_seq, 3);
    let out = mock.join();
    assert!(out.fin_ok);
    assert_eq!(out.received, fw, "board received the intact firmware");
    assert_eq!(out.acked, vec![0, 1, 2, 3]);
}

#[test]
fn flash_same_firmware_stops_before_any_data() {
    let fw = test_fw(2500);
    let mut active = fw.clone();
    active.resize(4000, 0xFF);
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(active),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");

    let result = client.flash(&fw, &test_opts());
    assert!(matches!(result, Err(ClientError::SameFirmware)));
    let out = mock.join();
    assert!(out.same_firmware);
    assert!(out.received.is_empty(), "no Data must be sent");
    assert!(out.acked.is_empty());
    assert!(!out.fin_ok);
}

#[test]
fn flash_invalid_active_range_warns_and_continues_before_or_after_ack() {
    for warning_after_ack in [false, true] {
        let fw = test_fw(1500);
        let mock = spawn_mock(MockConfig {
            invalid_active_range: true,
            warning_after_ack,
            ..Default::default()
        });
        let mut client = BlNetClient::new(mock.addr).expect("client");

        let report = client.flash(&fw, &test_opts()).expect("fail-open flash");
        assert_eq!(report.warning, Some(ClientWarning::InvalidActiveRange));
        let out = mock.join();
        assert!(out.warning_sent);
        assert!(out.fin_ok);
        assert_eq!(out.received, fw, "Data continues after the warning");
    }
}

#[test]
fn flash_invalid_active_range_warning_loss_does_not_block() {
    let fw = test_fw(600);
    let mock = spawn_mock(MockConfig {
        invalid_active_range: true,
        drop_warning: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");

    let report = client
        .flash(&fw, &test_opts())
        .expect("flash without warning");
    assert_eq!(report.warning, None);
    let out = mock.join();
    assert!(!out.warning_sent);
    assert!(out.fin_ok);
    assert_eq!(out.received, fw);
}

#[test]
fn flash_prefix_of_longer_active_firmware_is_not_rejected() {
    let fw = test_fw(100);
    let mut active = fw.clone();
    active.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
    active.resize(160, 0xFF);
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(active),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");

    let report = client.flash(&fw, &test_opts()).expect("prefix flash");
    assert_eq!(report.bytes, fw.len());
    let out = mock.join();
    assert!(!out.same_firmware);
    assert_eq!(out.received, fw);
}

#[test]
fn flash_larger_than_active_firmware_is_accepted() {
    let active = test_fw(32);
    let fw = test_fw(64);
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(active),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");

    let report = client.flash(&fw, &test_opts()).expect("larger flash");
    assert_eq!(report.bytes, fw.len());
    let out = mock.join();
    assert!(!out.same_firmware);
    assert_eq!(out.received, fw);
}

#[test]
fn flash_progress_reports_acknowledged_bytes() {
    let mock = spawn_mock(MockConfig::default());
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let mut progress = Vec::new();
    let mut on_log = |_frame: &embassy_net_boot_tools::LogFrame| {};
    let report = client
        .flash_with_progress(
            &fw,
            &test_opts(),
            &mut on_log,
            &mut |done, total| {
                progress.push((done, total));
            },
            &mut |_status| {},
        )
        .expect("flash with progress");

    assert_eq!(report.bytes, fw.len());
    assert_eq!(
        progress,
        vec![(0, 2500), (1024, 2500), (2048, 2500), (2500, 2500)]
    );
    let out = mock.join();
    assert_eq!(out.received, fw);
}

#[test]
fn flash_status_packets_are_acked_by_pc() {
    let mock = spawn_mock(MockConfig {
        send_statuses: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let mut statuses = Vec::new();
    let report = client
        .flash_with_progress(&fw, &test_opts(), &mut |_| {}, &mut |_, _| {}, &mut |s| {
            statuses.push(s)
        })
        .expect("flash with statuses");
    assert_eq!(report.bytes, fw.len());
    let out = mock.join();
    assert!(out.fin_ok);
    // The PC acknowledged both statuses emitted by the board (Received, Verifying).
    assert_eq!(out.status_acks, vec![1, 2]);
    // And the callback was notified once per status.
    assert_eq!(statuses, vec![OtaStatus::Received, OtaStatus::Verifying]);
}

#[test]
fn flash_fin_waits_for_slow_global_verification() {
    // Verification slower than the fin_ack_timeout window (300 ms): the PC
    // retransmits the Fin then receives the delayed Ok.
    let mock = spawn_mock(MockConfig {
        fin_delay: Duration::from_millis(450),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let report = client
        .flash(&test_fw(100), &test_opts())
        .expect("flash with delayed Fin ACK");

    assert!(report.retries >= 1);
    let out = mock.join();
    assert!(out.fin_ok);
}

#[test]
fn flash_fin_timeout_is_distinct_from_chunk_timeout() {
    let mock = spawn_mock(MockConfig {
        drop_fin_ack: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let result = client.flash(&test_fw(100), &test_opts());

    assert!(matches!(result, Err(ClientError::FinTimeout)));
    let out = mock.join();
    assert!(out.fin_ok);
}

#[test]
fn flash_exact_size_multiple_of_chunk() {
    let mock = spawn_mock(MockConfig::default());
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2048); // exactly 2 chunks of 1024, no empty chunk
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 2);
    assert_eq!(report.fin_seq, 2);
    let out = mock.join();
    assert_eq!(out.received, fw);
}

#[test]
fn flash_single_byte() {
    let mock = spawn_mock(MockConfig::default());
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = vec![0xABu8; 1];
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 1);
    assert_eq!(report.bytes, 1);
    let out = mock.join();
    assert_eq!(out.received, fw);
}

#[test]
fn flash_empty_firmware_rejected_without_network() {
    let target: SocketAddr = "127.0.0.1:9".parse().expect("parse");
    let mut client = BlNetClient::new(target).expect("client");
    let r = client.flash(&[], &test_opts());
    assert!(matches!(r, Err(ClientError::EmptyFirmware)));
}

#[test]
fn flash_retransmission_after_loss() {
    // The board loses the first send of chunk 0: the client must retransmit.
    let mock = spawn_mock(MockConfig {
        drop_first_data: 1,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(1500); // 1024 + 476 -> 2 chunks
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 2);
    assert!(report.retries >= 1, "at least one retransmission");
    let out = mock.join();
    assert_eq!(out.received, fw);
}

#[test]
fn flash_resync_after_lost_ack() {
    // The Ok of chunk 1 is lost: the client retransmits seq 1, the board
    // responds NACK(expected=2), the client resyncs and continues.
    let mock = spawn_mock(MockConfig {
        drop_ack_for: Some(1),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 3);
    assert!(report.retries >= 1);
    let out = mock.join();
    assert_eq!(out.received, fw, "no double write after resync");
}

#[test]
fn flash_lost_ack_recovered_by_board_reack() {
    // Current firmware behavior: the Ok of chunk 1 is lost, the client
    // retransmits seq 1, and the board re-emits the same Ok (duplicate of
    // an already-written chunk) instead of a NACK. The client advances
    // directly, without resync, and the firmware is written exactly once.
    let mock = spawn_mock(MockConfig {
        drop_ack_for: Some(1),
        reack_duplicates: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 3);
    assert!(report.retries >= 1, "the lost Ok forces a retransmission");
    assert!(!report.fallback_used);
    let out = mock.join();
    assert!(out.fin_ok);
    assert_eq!(out.received, fw, "no double write after re-ack");
    // `acked` records first-time Ok emissions: the Ok of seq 1 was dropped
    // by the mock, the re-ACK of the duplicate is not recorded again.
    assert_eq!(out.acked, vec![0, 2, 3]);
}

#[test]
fn flash_fallback_512_after_retries() {
    // First 3 sends lost -> after 3 retries, switch to 512 bytes.
    let mock = spawn_mock(MockConfig {
        drop_first_data: 3,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut opts = test_opts();
    opts.fallback_after = 3;
    let fw = test_fw(2500); // in 512: ceil(2500/512) = 5 chunks
    let report = client.flash(&fw, &opts).expect("flash");
    assert!(report.fallback_used, "512 fallback must have been used");
    assert_eq!(report.chunks, 5);
    let out = mock.join();
    assert_eq!(out.received, fw, "intact firmware despite fallback");
}

#[test]
fn flash_resync_after_fallback_and_lost_ack() {
    // Combined scenario (regression): chunk 0 (1024 B) is accepted but its
    // Ok is lost, the fallback switches to 512 B, and the NACKs are lost
    // until late. The resync must use the accepted size (1024), not the
    // size of the retried emissions, otherwise every following write is
    // shifted and the final CRC fails.
    // With the `Probe` announcement, the duplicate probe (seq 0 below the
    // expected 1) makes the board re-emit the Ok of the last accepted
    // chunk: the PC detects the delayed Ok (`Probe::Accepted`) and advances
    // at the frozen size (1024), for both drop counts. The `Unknown` path
    // (probe unanswered) is covered by `flash_legacy_board_ignores_probe`.
    for drop_first_nacks in [2, 4] {
        let mock = spawn_mock(MockConfig {
            drop_ack_for: Some(0),
            drop_first_nacks,
            ..Default::default()
        });
        let mut client = BlNetClient::new(mock.addr).expect("client");
        let fw = test_fw(2500);
        let report = client.flash(&fw, &test_opts()).expect("flash");
        assert!(report.fallback_used, "fallback must have been used");
        assert_eq!(report.chunks, 4, "1024 + 512 + 512 + 452");
        assert_eq!(report.fin_seq, 4);
        let out = mock.join();
        assert!(out.fin_ok);
        assert_eq!(
            out.received, fw,
            "intact firmware despite lost Ok + fallback (drop_first_nacks={drop_first_nacks})"
        );
    }
}

#[test]
fn flash_fallback_shrink_resyncs_on_accepted_small_chunk() {
    // Inverse scenario: the board never received the 1024 B emissions; the
    // probe confirms it still expects seq 0, so the in-flight chunk is
    // shrunk to 512 B. The board accepts the small chunk but its Ok is lost:
    // the late NACK must resync on the accepted size (512), not on the first
    // emission size (1024).
    let mock = spawn_mock(MockConfig {
        drop_first_data: 3,
        drop_ack_for: Some(0),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert!(report.fallback_used);
    assert_eq!(report.chunks, 5, "512 * 4 + 452");
    assert_eq!(report.fin_seq, 5);
    let out = mock.join();
    assert!(out.fin_ok);
    assert_eq!(
        out.received, fw,
        "intact firmware when the shrunk chunk was the accepted one"
    );
}

#[test]
fn flash_stale_pre_probe_emission_rejected() {
    // Regression (UDP reordering hazard): all the 1024 B emissions of chunk
    // 0 are "lost", the fallback probe announces 512 B, and a stale pre-probe
    // emission (1024 B) is delivered right after the probe NACK — the exact
    // scenario that used to desynchronize the PC/board offsets. The board
    // must reject the stale emission (SizeMismatch) thanks to the probe
    // announcement: the firmware is reconstructed intact and the final CRC
    // passes. Without the enforcement, the stale 1024 B chunk would be
    // accepted while the PC records 512 B, corrupting every following write.
    let mock = spawn_mock(MockConfig {
        // The 3 emissions preceding the probe (initial + 2 retries) are lost.
        drop_first_data: 3,
        // A stale 1024 B emission is injected after the probe NACK.
        replay_stale_after_probe: Some(1024),
        // Current firmware behavior for duplicates (re-ack instead of NACK).
        reack_duplicates: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert!(report.fallback_used, "fallback must have been used");
    assert_eq!(report.chunks, 5, "512 * 4 + 452");
    let out = mock.join();
    assert!(out.fin_ok, "final CRC must pass");
    assert_eq!(
        out.received, fw,
        "stale pre-probe emission rejected: intact firmware"
    );
}

#[test]
fn flash_legacy_board_ignores_probe_safe_degradation() {
    // A legacy board (unknown `Probe` type, silently ignored) never answers
    // the probe: the PC keeps the frozen size for the in-flight chunk
    // (Unknown path) and only the following chunks use the fallback size.
    // Safe degradation: the transfer succeeds without desynchronization.
    let mock = spawn_mock(MockConfig {
        drop_first_data: 3,
        legacy_board: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(2500);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert!(report.fallback_used, "fallback must have been used");
    // The in-flight chunk keeps its frozen 1024 B size, the next ones
    // switch to 512 B: 1024 + 512 + 512 + 452.
    assert_eq!(report.chunks, 4);
    let out = mock.join();
    assert!(out.fin_ok);
    assert_eq!(
        out.received, fw,
        "intact firmware despite the unanswered probes"
    );
}

/// The client distinguishes an error code from a NACK when their values coincide.
#[test]
fn flash_fin_rejected_by_board() {
    // Four chunks give a Fin of sequence 4, like the rejection code.
    let mock = spawn_mock(MockConfig {
        reject_fin: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(3 * 1024 + 1);
    let r = client.flash(&fw, &test_opts());
    match r {
        Err(ClientError::Remote(code)) => assert_eq!(code, 4),
        other => panic!("expected Remote(4), received {other:?}"),
    }
    let out = mock.join();
    assert!(!out.fin_ok);
    assert_eq!(out.received, fw, "data was received but Fin rejected");
}

/// Regression: an error code must never be mistaken for a NACK, even when
/// the code numerically equals the seq of the failed packet (the historical
/// collision: `Flash` = 7 on a `Data` seq 7). The PC must not trigger a
/// spurious resync, and must surface the real code when the retries are
/// exhausted instead of masking it behind a generic timeout.
#[test]
fn flash_data_error_code_equal_to_seq_is_not_a_nack() {
    // 8 chunks (seqs 0..=7): the board rejects Data seq 7 with code 7
    // (Flash), error-code form (header.seq = 0).
    let mock = spawn_mock(MockConfig {
        fail_data: Some((7, 7)),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut opts = test_opts();
    opts.max_retries = 2;
    // A processing error is not a link-quality issue: no fallback probe.
    opts.fallback_after = 100;
    let fw = test_fw(7 * 1024 + 1);
    let r = client.flash(&fw, &opts);
    match r {
        Err(ClientError::Remote(code)) => assert_eq!(code, 7, "real Flash error surfaced"),
        other => panic!("expected Remote(7), received {other:?}"),
    }
    let out = mock.join();
    // Chunks 0..=6 were accepted exactly once: no spurious resync rewrote
    // earlier chunks, and the rejected chunk was never written.
    assert_eq!(out.received, fw[..7 * 1024]);
}

/// Regression: `max_retries = 255` must not overflow the per-chunk retry
/// counter (a `u8` `step_retries += 1` panicked in debug and wrapped to 0
/// in release, causing an infinite retry loop). Both retry arms are
/// exercised: `Retry` (timeout) and `RemoteError` (persistent rejection).
#[test]
fn flash_max_retries_255_does_not_overflow() {
    // Retry arm: every Data emission is lost; the client must give up with
    // Timeout once the retries are exhausted, not loop forever.
    let mock = spawn_mock(MockConfig {
        drop_first_data: 300,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut opts = test_opts();
    opts.max_retries = 255;
    opts.retransmit = Duration::from_millis(2);
    // chunk_size == fallback_chunk: the link-quality fallback never triggers.
    opts.chunk_size = 512;
    let r = client.flash(&test_fw(100), &opts);
    assert!(matches!(r, Err(ClientError::Timeout)));
    let _ = mock.join();

    // RemoteError arm: the board rejects every retransmission with code 5;
    // the real code must be surfaced after the retries are exhausted.
    let mock = spawn_mock(MockConfig {
        fail_data: Some((0, 5)),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut opts = test_opts();
    opts.max_retries = 255;
    let r = client.flash(&test_fw(100), &opts);
    match r {
        Err(ClientError::Remote(code)) => assert_eq!(code, 5),
        other => panic!("expected Remote(5), received {other:?}"),
    }
    let _ = mock.join();
}

#[test]
fn flash_timeout_if_board_dead() {
    // Nobody listens: handshake timeout.
    let target: SocketAddr = "127.0.0.1:9".parse().expect("parse");
    let mut client = BlNetClient::new(target).expect("client");
    let mut opts = test_opts();
    opts.handshake_timeout = Duration::from_millis(50);
    opts.handshake_retries = 2;
    let r = client.flash(&test_fw(10), &opts);
    assert!(matches!(r, Err(ClientError::Timeout)));
}

#[test]
fn logs_session_and_content() {
    let mock = spawn_mock(MockConfig {
        logs_on_open: 5,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut frames = Vec::new();
    let n = client
        .read_logs(
            Duration::from_millis(800),
            Duration::from_millis(300),
            &mut |f| {
                frames.push((f.seq, String::from_utf8_lossy(&f.payload).to_string()));
            },
        )
        .expect("read_logs");
    assert_eq!(n, 5);
    assert_eq!(frames.len(), 5);
    for (i, (seq, payload)) in frames.iter().enumerate() {
        assert_eq!(*seq, i as u32);
        assert_eq!(payload, &format!("log-{i}"));
    }
    let _ = mock.join();
}

#[test]
fn logs_received_during_flash() {
    // The board sends 3 logs just after the OTA handshake: the client must
    // capture them during the flash (stored in pending_logs).
    let mock = spawn_mock(MockConfig {
        logs_during_ota: 3,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let fw = test_fw(600);
    let report = client.flash(&fw, &test_opts()).expect("flash");
    assert_eq!(report.chunks, 1);
    let pending = client.take_pending_logs();
    assert_eq!(pending.len(), 3, "logs received during flash: {pending:?}");
    assert_eq!(pending[0].seq, 0);
    assert_eq!(pending[2].payload, b"ota-log-2");
    let out = mock.join();
    assert_eq!(out.received, fw);
}

#[test]
fn validate_boot_after_ota() {
    let mock = spawn_mock(MockConfig {
        validate_window_open: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.validate_boot().expect("validate");
    let out = mock.join();
    assert!(out.validated, "board received Validate");
}

#[test]
fn validate_boot_if_pending_rejects_an_ordinary_image() {
    let mock = spawn_mock(MockConfig::default());
    let mut client = BlNetClient::new(mock.addr).expect("client");

    assert!(!client.validate_boot_if_pending().expect("probe boot"));
    let out = mock.join();
    assert!(!out.validated);
}

#[test]
fn validate_boot_if_pending_recovers_lost_validate_ack() {
    // New image whose validation window is open: the first Validate ACK is
    // lost (the board validated but the PC saw nothing). The marker is no
    // longer announced, yet Validate keeps being acknowledged while the
    // window is open: the retransmission must recover the success instead of
    // ending in a false failure after the whole boot wait.
    let mock = spawn_mock(MockConfig {
        validate_window_open: true,
        drop_first_validate_ack: true,
        stay_after_validate: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.set_handshake(Duration::from_millis(100), 1);
    // First attempt: Validate received by the board, ACK lost -> timeout.
    assert!(client.validate_boot_if_pending().is_err());
    // Second attempt: no marker (already validated) but Validate still
    // acknowledged -> success.
    assert!(client.validate_boot_if_pending().expect("recovered"));
    let out = mock.join();
    assert!(out.validated);
}

#[test]
fn handshake_logs_then_poll() {
    let mock = spawn_mock(MockConfig {
        logs_on_open: 2,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.open_logs().expect("open_logs");
    // The 2 logs sent right after the Ack must be readable via poll_log.
    let f1 = client.poll_log(Duration::from_secs(1)).expect("poll");
    let f2 = client.poll_log(Duration::from_secs(1)).expect("poll");
    assert_eq!(f1.expect("log1").payload, b"log-0");
    assert_eq!(f2.expect("log2").payload, b"log-1");
    // Nothing more: timeout -> None.
    let none = client.poll_log(Duration::from_millis(100)).expect("poll");
    assert!(none.is_none());
    let _ = mock.join();
}

/// Regression: a `Log` that overtakes the handshake `Ack` (UDP reordering)
/// must not be consumed and dropped by `open_logs`/`open_ota`: it is buffered
/// in `pending_logs` like the logs received during a flash.
#[test]
fn logs_before_ack_are_buffered_on_open() {
    let mock = spawn_mock(MockConfig {
        logs_on_open: 2,
        logs_before_ack: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.open_logs().expect("open_logs");
    let pending = client.take_pending_logs();
    assert_eq!(
        pending.len(),
        2,
        "logs received before the Ack: {pending:?}"
    );
    assert_eq!(pending[0].payload, b"log-0");
    assert_eq!(pending[1].payload, b"log-1");
    let _ = mock.join();

    let mock = spawn_mock(MockConfig {
        logs_during_ota: 2,
        logs_before_ack: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.open_ota().expect("open_ota");
    let pending = client.take_pending_logs();
    assert_eq!(
        pending.len(),
        2,
        "logs received before the Ack: {pending:?}"
    );
    assert_eq!(pending[0].payload, b"ota-log-0");
    assert_eq!(pending[1].payload, b"ota-log-1");
    let _ = mock.join();
}

/// Regression: `read_logs` must deliver the logs received during its
/// handshake (before the Ack) through `on_log` and count them, instead of
/// dropping them.
#[test]
fn read_logs_delivers_logs_received_before_ack() {
    let mock = spawn_mock(MockConfig {
        logs_on_open: 3,
        logs_before_ack: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let mut frames = Vec::new();
    let n = client
        .read_logs(
            Duration::from_millis(300),
            Duration::from_millis(100),
            &mut |f| {
                frames.push((f.seq, String::from_utf8_lossy(&f.payload).to_string()));
            },
        )
        .expect("read_logs");
    assert_eq!(n, 3);
    assert_eq!(frames.len(), 3);
    for (i, (seq, payload)) in frames.iter().enumerate() {
        assert_eq!(*seq, i as u32);
        assert_eq!(payload, &format!("log-{i}"));
    }
    // Nothing left in pending_logs: everything was delivered via on_log.
    assert!(client.take_pending_logs().is_empty());
    let _ = mock.join();
}

/// Regression: when `pending_logs` already holds frames (e.g. buffered by
/// `open_ota`), `read_logs` must deliver only the logs received during its
/// own handshake, in arrival order, and leave the older frames queued for
/// `take_pending_logs`. Popping from the front delivered the stale frames
/// and left the handshake logs stuck in the queue.
#[test]
fn read_logs_delivers_new_handshake_logs_only_when_pending_not_empty() {
    let mock = spawn_mock(MockConfig {
        logs_during_ota: 2,
        logs_on_open: 3,
        logs_before_ack: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    // Buffer 2 "ota-log-*" frames ahead of read_logs.
    client.open_ota().expect("open_ota");

    let mut frames = Vec::new();
    let n = client
        .read_logs(
            Duration::from_millis(300),
            Duration::from_millis(100),
            &mut |f| {
                frames.push(String::from_utf8_lossy(&f.payload).to_string());
            },
        )
        .expect("read_logs");
    // Only the 3 "log-*" frames of this handshake, in order.
    assert_eq!(n, 3);
    assert_eq!(frames, vec!["log-0", "log-1", "log-2"]);
    // The 2 older "ota-log-*" frames are still queued, not delivered.
    let pending = client.take_pending_logs();
    let payloads: Vec<_> = pending
        .iter()
        .map(|f| String::from_utf8_lossy(&f.payload).to_string())
        .collect();
    assert_eq!(payloads, vec!["ota-log-0", "ota-log-1"]);
    let _ = mock.join();
}

// --- Restart command tests ------------------------------------------------

/// Fast restart options for tests.
fn restart_opts() -> embassy_net_boot_tools::RestartOptions {
    embassy_net_boot_tools::RestartOptions {
        timeout: Duration::from_millis(300),
        retries: 3,
        ..Default::default()
    }
}

#[test]
fn restart_insecure_authorized_without_key() {
    let mock = spawn_mock(MockConfig {
        restart_insecure: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let outcome = client.restart(&restart_opts()).expect("restart");
    assert_eq!(outcome, embassy_net_boot_tools::RestartOutcome::Authorized);
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received, "step-5 Ack must be sent");
}

#[test]
fn restart_secure_authenticated_with_key() {
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        signing_key: Some(kp.signing_key),
        device_id: vec![0xDE, 0xAD],
        ..restart_opts()
    };
    let outcome = client.restart(&opts).expect("restart");
    assert_eq!(
        outcome,
        embassy_net_boot_tools::RestartOutcome::Authenticated
    );
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received, "step-5 Ack must be sent");
}

#[test]
fn restart_secure_wrong_key_rejected() {
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let wrong = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        signing_key: Some(wrong.signing_key),
        ..restart_opts()
    };
    let r = client.restart(&opts);
    assert!(
        matches!(r, Err(ClientError::Remote(15))),
        "expected BadSignature (15), got {r:?}"
    );
    let out = mock.join();
    assert!(!out.restart_ok, "no restart on invalid signature");
}

#[test]
fn restart_secure_wrong_device_id_refused_by_payload_check() {
    // Case 1: with the `device-id` feature (mock `device_id` configured),
    // a wrong client identifier is refused in the request payload with
    // BadState (code 9) before any challenge — the signature binds no
    // identifier.
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        device_id: vec![1, 2, 3],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        signing_key: Some(kp.signing_key),
        device_id: vec![4, 5, 6],
        ..restart_opts()
    };
    let r = client.restart(&opts);
    assert!(
        matches!(r, Err(ClientError::Remote(9))),
        "expected BadState (9), got {r:?}"
    );
    let out = mock.join();
    assert!(!out.restart_ok);
}

#[test]
fn restart_secure_without_key_is_signature_missing() {
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    // No key: the secure firmware demands a challenge signature.
    let r = client.restart(&restart_opts());
    assert!(matches!(r, Err(ClientError::SignatureMissing)));
    let _ = mock.join();
}

#[test]
fn restart_reject_flag_models_persistent_failure() {
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        restart_reject: true,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        signing_key: Some(kp.signing_key),
        ..restart_opts()
    };
    let r = client.restart(&opts);
    assert!(matches!(r, Err(ClientError::Remote(15))));
    let out = mock.join();
    assert!(!out.restart_ok);
}

// --- Device identifier tests (`device-id` firmware feature) ---------------

#[test]
fn device_id_required_for_logs_session() {
    let mock = spawn_mock(MockConfig {
        device_id: vec![0xDE, 0xAD],
        logs_on_open: 1,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    // Without identifier: refused by the board (BadState, code 9).
    let r = client.open_logs();
    assert!(matches!(r, Err(ClientError::Remote(9))), "got {r:?}");
    let _ = mock.join();

    // With the matching identifier: accepted.
    let mock = spawn_mock(MockConfig {
        device_id: vec![0xDE, 0xAD],
        logs_on_open: 1,
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.set_device_id(vec![0xDE, 0xAD]);
    client.open_logs().expect("logs with device id");
    let out = mock.join();
    assert!(out.logs_opened);
}

#[test]
fn device_id_wrong_refused_on_logs() {
    let mock = spawn_mock(MockConfig {
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.set_device_id(vec![0xBE, 0xEF]);
    let r = client.open_logs();
    assert!(matches!(r, Err(ClientError::Remote(9))), "got {r:?}");
    let _ = mock.join();
}

#[test]
fn device_id_required_for_flash() {
    let fw = test_fw(600);
    // Without identifier: the handshake is refused before any Data.
    let mock = spawn_mock(MockConfig {
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let r = client.flash(&fw, &test_opts());
    assert!(matches!(r, Err(ClientError::Remote(9))), "got {r:?}");
    let out = mock.join();
    assert!(out.received.is_empty(), "no Data must be sent");

    // With the matching identifier: the flash succeeds (the candidate
    // payload carries the identifier, stripped by the board).
    let mock = spawn_mock(MockConfig {
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.set_device_id(vec![0xDE, 0xAD]);
    let report = client
        .flash(&fw, &test_opts())
        .expect("flash with device id");
    assert_eq!(report.bytes, fw.len());
    let out = mock.join();
    assert_eq!(out.received, fw, "board received the intact firmware");
}

#[test]
fn device_id_presented_without_feature_flash_succeeds() {
    // Case 2 with candidate checking: the mock has no `device-id` feature
    // (empty `device_id`) but evaluates the candidate against a simulated
    // ACTIVE image. A client presenting an identifier must not be blocked:
    // the board takes the first 8 payload bytes as the candidate and ignores
    // the trailing identifier.
    let fw = test_fw(600);
    let mut other = test_fw(600);
    other[0] ^= 0xFF; // different ACTIVE content: candidate differs
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(other),
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    client.set_device_id(vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let report = client
        .flash(&fw, &test_opts())
        .expect("flash with presented id, no device-id feature");
    assert_eq!(report.bytes, fw.len());
    let out = mock.join();
    assert_eq!(out.received, fw, "board received the intact firmware");
}

#[test]
fn restart_insecure_requires_device_id() {
    // Without identifier: refused (BadState).
    let mock = spawn_mock(MockConfig {
        restart_insecure: true,
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let r = client.restart(&restart_opts());
    assert!(matches!(r, Err(ClientError::Remote(9))), "got {r:?}");
    let _ = mock.join();

    // With the matching identifier: authorized.
    let mock = spawn_mock(MockConfig {
        restart_insecure: true,
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        device_id: vec![0xDE, 0xAD],
        ..restart_opts()
    };
    let outcome = client.restart(&opts).expect("restart with device id");
    assert_eq!(outcome, embassy_net_boot_tools::RestartOutcome::Authorized);
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received);
}

#[test]
fn restart_secure_with_device_id() {
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        device_id: vec![0xDE, 0xAD],
        ..Default::default()
    });
    let mut client = BlNetClient::new(mock.addr).expect("client");
    let opts = embassy_net_boot_tools::RestartOptions {
        signing_key: Some(kp.signing_key),
        device_id: vec![0xDE, 0xAD],
        ..restart_opts()
    };
    let outcome = client.restart(&opts).expect("restart");
    assert_eq!(
        outcome,
        embassy_net_boot_tools::RestartOutcome::Authenticated
    );
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received);
}
