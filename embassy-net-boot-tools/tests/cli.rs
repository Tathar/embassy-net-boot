//! Tests of the `cargo-bl-net` cargo runner binary (executed as a
//! subprocess): target resolution via `--addr`/`--port` or `ota_adresse`/
//! `ota_port` environment variables, and end-to-end flash against the mock
//! board.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

mod common;
use common::{MockConfig, spawn_mock, test_fw};

/// Path of the runner binary, provided by cargo for integration tests.
const BIN: &str = env!("CARGO_BIN_EXE_cargo-bl-net");

/// Kill a test process on scope exit, including after a panic.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Counter for unique temporary file names across parallel tests.
static FW_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Write a temporary firmware and return its path (unique name per call).
fn write_fw(len: usize) -> (std::path::PathBuf, Vec<u8>) {
    let fw = test_fw(len);
    let n = FW_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "cargo-bl-net-test-fw-{}-{n}-{len}.bin",
        std::process::id()
    ));
    std::fs::write(&path, &fw).expect("write fw");
    (path, fw)
}

#[test]
fn cli_help() {
    let out = Command::new(BIN).arg("--help").output().expect("run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("flash"));
    assert!(stdout.contains("logs"));
    assert!(stdout.contains("validate"));
}

#[test]
fn cli_without_address_or_env_explicit_error() {
    // Neither --addr nor ota_adresse/OTA_ADRESSE/FW_ADDR in the environment:
    // the command must fail naming the expected variable.
    let out = Command::new(BIN)
        .args(["logs", "--duration", "1"])
        .env_remove("ota_adresse")
        .env_remove("OTA_ADRESSE")
        .env_remove("FW_ADDR")
        .output()
        .expect("run");
    assert!(!out.status.success(), "command must fail without address");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ota_adresse"), "stderr: {stderr}");
    assert!(stderr.contains("--addr"), "stderr: {stderr}");
}

#[test]
fn cli_flash_with_args_addr_port() {
    // End-to-end flash via the binary, address and port passed as arguments.
    let mock = spawn_mock(MockConfig {
        wait_for_validate: true,
        validate_window_open: true,
        reboot_delay: Duration::from_millis(1200),
        logs_during_ota: 1,
        ..Default::default()
    });
    let (path, fw) = write_fw(2500);
    let port = mock.addr.port().to_string();
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(&port)
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("flash OK"), "stdout: {stdout}");
    assert!(stdout.contains("2500 bytes"), "stdout: {stdout}");
    assert!(stdout.contains("total"), "stdout: {stdout}");
    assert!(stdout.contains("flash "), "stdout: {stdout}");
    assert!(stdout.contains("crc "), "stdout: {stdout}");
    assert!(stdout.contains("swap "), "stdout: {stdout}");
    assert!(
        !stdout.contains("validation "),
        "validation phase still displayed: {stdout}"
    );
    assert!(stdout.contains("] 100%"), "stdout: {stdout}");
    assert!(stdout.contains("100%"), "stdout: {stdout}");
    assert!(
        !stdout.contains("final verification"),
        "useless detail still displayed: {stdout}"
    );
    assert!(
        !stdout.contains("Boot validated"),
        "validation line still displayed: {stdout}"
    );
    assert!(!stdout.contains("CRC"), "CRC still displayed: {stdout}");
    assert!(stdout.contains("Swap  ["), "stdout: {stdout}");
    assert!(!stdout.contains("ota-log-0"), "old log displayed: {stdout}");
    let outcome = mock.join();
    assert!(outcome.fin_ok);
    assert_eq!(
        outcome.received, fw,
        "intact firmware received by the board"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_recovers_when_final_ack_is_lost() {
    let mock = spawn_mock(MockConfig {
        drop_fin_ack: true,
        wait_for_validate: true,
        boot_pending_after_fin: true,
        reboot_delay: Duration::from_millis(100),
        ..Default::default()
    });
    let (path, fw) = write_fw(600);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .arg("--retransmit-ms")
        .arg("20")
        .arg("--fin-ack-timeout-ms")
        .arg("100")
        .arg("--max-retries")
        .arg("1")
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("Final Fin ACK not received"),
        "stderr: {stderr}"
    );
    assert!(stdout.contains("boot validated"), "stdout: {stdout}");
    let outcome = mock.join();
    assert!(outcome.fin_ok);
    assert!(outcome.validated);
    assert_eq!(outcome.received, fw);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_via_env_ota_adresse_ota_port() {
    // End-to-end flash without --addr/--port: resolution via ota_adresse/ota_port.
    let mock = spawn_mock(MockConfig {
        wait_for_validate: true,
        validate_window_open: true,
        ..Default::default()
    });
    let (path, fw) = write_fw(1500);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .env("ota_adresse", "127.0.0.1")
        .env("ota_port", mock.addr.port().to_string())
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("127.0.0.1"), "stdout: {stdout}");
    let outcome = mock.join();
    assert_eq!(outcome.received, fw);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_via_env_uppercase() {
    // Uppercase forms OTA_ADRESSE / OTA_PORT are also accepted.
    let mock = spawn_mock(MockConfig {
        wait_for_validate: true,
        validate_window_open: true,
        ..Default::default()
    });
    let (path, fw) = write_fw(600);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .env("OTA_ADRESSE", "127.0.0.1")
        .env("OTA_PORT", mock.addr.port().to_string())
        .env_remove("ota_adresse")
        .env_remove("ota_port")
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome = mock.join();
    assert_eq!(outcome.received, fw);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_args_take_priority_over_env() {
    // --addr/--port win over environment variables (here env points to a
    // closed port: if env won, the flash would fail).
    let mock = spawn_mock(MockConfig {
        wait_for_validate: true,
        validate_window_open: true,
        ..Default::default()
    });
    let (path, fw) = write_fw(600);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .env("ota_adresse", "127.0.0.1")
        .env("ota_port", "9") // closed port: must NOT be used
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome = mock.join();
    assert_eq!(outcome.received, fw);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_same_firmware_is_a_successful_noop() {
    let (path, fw) = write_fw(600);
    let mut active = fw;
    active.resize(1000, 0xFF);
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(active),
        ..Default::default()
    });
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("already active"), "stdout: {stdout}");
    let outcome = mock.join();
    assert!(outcome.same_firmware);
    assert!(outcome.received.is_empty());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_displays_non_fatal_active_range_warning() {
    let mock = spawn_mock(MockConfig {
        invalid_active_range: true,
        wait_for_validate: true,
        validate_window_open: true,
        ..Default::default()
    });
    let (path, fw) = write_fw(600);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("Board warning"), "stdout: {stdout}");
    assert!(stdout.contains("flash allowed"), "stdout: {stdout}");
    assert!(stdout.contains("flash OK"), "stdout: {stdout}");
    let outcome = mock.join();
    assert!(outcome.warning_sent);
    assert_eq!(outcome.received, fw);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_same_firmware_with_log_reads_active_without_flashing() {
    let (path, fw) = write_fw(600);
    let mut active = fw;
    active.resize(1000, 0xFF);
    let mock = spawn_mock(MockConfig {
        active_firmware: Some(active),
        logs_on_open: 1,
        wait_for_logs_after_same_firmware: true,
        ..Default::default()
    });
    let child = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg("--log")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn runner");
    let mut child = KillOnDrop(child);
    let stdout = child.0.stdout.take().expect("stdout runner");
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut lines = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match lines.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut output = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let line = rx
            .recv_timeout(remaining)
            .expect("active log received before test timeout");
        let done = line.contains("log-0");
        output.push_str(&line);
        if done {
            break;
        }
    }
    drop(child);
    reader.join().expect("join reader");

    assert!(
        output.contains("Firmware already active"),
        "stdout: {output}"
    );
    assert!(output.contains("Active firmware logs"), "stdout: {output}");
    let outcome = mock.join();
    assert!(outcome.same_firmware);
    assert!(outcome.logs_opened);
    assert!(outcome.received.is_empty(), "no Data must be sent");
    assert!(!outcome.fin_ok);
    assert!(!outcome.validated, "no Validate after a refusal");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_flash_timeout_without_board() {
    // Address provided but nobody listens: failure with timeout.
    let (path, _fw) = write_fw(10);
    let out = Command::new(BIN)
        .arg("flash")
        .arg("--insecure")
        .arg(&path)
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg("9")
        .env_remove("ota_adresse")
        .env_remove("ota_port")
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("timeout"), "stderr: {stderr}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cli_validate_with_mock() {
    let mock = spawn_mock(MockConfig {
        validate_window_open: true,
        ..Default::default()
    });
    let out = Command::new(BIN)
        .arg("validate")
        .arg("--addr")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(mock.addr.port().to_string())
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let outcome = mock.join();
    assert!(outcome.validated);
}

#[test]
fn cli_restart_insecure_end_to_end() {
    // End-to-end restart via the binary against a non-secure mock.
    let mock = spawn_mock(MockConfig {
        restart_insecure: true,
        ..Default::default()
    });
    let out = Command::new(BIN)
        .args([
            "restart",
            "--addr",
            "127.0.0.1",
            "--port",
            &mock.addr.port().to_string(),
            "--timeout-ms",
            "300",
            "--retries",
            "3",
        ])
        .env_remove("ota_adresse")
        .env_remove("OTA_ADRESSE")
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Restart authorized"), "stdout: {stdout}");
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received);
}

#[test]
fn cli_restart_secure_with_key_end_to_end() {
    // End-to-end authenticated restart: the key is passed explicitly.
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        ..Default::default()
    });
    let key_hex = embassy_net_boot_tools::sign::signing_key_to_hex(&kp.signing_key);
    let out = Command::new(BIN)
        .args([
            "restart",
            "--addr",
            "127.0.0.1",
            "--port",
            &mock.addr.port().to_string(),
            "--key",
            &key_hex,
            "--timeout-ms",
            "300",
            "--retries",
            "3",
        ])
        .env_remove("ota_adresse")
        .env_remove("OTA_ADRESSE")
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Restart authenticated"), "stdout: {stdout}");
    let out = mock.join();
    assert!(out.restart_ok);
    assert!(out.restart_ack_received);
}

#[test]
fn cli_restart_secure_without_key_fails_cleanly() {
    // Secure mock, no key anywhere (empty cwd): explicit failure, no panic.
    let kp = embassy_net_boot_tools::sign::generate_keypair();
    let mock = spawn_mock(MockConfig {
        restart_public_key: Some(kp.verifying_key.to_bytes()),
        ..Default::default()
    });
    let dir =
        std::env::temp_dir().join(format!("cargo-bl-net-restart-nokey-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let out = Command::new(BIN)
        .args([
            "restart",
            "--addr",
            "127.0.0.1",
            "--port",
            &mock.addr.port().to_string(),
            "--timeout-ms",
            "300",
            "--retries",
            "2",
        ])
        .current_dir(&dir)
        .env_remove("ota_adresse")
        .env_remove("OTA_ADRESSE")
        .output()
        .expect("run");
    assert!(!out.status.success(), "command must fail without a key");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("signature"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = mock.join();
}
