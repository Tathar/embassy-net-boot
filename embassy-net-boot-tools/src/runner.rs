//! `cargo-bl-net` — cargo runner for communicating with `embassy-net-boot`
//! firmware: flash firmware (OTA), read `defmt` logs (UDP), validate
//! post-OTA boot, generate keys in `bl_key/`, and sign firmware (`secure`
//! mode).
//!
//! # Usage
//! - via the workspace cargo alias: `cargo bl-net <command> ...`
//!   (defined in `.cargo/config.toml`: `bl-net = "run -p embassy-net-boot-tools --bin cargo-bl-net --"`);
//! - or `cargo-bl-net` binary in PATH: `cargo bl-net <command> ...`
//!   (cargo then prefixes arguments with `bl-net`, ignored here).
//!
//! # Board address and port
//! `--addr` / `--port` are optional. If absent, the runner checks for the
//! `ota_adresse` / `ota_port` environment variables (uppercase `OTA_ADRESSE`
//! / `OTA_PORT` forms also accepted), then the `[env]` section of
//! `.cargo/config.toml`. Without an address found, the command fails with an
//! explicit message; the port defaults to 4242 (protocol constant).

use std::cell::Cell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};

use fw_flash_lib::{
    protocol::OtaStatus, resolve_target_config, sign, BlNetClient, ClientError, FlashOptions,
    LogDecoder, LogTracker, TargetConfig,
};

mod image;
use image::{detect_and_normalize, FirmwareFormat};

const KEY_DIRECTORY: &str = "bl_key";
const PRIVATE_KEY_FILE: &str = "private.key";
const PUBLIC_KEY_FILE: &str = "public.key";

/// Cargo runner `cargo bl-net` for `embassy-net-boot` firmware (OTA flash + defmt
/// logs over UDP).
#[derive(Parser)]
#[command(name = "cargo-bl-net", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Subcommands.
#[derive(Subcommand)]
enum Cmd {
    /// Flash firmware to the board (complete OTA session: handshake,
    /// acknowledged `Data` chunks, `Fin` packet with global CRC or signature).
    Flash {
        /// Firmware to flash: ELF32, Intel HEX, UF2, or raw binary.
        file: PathBuf,
        /// Maximum size: bytes without suffix, or o/k/m suffix (e.g. 512o, 64k, 2m).
        /// k = 1024 bytes, m = 1048576 bytes; default: 1m.
        #[arg(long = "max_size", default_value = "1m")]
        max_size: String,
        /// ELF file for decoding logs (automatic if input is ELF, or
        /// neighboring file of a `.bin`).
        #[arg(long)]
        elf: Option<PathBuf>,
        /// IP address (or hostname) of the board. If absent: `ota_adresse`
        /// environment variable (or `OTA_ADRESSE`), otherwise error.
        #[arg(long)]
        addr: Option<String>,
        /// UDP port of the board. If absent: `ota_port` (or `OTA_PORT`),
        /// otherwise 4242 (protocol default).
        #[arg(long)]
        port: Option<u16>,
        /// OTA chunk size in bytes (1..=1024).
        #[arg(long, default_value_t = 1024)]
        chunk: usize,
        /// Retransmission delay in ms.
        #[arg(long, default_value_t = 500)]
        retransmit_ms: u64,
        /// Wait window for the final response to the `Fin` packet in ms
        /// (potentially long CRC/signature verification on the board side).
        #[arg(long, default_value_t = 30000)]
        fin_ack_timeout_ms: u64,
        /// Maximum number of retransmissions per packet.
        #[arg(long, default_value_t = 10)]
        max_retries: u8,
        /// Explicit Ed25519 private key (hex). Otherwise, automatically uses
        /// `bl_key/private.key` and `bl_key/public.key` if present. Ignored
        /// with `--insecure`. The public key must be compiled into the firmware.
        #[arg(long)]
        key: Option<String>,
        /// Force an unsigned transfer, even if a local pair is present.
        /// Incompatible with `--key`.
        #[arg(long)]
        insecure: bool,
        /// Display logs from the new firmware after boot validation.
        /// If the candidate is already active, directly display logs from the
        /// active image without flashing or validating (continuous reading,
        /// Ctrl-C).
        #[arg(long)]
        log: bool,
        /// Imposed wait duration before validation (seconds). By default,
        /// estimated at 3 times the flash time + 60 s.
        /// `--reboot-wait-s` remains accepted as an alias.
        #[arg(long, alias = "reboot-wait-s")]
        boot_timeout_s: Option<u64>,
    },
    /// Read `defmt` logs from the board (UDP log session, unacknowledged).
    Logs {
        /// IP address (or hostname) of the board (see `flash --addr`).
        #[arg(long)]
        addr: Option<String>,
        /// UDP port of the board (default 4242).
        #[arg(long)]
        port: Option<u16>,
        /// Read duration in seconds (0 = infinite, default).
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Firmware ELF file: decode defmt frames (otherwise hex/ascii display).
        #[arg(long)]
        elf: Option<PathBuf>,
    },
    /// Send `Validate` to the board (boot confirmation after OTA).
    Validate {
        /// IP address (or hostname) of the board (see `flash --addr`).
        #[arg(long)]
        addr: Option<String>,
        /// UDP port of the board (default 4242).
        #[arg(long)]
        port: Option<u16>,
    },
    /// Generate and save an Ed25519 key pair in `bl_key/`.
    Keygen,
    /// Sign the SHA-512 digest of a normalized firmware (ELF32, Intel HEX,
    /// UF2, or raw binary), then display the signature to send in `Fin`.
    Sign {
        /// Firmware file to normalize then sign.
        file: PathBuf,
        /// Maximum size: bytes without suffix, or o/k/m suffix (e.g. 512o, 64k, 2m).
        /// k = 1024 bytes, m = 1048576 bytes; default: 1m.
        #[arg(long = "max_size", default_value = "1m")]
        max_size: String,
        /// Ed25519 private key in hex (64 characters).
        #[arg(long)]
        key: String,
    },
}

/// Resolve the target: `--addr`/`--port`, otherwise env `ota_adresse`/`ota_port`
/// (or `OTA_ADRESSE`/`OTA_PORT`), otherwise `[env]` of `.cargo/config.toml`.
fn target(addr: Option<String>, port: Option<u16>) -> Result<TargetConfig, String> {
    resolve_target_config(addr, port)
}

/// Convert a size with optional suffix to a byte count.
///
/// # Parameters
/// - `value`: integer optionally followed by `o`, `k`, or `m`.
///
/// # Return
/// Returns the size in bytes, with `k` equal to 1024 bytes and `m` to 1024².
///
/// # Errors
/// Returns an error if the number, suffix, or conversion is invalid.
fn parse_max_image_size(value: &str) -> Result<usize, String> {
    let (digits, multiplier) = match value.as_bytes().last().copied() {
        Some(b'o' | b'O') => (&value[..value.len() - 1], 1),
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1024),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1024 * 1024),
        _ => (value, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid --max_size size: {value} (use an integer with o, k, or m suffix)"
        ));
    }
    let size = digits
        .parse::<usize>()
        .map_err(|_| format!("--max_size size out of range: {value}"))?;
    size.checked_mul(multiplier)
        .ok_or_else(|| format!("--max_size size out of range: {value}"))
}

/// Create a key file without overwriting an existing file.
///
/// # Parameters
/// - `path`: path of the file to create.
/// - `contents`: key encoded in hexadecimal.
/// - `private`: apply private permissions on Unix systems.
///
/// # Return
/// Returns `Ok(())` if the file was written and synced.
///
/// # Errors
/// Returns an error if the file exists, cannot be written, or if a partial
/// file cannot be cleaned up.
fn write_new_key_file(path: &Path, contents: &str, private: bool) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .map_err(|error| format!("creating {}: {error}", path.display()))?;
    let write_result = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    // Remove partial output so it is not mistaken for a valid key.
    if let Err(error) = write_result {
        drop(file);
        let message = format!("writing {}: {error}", path.display());
        return match std::fs::remove_file(path) {
            Ok(()) => Err(message),
            Err(cleanup_error) => Err(format!(
                "{message}; cannot clean up incomplete file: {cleanup_error}"
            )),
        };
    }
    Ok(())
}

/// Save both keys in the requested directory without replacing existing keys.
///
/// # Parameters
/// - `directory`: directory where to create `private.key` and `public.key`.
/// - `keypair`: Ed25519 pair to save.
///
/// # Return
/// Returns `Ok(())` if both files are created.
///
/// # Errors
/// Returns an error if the directory or a file cannot be created, or if a
/// key already exists.
fn save_keypair(directory: &Path, keypair: &sign::KeyPair) -> Result<(), String> {
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("creating {}: {error}", directory.display()))?;
    let private_path = directory.join(PRIVATE_KEY_FILE);
    let public_path = directory.join(PUBLIC_KEY_FILE);
    let private_hex = sign::signing_key_to_hex(&keypair.signing_key);
    let public_hex = sign::verifying_key_to_hex(&keypair.verifying_key);
    write_new_key_file(&private_path, &private_hex, true)?;
    // Remove the new private key if saving the public key fails.
    if let Err(error) = write_new_key_file(&public_path, &public_hex, false) {
        return match std::fs::remove_file(&private_path) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(format!(
                "{error}; cannot clean up {}: {cleanup_error}",
                private_path.display()
            )),
        };
    }
    Ok(())
}

/// Read a key file, distinguishing its absence from read errors.
///
/// # Parameters
/// - `path`: path of the file to read.
///
/// # Return
/// Returns the file content or `None` if it does not exist.
///
/// # Errors
/// Returns an error if the file exists but cannot be read as text.
fn read_optional_key_file(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("reading {}: {error}", path.display())),
    }
}

/// Load the local private key after verifying the saved pair.
///
/// # Parameters
/// - `directory`: directory containing `private.key` and `public.key`.
///
/// # Return
/// Returns the hex-encoded private key, or `None` if both keys are missing.
///
/// # Errors
/// Returns an error if only one key is missing, if a key is invalid, or if
/// the public and private keys do not match.
fn load_local_signing_key(directory: &Path) -> Result<Option<String>, String> {
    let private_path = directory.join(PRIVATE_KEY_FILE);
    let public_path = directory.join(PUBLIC_KEY_FILE);
    let private_hex = read_optional_key_file(&private_path)?;
    let public_hex = read_optional_key_file(&public_path)?;
    // A partial pair is an error, never an excuse to flash without signature.
    match (private_hex, public_hex) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(format!("public key missing: {}", public_path.display())),
        (None, Some(_)) => Err(format!("private key missing: {}", private_path.display())),
        (Some(private_hex), Some(public_hex)) => {
            let private_key = sign::signing_key_from_hex(&private_hex)
                .map_err(|error| format!("{} : {error}", private_path.display()))?;
            let expected_public = sign::verifying_key_to_hex(&private_key.verifying_key());
            if !expected_public.eq_ignore_ascii_case(public_hex.trim()) {
                return Err(format!(
                    "keys {} and {} do not match",
                    private_path.display(),
                    public_path.display()
                ));
            }
            Ok(Some(private_hex.trim().to_owned()))
        }
    }
}

/// Choose the flash key or explicitly disable secure mode.
///
/// # Parameters
/// - `explicit_key`: private key provided by `--key`, if present.
/// - `force_insecure`: request to not sign the transfer.
/// - `directory`: local key pair directory.
///
/// # Return
/// Returns the key to use, or `None` for an insecure transfer.
///
/// # Errors
/// Returns an error if `--key` is combined with `--insecure` or if the local
/// pair is invalid.
fn resolve_flash_signing_key(
    explicit_key: Option<&str>,
    force_insecure: bool,
    directory: &Path,
) -> Result<Option<String>, String> {
    if force_insecure {
        return if explicit_key.is_some() {
            Err("--insecure cannot be combined with --key".into())
        } else {
            Ok(None)
        };
    }
    match explicit_key {
        Some(key) => Ok(Some(key.to_owned())),
        None => load_local_signing_key(directory),
    }
}

/// Build a client connected to the target.
fn client(cfg: &TargetConfig) -> Result<BlNetClient, ClientError> {
    let target = cfg.socket_addr()?;
    BlNetClient::new(target)
}

/// Prepare a decoded line with its number aligned to five characters.
///
/// # Parameters
/// - `seq`: sequence number assigned by the firmware.
/// - `line`: decoded `defmt` message, possibly ANSI-colored.
///
/// # Return
/// Returns the right-aligned number, the `|` separator, and the intact message.
fn format_decoded_log(seq: u32, line: &str) -> String {
    format!("{seq:>5} | {line}")
}

/// Label width for progress bars: "Flash" (5 characters) and "Swap" (4) are
/// padded to this width so the bars start at the same column.
const LABEL_WIDTH: usize = 5;

/// Display a bounded progress bar and flush standard output.
///
/// The current line is erased (`\r` + ANSI `2K` sequence) before drawing:
/// a bar can thus replace a longer line (OTA status) without leaving
/// residue. The label is padded to [`LABEL_WIDTH`] characters so all bars
/// (Flash, Swap) are vertically aligned.
///
/// # Parameters
/// - `label`: step name displayed before the bar.
/// - `completed`: current progress.
/// - `total`: total progress.
/// - `detail`: additional text displayed after the percentage.
///
/// # Return
/// Returns `Ok(())` if the update is written and flushed.
///
/// # Errors
/// Returns the write or flush error of standard output.
fn render_progress(label: &str, completed: u128, total: u128, detail: &str) -> io::Result<()> {
    const WIDTH: u128 = 30;
    let denominator = total.max(1);
    let bounded = completed.min(total);
    let percent = bounded.saturating_mul(100) / denominator;
    let filled = percent * WIDTH / 100;
    let mut output = io::stdout().lock();
    write!(output, "\r\x1b[2K{label:<LABEL_WIDTH$} [")?;
    for position in 0..WIDTH {
        write!(output, "{}", if position < filled { '=' } else { ' ' })?;
    }
    write!(output, "] {percent:3}% {detail}")?;
    output.flush()
}

/// Display an OTA status line that **replaces itself**: the current line is
/// erased (`\r` + ANSI `2K`) then rewritten, so successive statuses do not
/// pile up. The swap bar will then take over on this same line via
/// [`render_progress`].
///
/// # Parameters
/// - `msg`: status text to display.
///
/// # Return
/// Returns `Ok(())` if the line is written and flushed.
///
/// # Errors
/// Returns the write or flush error of standard output.
fn render_status_line(msg: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    write!(output, "\r\x1b[2K{msg}")?;
    output.flush()
}

/// Resolve the explicit decoding ELF or its neighbor without `.bin` extension.
///
/// # Parameters
/// - `firmware`: path of the raw binary sent via OTA.
/// - `elf`: explicitly provided ELF path, if it exists.
///
/// # Return
/// Returns the explicit ELF or the existing neighboring file, otherwise `None`.
fn resolve_flash_elf(firmware: &Path, elf: Option<&Path>) -> Option<PathBuf> {
    if let Some(elf) = elf {
        return Some(elf.to_path_buf());
    }
    if firmware
        .extension()
        .is_some_and(|extension| extension == "bin")
    {
        let candidate = firmware.with_extension("");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Build the optional `defmt` decoder for a flash.
///
/// A missing or broken `.defmt` section must never block a flash: the decoder
/// is only mandatory when the user explicitly requested it (`--elf` combined
/// with `--log`). In every other case a warning is emitted and the logs will
/// be displayed raw (undecoded).
///
/// # Parameters
/// - `elf_path`: candidate ELF file (explicit `--elf`, flashed ELF, or
///   neighbor of a `.bin`).
/// - `log_requested`: `true` if `--log` was passed.
/// - `elf_explicit`: `true` if the user passed `--elf`.
///
/// # Return
/// - `Ok(Some(decoder))` if the ELF carries a usable defmt table.
/// - `Ok(None)` if there is no ELF or if the decoder is optional and failed.
///
/// # Errors
/// Returns an error only if the decoder was explicitly requested (`--elf`
/// with `--log`) and cannot be built from the given file.
fn resolve_log_decoder(
    elf_path: Option<&Path>,
    log_requested: bool,
    elf_explicit: bool,
) -> Result<Option<LogDecoder>, String> {
    let Some(path) = elf_path else {
        return Ok(None);
    };
    match LogDecoder::from_elf_file(path) {
        Ok(decoder) => Ok(Some(decoder)),
        Err(error) => {
            if log_requested && elf_explicit {
                // The user explicitly asked for decoded logs from this file:
                // surface the failure instead of silently degrading.
                Err(format!(
                    "cannot build defmt decoder from {}: {error}",
                    path.display()
                ))
            } else {
                eprintln!(
                    "warning: no defmt decoder from {} ({error}); logs will be displayed raw",
                    path.display()
                );
                Ok(None)
            }
        }
    }
}

/// Wait for the firmware to return after the swap, then confirm its OTA boot.
///
/// # Parameters
/// - `client`: UDP client keeping the same source port during OTA.
/// - `timeout`: maximum wait delay for the new firmware.
/// - `require_pending`: if true, only accept the new firmware's swap marker.
///
/// # Return
/// Returns `Ok(())` after `Validate` acknowledgement.
///
/// # Errors
/// Returns an error if the boot is not validated before the deadline, if the
/// delay cannot be represented, or if the UDP transport returns an error
/// other than a timeout.
fn wait_for_boot_and_validate(
    client: &mut BlNetClient,
    timeout: Duration,
    require_pending: bool,
) -> Result<(), String> {
    if timeout.is_zero() {
        return Err("wait delay must be greater than zero".into());
    }

    // Let the current application finish its reset before the first attempt,
    // to avoid wrongly validating the old image.
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "wait delay is too large".to_string())?;
    let started = Instant::now();
    let reset_settle = Duration::from_secs(1).min(timeout);
    render_progress(
        "Swap",
        0,
        timeout.as_millis(),
        &format!("0.0/{:.1} s", timeout.as_secs_f64()),
    )
    .map_err(|error| format!("progress display: {error}"))?;
    std::thread::sleep(reset_settle);

    // Short attempts allow waiting for a long flash swap without preventing
    // the new application from receiving Validate in its window.
    let attempt_timeout = Duration::from_millis(500);
    let retry_delay = Duration::from_millis(500);
    client.set_handshake(attempt_timeout, 1);
    loop {
        let elapsed = started.elapsed();
        render_progress(
            "Swap",
            elapsed.as_millis(),
            timeout.as_millis(),
            &format!(
                "{:.1}/{:.1} s",
                elapsed.as_secs_f64(),
                timeout.as_secs_f64()
            ),
        )
        .map_err(|error| format!("progress display: {error}"))?;
        if Instant::now() >= deadline {
            println!();
            break;
        }
        let validation = if require_pending {
            client
                .validate_boot_if_pending()
                .and_then(|pending| pending.then_some(()).ok_or(ClientError::Timeout))
        } else {
            client.validate_boot()
        };
        match validation {
            Ok(()) => {
                println!();
                return Ok(());
            }
            Err(error)
                if matches!(&error, ClientError::Timeout)
                    || matches!(
                        &error,
                        ClientError::Io(io_error)
                            if matches!(
                                io_error.kind(),
                                std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::WouldBlock
                            )
                    ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    println!();
                    break;
                }
                std::thread::sleep(retry_delay.min(remaining));
            }
            Err(error) => {
                println!();
                return Err(format!("boot validation: {error}"));
            }
        }
    }

    Err(format!(
        "transfer complete, but the firmware did not respond to Validate after {} s",
        timeout.as_secs()
    ))
}

/// Estimate the swap wait duration from the flash duration.
///
/// The margin corresponds to three times the transfer duration, plus 60
/// seconds for reset and network initialization.
///
/// # Parameters
/// - `transfer_duration`: time elapsed during the OTA transfer.
///
/// # Return
/// Returns the estimated delay without a fixed cap.
fn estimated_boot_wait(transfer_duration: Duration) -> Duration {
    transfer_duration
        .saturating_mul(3)
        .saturating_add(Duration::from_secs(60))
}

/// Open a log session and display frames until Ctrl-C.
///
/// # Parameters
/// - `client`: client connected to the board.
/// - `decoder`: optional `defmt` decoder.
/// - `heading`: line announcing the image whose logs are read.
///
/// # Errors
/// Returns an error if the log session cannot be opened or read.
fn stream_logs(
    client: &mut BlNetClient,
    decoder: Option<&LogDecoder>,
    heading: &str,
) -> Result<(), String> {
    println!("{heading}");
    let mut tracker = LogTracker::new();
    client
        .read_logs(Duration::ZERO, Duration::from_secs(1), &mut |frame| {
            let missing = tracker.push(frame.seq);
            if !missing.is_empty() {
                println!("  [loss] missing seqs: {missing:?}");
            }
            match decoder {
                Some(decoder) => match decoder.decode_line(frame) {
                    Ok(line) if !line.is_empty() => {
                        println!("  {}", format_decoded_log(frame.seq, &line))
                    }
                    _ => println!("  {frame}"),
                },
                None => println!("  {frame}"),
            }
        })
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Flash the binary, wait for its swap, and read logs on demand.
///
/// # Parameters
/// - `cmd`: arguments of the `flash` subcommand.
///
/// # Return
/// Returns `Ok(())` after flash and validation, or after log reading ends
/// if enabled.
///
/// # Errors
/// Returns a configuration, transfer, decoding, or boot validation error.
fn cmd_flash(cmd: &Cmd) -> Result<(), String> {
    let Cmd::Flash {
        file,
        max_size,
        elf,
        addr,
        port,
        chunk,
        retransmit_ms,
        fin_ack_timeout_ms,
        max_retries,
        key,
        insecure,
        log,
        boot_timeout_s,
    } = cmd
    else {
        return Err("unexpected command".into());
    };
    let max_size = parse_max_image_size(max_size)?;
    if boot_timeout_s == &Some(0) {
        return Err("--boot-timeout-s delay must be greater than zero".into());
    }
    let key_hex = resolve_flash_signing_key(key.as_deref(), *insecure, Path::new(KEY_DIRECTORY))?;
    let cfg = target(addr.clone(), *port)?;
    let source = std::fs::read(file).map_err(|e| format!("reading {}: {e}", file.display()))?;
    let (fw, format) = detect_and_normalize(&source, max_size, file)?;
    if fw.is_empty() {
        return Err(format!("empty firmware: {}", file.display()));
    }
    let elf_path = elf
        .clone()
        .or_else(|| (format == FirmwareFormat::Elf32).then(|| file.clone()))
        .or_else(|| resolve_flash_elf(file, None));
    // The decoder is optional: a flash must never be blocked by a missing
    // .defmt section (see resolve_log_decoder).
    let decoder = resolve_log_decoder(elf_path.as_deref(), *log, elf.is_some())?;
    let mut opts = FlashOptions {
        chunk_size: *chunk,
        retransmit: Duration::from_millis(*retransmit_ms),
        fin_ack_timeout: Duration::from_millis(*fin_ack_timeout_ms),
        max_retries: *max_retries,
        ..Default::default()
    };
    if let Some(key_hex) = key_hex.as_deref() {
        // The signed digest covers exactly the normalized bytes sent.
        let sk = sign::signing_key_from_hex(key_hex).map_err(|e| e.to_string())?;
        let sig = sign::sign_bytes(&sk, &fw);
        println!("Ed25519 signature: {}", hex::encode(sig));
        println!(
            "Associated public key: {}",
            sign::verifying_key_to_hex(&sk.verifying_key())
        );
        opts.secure = true;
        opts.signature = Some(sig);
    } else if *insecure {
        println!("Insecure mode forced with --insecure.");
    } else {
        println!("No key pair found in {KEY_DIRECTORY}/: insecure flash.");
    }
    opts.validate().map_err(|e| e.to_string())?;
    let mut client = client(&cfg).map_err(|e| e.to_string())?;
    println!(
        "Flashing {} ({}; {} bytes) to {}:{} ...",
        file.display(),
        format.label(),
        fw.len(),
        cfg.addr,
        cfg.port
    );
    let mut progress_error = None;
    let mut status_error = None;
    // Global update time: flash + crc + swap.
    let global_started = Instant::now();
    // Phase bounds, captured during the flash:
    // - `transfer_end`: last acknowledged chunk (bar at 100%) = end of the
    //   transfer proper;
    // - `rebooting_at`: reception of the `Rebooting` status = end of the
    //   verification phase (crc) and start of the swap.
    let transfer_end = Cell::new(None::<Instant>);
    let rebooting_at = Cell::new(None::<Instant>);
    let flash_result = {
        let transfer_end = &transfer_end;
        let rebooting_at = &rebooting_at;
        // The first status ends the flash bar line to display on its own
        // line; subsequent statuses replace each other on this same line
        // (render_status_line).
        let mut status_started = false;
        let mut on_progress = |completed: usize, total: usize| {
            if progress_error.is_none() {
                let detail = format!("{completed}/{total} bytes");
                progress_error =
                    render_progress("Flash", completed as u128, total as u128, &detail)
                        .err()
                        .map(|error| error.to_string());
                if completed == total {
                    transfer_end.set(Some(Instant::now()));
                }
            }
        };
        let mut on_status = |status: OtaStatus| {
            if status_error.is_some() {
                return;
            }
            if status == OtaStatus::Rebooting {
                rebooting_at.set(Some(Instant::now()));
            }
            let msg = match status {
                OtaStatus::Received => "firmware reception complete",
                OtaStatus::Verifying => "CRC/signature verification in progress...",
                OtaStatus::Verified => "CRC/signature valid, swap marked",
                OtaStatus::Invalid => "CRC/signature wrong, update rejected",
                OtaStatus::Rebooting => "imminent swap to switch to the new version",
            };
            if !status_started {
                println!();
                status_started = true;
            }
            status_error = render_status_line(&format!("[OTA status] {msg}"))
                .err()
                .map(|error| error.to_string());
        };
        client.flash_with_progress(&fw, &opts, &mut |_| {}, &mut on_progress, &mut on_status)
    };
    let flash_returned = Instant::now();
    // Phase bounds with fallback to the flash return (old firmware without
    // statuses, or lost Rebooting status): phases remain consistent and
    // their sum equals the total time.
    let transfer_end_at = transfer_end.get().unwrap_or(flash_returned);
    let crc_end_at = rebooting_at.get().unwrap_or(flash_returned);
    let flash_elapsed = transfer_end_at.saturating_duration_since(global_started);
    let crc_elapsed = crc_end_at.saturating_duration_since(transfer_end_at);
    let boot_wait =
        boot_timeout_s.map_or_else(|| estimated_boot_wait(flash_elapsed), Duration::from_secs);

    // The report is only displayed after boot validation, under the swap
    // bar, with phase details (flash + crc + swap).
    let report = match flash_result {
        Ok(report) => {
            if let Some(warning) = report.warning {
                println!();
                println!("Board warning: {warning}");
            }
            Some(report)
        }
        Err(ClientError::SameFirmware) => {
            println!();
            println!("Firmware already active: no bytes sent, flash cancelled.");
            if *log {
                stream_logs(
                    &mut client,
                    decoder.as_ref(),
                    "Active firmware logs (Ctrl-C to stop):",
                )?;
            }
            return Ok(());
        }
        Err(ClientError::FinTimeout) => {
            // End the open line (bar or status) before the message.
            println!();
            eprintln!("Final Fin ACK not received; searching for swap to validate the image...");
            None
        }
        Err(error) => {
            println!();
            return Err(error.to_string());
        }
    };

    // The swap bar replaces the current status line (same line, erased then
    // rewritten by render_progress).
    wait_for_boot_and_validate(&mut client, boot_wait, report.is_none())?;
    let global_elapsed = global_started.elapsed();
    // "swap" phase = from the Rebooting status (end of verification) to the
    // Validate acknowledgement: the three phases thus partition exactly the
    // total time.
    let reboot_elapsed = global_elapsed
        .saturating_sub(flash_elapsed)
        .saturating_sub(crc_elapsed);

    let breakdown = format!(
        "{:.1} s total (flash {:.1} s + crc {:.1} s + swap {:.1} s)",
        global_elapsed.as_secs_f64(),
        flash_elapsed.as_secs_f64(),
        crc_elapsed.as_secs_f64(),
        reboot_elapsed.as_secs_f64()
    );
    match report {
        Some(report) => println!(
            "flash OK: {} bytes in {} chunks ({} retries{}) — {}",
            report.bytes,
            report.chunks,
            report.retries,
            if report.fallback_used {
                ", fallback 512 B"
            } else {
                ""
            },
            breakdown
        ),
        None => println!(
            "firmware swapped and boot validated (final Fin ACK lost) — {}",
            breakdown
        ),
    }

    if let Some(error) = progress_error {
        return Err(format!("progress display: {error}"));
    }
    if let Some(error) = status_error {
        return Err(format!("status display: {error}"));
    }

    if *log {
        stream_logs(
            &mut client,
            decoder.as_ref(),
            "New firmware logs (Ctrl-C to stop):",
        )?;
    }
    Ok(())
}

fn cmd_logs(cmd: &Cmd) -> Result<(), String> {
    let Cmd::Logs {
        addr,
        port,
        duration,
        elf,
    } = cmd
    else {
        return Err("unexpected command".into());
    };
    let cfg = target(addr.clone(), *port)?;
    let mut client = client(&cfg).map_err(|e| e.to_string())?;
    let decoder = match elf {
        Some(p) => Some(LogDecoder::from_elf_file(p).map_err(|e| e.to_string())?),
        None => None,
    };
    let dur = Duration::from_secs(*duration);
    println!("Reading logs from {}:{} ...", cfg.addr, cfg.port);
    let mut tracker = LogTracker::new();
    let n = client.read_logs(dur, Duration::from_secs(1), &mut |frame| {
        let missing = tracker.push(frame.seq);
        if !missing.is_empty() {
            println!("  [loss] missing seqs: {missing:?}");
        }
        match &decoder {
            Some(dec) => match dec.decode_line(frame) {
                Ok(line) if !line.is_empty() => {
                    println!("  {}", format_decoded_log(frame.seq, &line))
                }
                _ => println!("  {frame}"),
            },
            None => println!("  {frame}"),
        }
    });
    match n {
        Ok(n) => {
            println!("{n} log frames received.");
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn cmd_validate(cmd: &Cmd) -> Result<(), String> {
    let Cmd::Validate { addr, port } = cmd else {
        return Err("unexpected command".into());
    };
    let cfg = target(addr.clone(), *port)?;
    let mut client = client(&cfg).map_err(|e| e.to_string())?;
    client.validate_boot().map_err(|e| e.to_string())?;
    println!(
        "Boot validated (Validate acknowledged) for {}:{}",
        cfg.addr, cfg.port
    );
    Ok(())
}

/// Generate and save an Ed25519 pair in the local `bl_key/` directory.
///
/// # Parameters
/// None.
///
/// # Return
/// Returns `Ok(())` after creating the private and public files.
///
/// # Errors
/// Returns an error if the directory or keys cannot be saved.
fn cmd_keygen() -> Result<(), String> {
    let kp = sign::generate_keypair();
    let directory = Path::new(KEY_DIRECTORY);
    save_keypair(directory, &kp)?;
    println!("Ed25519 key pair saved in {}.", directory.display());
    println!(
        "Private key: {} (do not share).",
        directory.join(PRIVATE_KEY_FILE).display()
    );
    println!(
        "Public key: {} (to integrate into secure firmware).",
        directory.join(PUBLIC_KEY_FILE).display()
    );
    Ok(())
}

fn cmd_sign(cmd: &Cmd) -> Result<(), String> {
    let Cmd::Sign {
        file,
        max_size,
        key,
    } = cmd
    else {
        return Err("unexpected command".into());
    };
    let max_size = parse_max_image_size(max_size)?;
    let sk = sign::signing_key_from_hex(key).map_err(|e| e.to_string())?;
    let source =
        std::fs::read(file).map_err(|error| format!("reading {}: {error}", file.display()))?;
    let (firmware, _) = detect_and_normalize(&source, max_size, file)?;
    let sig = sign::sign_bytes(&sk, &firmware);
    println!("{}", hex::encode(sig));
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().collect();
    // cargo invokes an external runner as `cargo-bl-net bl-net ...`: ignore
    // the subcommand name if present in first position (with the
    // `cargo bl-net` alias, this prefix is not present).
    if args
        .get(1)
        .is_some_and(|a| a == "bl-net" || a == "cargo-bl-net")
    {
        args.remove(1);
    }
    let cli = Cli::parse_from(args);
    let r = match &cli.cmd {
        Cmd::Flash { .. } => cmd_flash(&cli.cmd),
        Cmd::Logs { .. } => cmd_logs(&cli.cmd),
        Cmd::Validate { .. } => cmd_validate(&cli.cmd),
        Cmd::Keygen => cmd_keygen(),
        Cmd::Sign { .. } => cmd_sign(&cli.cmd),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{format_decoded_log, Cli, Cmd};
    use clap::Parser;
    use std::time::Duration;

    /// Verify that log reading is unlimited by default.
    #[test]
    fn logs_duration_defaults_to_infinite() {
        let cli = Cli::try_parse_from(["cargo-bl-net", "logs", "--addr", "127.0.0.1"])
            .expect("parse CLI");
        let Cmd::Logs { duration, .. } = cli.cmd else {
            panic!("expected logs command");
        };
        assert_eq!(duration, 0);
    }

    /// Verify that the sequencer and ANSI sequences are preserved.
    #[test]
    fn decoded_log_includes_sequence_and_keeps_color_codes() {
        let colored = "\x1b[32mINFO\x1b[0m relay enabled";

        assert_eq!(
            format_decoded_log(0, colored),
            "    0 | \x1b[32mINFO\x1b[0m relay enabled"
        );
    }

    /// Verify that the largest sequence number is displayed without truncation.
    #[test]
    fn decoded_log_formats_max_sequence() {
        assert_eq!(
            format_decoded_log(u32::MAX, "WARN sensor timeout"),
            "4294967295 | WARN sensor timeout"
        );
    }

    /// Verify priority, automatic, and absent ELF file resolution.
    #[test]
    fn flash_elf_resolution_handles_explicit_neighbor_and_missing_paths() {
        let firmware =
            std::env::temp_dir().join(format!("cargo-bl-net-elf-test-{}.bin", std::process::id()));
        let neighbor = firmware.with_extension("");
        let explicit =
            std::env::temp_dir().join(format!("cargo-bl-net-elf-explicit-{}", std::process::id()));

        assert_eq!(
            super::resolve_flash_elf(&firmware, Some(&explicit)),
            Some(explicit.clone())
        );
        assert_eq!(super::resolve_flash_elf(&firmware, None), None);

        std::fs::write(&neighbor, b"elf").expect("write neighbor ELF");
        assert_eq!(
            super::resolve_flash_elf(&firmware, None),
            Some(neighbor.clone())
        );
        assert_eq!(
            super::resolve_flash_elf(&neighbor, None),
            None,
            "a file without .bin extension is not resolved automatically"
        );
        std::fs::remove_file(neighbor).expect("remove neighbor ELF");
    }

    /// Verify that a broken/missing .defmt section never blocks a flash
    /// unless the decoder was explicitly requested (--elf with --log).
    #[test]
    fn log_decoder_resolution_is_optional_unless_explicit() {
        // Minimal 64-bit ELF header without any .defmt section.
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf[4] = 2; // 64 bits
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        let path =
            std::env::temp_dir().join(format!("cargo-bl-net-decoder-test-{}", std::process::id()));
        std::fs::write(&path, &elf).expect("write minimal ELF");

        // No ELF at all: no decoder, no error.
        assert!(super::resolve_log_decoder(None, true, true)
            .expect("no elf")
            .is_none());
        // Auto-resolved ELF without .defmt: warning + None, never an error,
        // even with --log (the flash must proceed).
        assert!(super::resolve_log_decoder(Some(&path), false, false)
            .expect("optional decoder")
            .is_none());
        assert!(super::resolve_log_decoder(Some(&path), true, false)
            .expect("auto elf with --log stays optional")
            .is_none());
        // Explicitly requested decoder (--elf + --log): the failure surfaces.
        assert!(super::resolve_log_decoder(Some(&path), true, true).is_err());
        // Explicit --elf without --log: the decoder is unused, no error.
        assert!(super::resolve_log_decoder(Some(&path), false, true)
            .expect("explicit elf without --log")
            .is_none());

        std::fs::remove_file(&path).expect("remove minimal ELF");
    }

    /// Verify distinct key saving, reloading, and private protection.
    #[test]
    fn keypair_is_persisted_separately_and_not_overwritten() {
        let directory =
            std::env::temp_dir().join(format!("cargo-bl-net-keygen-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let keypair = super::sign::generate_keypair();
        let private_hex = super::sign::signing_key_to_hex(&keypair.signing_key);
        let public_hex = super::sign::verifying_key_to_hex(&keypair.verifying_key);

        super::save_keypair(&directory, &keypair).expect("save keypair");
        assert_eq!(
            std::fs::read_to_string(directory.join(super::PRIVATE_KEY_FILE))
                .expect("read private key")
                .trim(),
            private_hex
        );
        assert_eq!(
            std::fs::read_to_string(directory.join(super::PUBLIC_KEY_FILE))
                .expect("read public key")
                .trim(),
            public_hex
        );
        assert_eq!(
            super::load_local_signing_key(&directory).expect("load keypair"),
            Some(private_hex)
        );
        assert!(super::save_keypair(&directory, &keypair).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(directory.join(super::PRIVATE_KEY_FILE))
                .expect("private key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o077, 0);
        }

        std::fs::remove_dir_all(directory).expect("remove key test directory");
    }

    /// Refuse to activate signature when the local pair is incomplete or
    /// inconsistent.
    #[test]
    fn local_signing_key_requires_both_matching_files() {
        let directory =
            std::env::temp_dir().join(format!("cargo-bl-net-keypair-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create key test directory");
        assert_eq!(
            super::load_local_signing_key(&directory).expect("empty key directory"),
            None
        );

        let first = super::sign::generate_keypair();
        let second = super::sign::generate_keypair();
        let private_path = directory.join(super::PRIVATE_KEY_FILE);
        let public_path = directory.join(super::PUBLIC_KEY_FILE);
        std::fs::write(
            &private_path,
            super::sign::signing_key_to_hex(&first.signing_key),
        )
        .expect("write private key");
        assert!(super::load_local_signing_key(&directory).is_err());

        std::fs::write(
            &public_path,
            super::sign::verifying_key_to_hex(&second.verifying_key),
        )
        .expect("write mismatched public key");
        assert!(super::load_local_signing_key(&directory).is_err());

        std::fs::remove_file(private_path).expect("remove private key");
        assert!(super::load_local_signing_key(&directory).is_err());
        std::fs::remove_dir_all(directory).expect("remove key test directory");
    }

    /// Verify that `--insecure` ignores local keys and refuses `--key`.
    #[test]
    fn insecure_override_skips_local_keys_and_conflicts_with_explicit_key() {
        let directory =
            std::env::temp_dir().join(format!("cargo-bl-net-insecure-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create key test directory");
        std::fs::write(directory.join(super::PRIVATE_KEY_FILE), "incomplete key")
            .expect("write incomplete private key");

        assert_eq!(
            super::resolve_flash_signing_key(None, true, &directory).expect("force insecure"),
            None
        );
        assert!(super::resolve_flash_signing_key(None, false, &directory).is_err());
        assert!(super::resolve_flash_signing_key(Some("explicit"), true, &directory).is_err());
        assert_eq!(
            super::resolve_flash_signing_key(Some("explicit"), false, &directory)
                .expect("explicit key"),
            Some("explicit".to_owned())
        );

        std::fs::remove_dir_all(directory).expect("remove key test directory");
    }

    /// Verify suffixes, default value, and invalid sizes.
    #[test]
    fn max_image_size_parses_units_and_rejects_invalid_values() {
        assert_eq!(super::parse_max_image_size("1o"), Ok(1));
        assert_eq!(super::parse_max_image_size("2k"), Ok(2 * 1024));
        assert_eq!(
            super::parse_max_image_size("1m"),
            Ok(super::image::DEFAULT_MAX_IMAGE_SIZE)
        );
        assert_eq!(super::parse_max_image_size("2048"), Ok(2048));
        assert_eq!(super::parse_max_image_size("3K"), Ok(3 * 1024));
        assert!(super::parse_max_image_size("").is_err());
        assert!(super::parse_max_image_size("1g").is_err());
        assert!(super::parse_max_image_size(&format!("{}k", usize::MAX)).is_err());
    }

    /// Verify default estimation and keep the old timeout alias.
    #[test]
    fn flash_defaults_to_auto_validate_and_accepts_legacy_timeout_alias() {
        let cli =
            Cli::try_parse_from(["cargo-bl-net", "flash", "firmware.bin"]).expect("parse CLI");
        let Cmd::Flash {
            boot_timeout_s,
            max_size,
            ..
        } = cli.cmd
        else {
            panic!("expected flash command");
        };
        assert_eq!(boot_timeout_s, None);
        assert_eq!(max_size, "1m");

        let cli =
            Cli::try_parse_from(["cargo-bl-net", "flash", "firmware.bin", "--max_size", "2k"])
                .expect("parse max_size");
        let Cmd::Flash { max_size, .. } = cli.cmd else {
            panic!("expected flash command");
        };
        assert_eq!(max_size, "2k");

        let cli = Cli::try_parse_from([
            "cargo-bl-net",
            "flash",
            "firmware.bin",
            "--reboot-wait-s",
            "30",
        ])
        .expect("parse legacy timeout alias");
        let Cmd::Flash { boot_timeout_s, .. } = cli.cmd else {
            panic!("expected flash command");
        };
        assert_eq!(boot_timeout_s, Some(30));

        let cli = Cli::try_parse_from([
            "cargo-bl-net",
            "sign",
            "firmware.bin",
            "--key",
            "key",
            "--max_size",
            "4k",
        ])
        .expect("parse sign max_size");
        let Cmd::Sign { max_size, .. } = cli.cmd else {
            panic!("expected sign command");
        };
        assert_eq!(max_size, "4k");
    }

    /// Verify estimation without a fixed cap.
    #[test]
    fn estimated_boot_wait_has_no_fixed_cap() {
        let sixty_seconds = Duration::from_secs(60);
        assert_eq!(super::estimated_boot_wait(Duration::ZERO), sixty_seconds);
        assert_eq!(
            super::estimated_boot_wait(Duration::from_secs(30)),
            Duration::from_secs(150)
        );
        assert_eq!(
            super::estimated_boot_wait(Duration::from_secs(100)),
            Duration::from_secs(360)
        );
        assert_eq!(super::estimated_boot_wait(Duration::MAX), Duration::MAX);
    }

    /// Verify that log tracking after Validate is disabled unless opted in.
    #[test]
    fn flash_logs_are_opt_in() {
        let cli =
            Cli::try_parse_from(["cargo-bl-net", "flash", "firmware.bin"]).expect("parse CLI");
        let Cmd::Flash { log, insecure, .. } = cli.cmd else {
            panic!("expected flash command");
        };
        assert!(!log);
        assert!(!insecure);

        let cli = Cli::try_parse_from(["cargo-bl-net", "flash", "firmware.bin", "--log"])
            .expect("parse flash --log");
        let Cmd::Flash { log, .. } = cli.cmd else {
            panic!("expected flash command");
        };
        assert!(log);

        let cli = Cli::try_parse_from(["cargo-bl-net", "flash", "firmware.bin", "--insecure"])
            .expect("parse flash --insecure");
        let Cmd::Flash { insecure, .. } = cli.cmd else {
            panic!("expected flash command");
        };
        assert!(insecure);
    }

    /// Verify that zero delay is rejected without attempting to contact the board.
    #[test]
    fn boot_validation_rejects_zero_timeout() {
        let target = "127.0.0.1:9".parse().expect("parse target");
        let mut client = fw_flash_lib::BlNetClient::new(target).expect("create client");
        let result =
            super::wait_for_boot_and_validate(&mut client, std::time::Duration::ZERO, false);
        assert!(result.is_err());
    }
}
