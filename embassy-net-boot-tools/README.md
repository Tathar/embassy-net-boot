# embassy-net-boot-tools

PC-side tools for communicating with [`embassy-net-boot`](/embassy-net-boot)
firmware: OTA flashing, `defmt` log decoding, and Ed25519 signing over UDP.

## Ecosystem

This crate is the **PC side** of the `embassy-net-boot` ecosystem:

| Crate | Role | Link |
|---|---|---|
| **`embassy-net-boot`** | Firmware: OTA server, defmt logs, boot validation | [crates.io](https://crates.io/crates/embassy-net-boot) · [docs.rs](https://docs.rs/embassy-net-boot) |
| **`embassy-net-boot-tools`** (this crate) | PC tool: flash firmware, read logs, sign images | [crates.io](https://crates.io/crates/embassy-net-boot-tools) · [docs.rs](https://docs.rs/embassy-net-boot-tools) |

## Platform Support

| Platform | Status | Notes |
|---|---|---|
| **Linux** | Fully supported | — |
| **macOS** | Fully supported | — |
| **Windows 10+** | Supported | Use a modern terminal (Windows Terminal, PowerShell 7+, VS Code) for proper progress bar rendering. Private key file permissions (`0o600`) are not enforced on Windows. |

## Installation

```sh
cargo install embassy-net-boot-tools
```

This installs the `cargo-bl-net` binary, usable as:

```sh
cargo bl-net <command> ...
```

## Commands

- `cargo bl-net flash <file>` — Flash firmware (ELF32, Intel HEX, UF2, or raw
  binary) via OTA. The format is imposed by the file extension (`.elf`,
  `.hex`/`.ihex`/`.ihx`, `.uf2`, `.bin`); unknown extensions fall back to
  content detection
- `cargo bl-net logs` — Read `defmt` logs from the board (`--key` /
  `--insecure` accepted, required against a `secure` firmware)
- `cargo bl-net validate` — Validate post-OTA boot (`--key` / `--insecure`
  accepted, required against a `secure` firmware)
- `cargo bl-net restart` — Restart the board (challenge-response
  authentication with a `secure` firmware, direct authorization otherwise)
- `cargo bl-net keygen` — Generate an Ed25519 key pair in `bl_key/`
- `cargo bl-net sign <file> --key <hex>` — Sign a firmware

## Target Configuration

The board address and port are resolved in priority order:

1. `--addr` / `--port` CLI arguments
2. `ota_adresse` / `ota_port` environment variables (uppercase `OTA_ADRESSE` /
   `OTA_PORT` also accepted)
3. `[env]` section of `.cargo/config.toml` files
4. Default port: 4242 (protocol constant)

The Ed25519 private key follows the same resolution chain (see
[Secure Firmware](#secure-firmware-secure-feature)):

1. `--key <hex>` CLI option (`flash`, `logs`, `validate`, `restart`)
2. `ota_key` / `OTA_KEY` environment variables
3. `[env]` section of `.cargo/config.toml` files
4. Local `bl_key/` pair (`private.key` + `public.key`)

`--insecure` skips every source and forces an unsigned transfer (incompatible
with an explicit `--key`).

## Library Usage

```rust
use embassy_net_boot_tools::{BlNetClient, FlashOptions};

let target = "192.168.1.50:4242".parse()?;
let mut client = BlNetClient::new(target)?;
let report = client.flash_file("firmware.bin".as_ref(), &FlashOptions::default())?;
println!("{report}");
```

## Secure Firmware (`secure` feature)

With the `secure` feature compiled into the firmware, the board
authenticates the PC **before opening any session** (`SessionOta`,
`SessionLogs`, `RestartRequest`): it sends a 32-byte `SessionChallenge`, and
the PC must return the Ed25519 signature of the SHA-512 digest of
`challenge || command type`, verified with the public key
compiled into the firmware. The device identifier is not bound into the
signature: with the firmware's `device-id` feature it is enforced by the
payload check before the challenge; without the feature, a PC presenting an
identifier (`--device-id`) is still accepted.

The same private key serves two purposes:

- **Firmware signature**: the `Fin` packet carries the Ed25519 signature of
  the firmware's SHA-512 digest (instead of the global CRC-32).
- **Session authentication**: it answers the `SessionChallenge` when opening
  a session (flash handshake, log session, boot validation, restart).

Without a key, a `secure` firmware refuses the session: the client fails with
`SignatureMissing` **before any byte is transferred** — fail-closed by
design, not a malfunction. After a reset, the authentication state (RAM-only
on the board) is lost: `restart --logs` re-authenticates the new log session
with the same key, and `flash --log` does the same for the post-flash
validation and log sessions.

## Remote restart (`restart`)

Restarts the board over the same UDP socket/port as the other commands
(default 4242). The exchange adapts to the firmware:

- **Non-secure firmware** (trusted network): the restart is authorized
  directly, without key exchange.
- **`secure` firmware**: 6-step challenge-response — the board sends a
  32-byte challenge, the PC returns the Ed25519 signature of the SHA-512
  digest of `challenge || command type`, the board verifies it
  with the public key compiled into the bootloader, acknowledges, waits for
  the PC's final `Ack` (bounded, 2 s — it restarts anyway on timeout), then
  resets.

```sh
# Non-secure firmware (no key needed)
cargo bl-net restart --addr 192.168.1.50

# Secure firmware: key from bl_key/ (or --key <hex>), then display the
# boot logs of the restarted firmware (Ctrl-C to stop)
cargo bl-net restart --addr 192.168.1.50 --logs --elf firmware.elf

# Secure firmware with a device identifier (must match the firmware's
# `device-id` feature configuration, provided to NetBootServer::new)
cargo bl-net restart --addr 192.168.1.50 --device-id deadbeef --logs
```

`--device-id <hex>` is also accepted by `flash`, `logs`, and `validate`: with
the firmware's `device-id` feature enabled, every session-opening request
must carry the identifier, otherwise the board refuses it
(`remote error 9 (BadState)`). Against a firmware **without** the feature,
a presented identifier is ignored and accepted (the signature binds no
identifier).

No log is displayed before the end of the authentication. Errors are
reported cleanly: unreachable firmware (`timeout`), missing acknowledgement,
invalid signature (`remote error 15 (BadSignature)`), missing key against a
secure firmware.

### Challenge derivation and anti-replay (firmware side)

- Challenge = `SHA-512(seed_de_boot || now_ms)[..32]`, where `seed_de_boot`
  is drawn **once** at boot from the hardware TRNG by the application
  (mandatory `NetBootServer::new` parameter) and `now_ms` is the
  embassy-time monotonic clock (`Instant::now()`, fed by the `run()` loop) —
  not an operation counter. The RNG is never solicited per challenge.
- Anti-replay state (seed + clock) lives in RAM only: **no flash write**.
  A new seed at each boot makes challenges non-reproducible across boots;
  the clock (plus the 1/s rate limit) guarantees uniqueness within a session.
- Each challenge is single-use with a 5 s deadline; challenge requests are
  rate-limited to 1/s; invalid signature attempts are rejected and logged.

### Assumptions and accepted risks

- **Entropy source**: the crate is hardware-agnostic, so the application
  provides the boot seed as a mandatory `NetBootServer::new` parameter. It
  must come from the hardware TRNG (or a documented alternative entropy
  source) and be drawn once at boot.
- **Private key in cleartext on the PC**: `bl_key/private.key` is stored
  unencrypted on the PC (permissions `0o600` on Unix). This risk is
  **accepted**: anyone with read access to the file can authenticate a
  restart (and flash firmware in `secure` mode). Protect the file accordingly.
- **Reset mechanism**: the firmware returns `RunExit::RestartRequested`; the
  application performs the actual reset (watchdog or system reset).

### Provisioning the public key in the bootloader

1. `cargo bl-net keygen` generates `bl_key/private.key` (PC side, keep
   secret) and `bl_key/public.key`.
2. Compile the public key (32 bytes, hex in `bl_key/public.key`) into the
   firmware; with the `secure` feature it is a **mandatory
   `NetBootServer::new` parameter**, together with the boot seed drawn once
   from the TRNG: `NetBootServer::new(socket, &PUB_KEY, boot_seed)`.
3. With the `device-id` feature, the device identifier is also a mandatory
   constructor parameter (`NetBootServer::new(socket, &PUB_KEY, boot_seed,
   DEVICE_ID)` — the id is a fixed-size array `&[u8; N]` whose length is
   checked at compile time: 1..=16 bytes, else compilation error E0080);
   pass the same id via `--device-id <hex>` on every command.
4. Handle `RunExit::RestartRequested` from `server.run(...)` by resetting
   the SoC.

## License

MIT/Apache-2.0
