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
- `cargo bl-net logs` — Read `defmt` logs from the board
- `cargo bl-net validate` — Validate post-OTA boot
- `cargo bl-net keygen` — Generate an Ed25519 key pair in `bl_key/`
- `cargo bl-net sign <file> --key <hex>` — Sign a firmware

## Target Configuration

The board address and port are resolved in priority order:

1. `--addr` / `--port` CLI arguments
2. `ota_adresse` / `ota_port` environment variables (uppercase `OTA_ADRESSE` /
   `OTA_PORT` also accepted)
3. `[env]` section of `.cargo/config.toml` files
4. Default port: 4242 (protocol constant)

## Library Usage

```rust
use fw_flash_lib::{BlNetClient, FlashOptions};

let target = "192.168.1.50:4242".parse()?;
let mut client = BlNetClient::new(target)?;
let report = client.flash_file("firmware.bin".as_ref(), &FlashOptions::default())?;
println!("{report}");
```

## License

MIT/Apache-2.0
