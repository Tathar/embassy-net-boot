# embassy-net-boot

`no_std` / `no_alloc` network bootloader crate with OTA firmware update and
`defmt` logging over UDP, built on `embassy-boot` and `embassy-net`.

## Ecosystem

This crate is the **firmware side** of the `embassy-net-boot` ecosystem:

| Crate | Role | Link |
|---|---|---|
| **`embassy-net-boot`** (this crate) | Firmware: OTA server, defmt logs, boot validation | [crates.io](https://crates.io/crates/embassy-net-boot) · [docs.rs](https://docs.rs/embassy-net-boot) |
| **`embassy-net-boot-tools`** | PC tool: flash firmware, read logs, sign images | [crates.io](https://crates.io/crates/embassy-net-boot-tools) · [docs.rs](https://docs.rs/embassy-net-boot-tools) |

The binary protocol is shared: the `protocol` module of this crate is the
normative reference, reused by the PC tool for frame serialization.

## Features

- **`ota`** (default): Reliable ordered transport + firmware update via
  `embassy-boot`
- **`udp-log`** (default): `defmt` logs sent as numbered UDP packets to the
  client
- **`secure`** (default): Ed25519 signature verification of the firmware
  before validation
- **`check`** (optional): Anti-duplicate verification of the active firmware
  before any `Data` packet
- **`defmt`** (optional): Internal logs of the crate itself

## Quick Start

```toml
[dependencies]
embassy-net-boot = "0.1"
```

For a firmware with duplicate-check and without secure mode:

```toml
embassy-net-boot = { version = "0.1", default-features = false, features = ["ota", "udp-log", "check"] }
```

Then flash from your PC with:

```sh
cargo install embassy-net-boot-tools
cargo bl-net flash firmware.bin --addr 192.168.1.50
```

## Protocol

The binary frame format is defined in the `protocol` module (always compiled,
independent of features). See `api.md` for the complete API reference and
`prompt.md` for the design document.

## License

MIT/Apache-2.0
