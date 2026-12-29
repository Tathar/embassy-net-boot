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
  before validation, and challenge-response authentication of the remote
  restart command (anti-replay by boot seed + embassy-time monotonic clock,
  RAM only)
- **`device-id`** (optional): device identifier verified in every
  session-opening request (`SessionLogs`, `SessionOta`, `RestartRequest`)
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

## Remote restart command

The firmware accepts a PC-triggered restart on the **same UDP socket and
dispatch** as the existing protocol (no dedicated port). With the `secure`
feature, the restart is authenticated by a challenge-response exchange;
without it (trusted network), the restart is authorized directly and the
existing behavior is unchanged.

- **Challenge** = `SHA-512(seed_de_boot || now_ms)[..32]`: the boot seed is
  drawn **once** at boot from the hardware TRNG by the application (mandatory
  `NetBootServer::new` parameter), `now_ms` is the embassy-time monotonic
  clock (`Instant::now()`, fed by the `run()` loop) — not an operation
  counter. Anti-replay state lives in RAM only: **no flash write**.
- **Signature**: the PC signs the SHA-512 digest of
  `challenge || command type` with its Ed25519 private key; the
  firmware verifies it with the public key compiled into the bootloader.
  The device identifier is **not** bound into the signature: a firmware
  without the `device-id` feature cannot know the identifier length, so
  binding it would reject any client presenting an identifier. With the
  feature enabled, the identifier is enforced by the payload check of
  every session-opening request, before any challenge is emitted.
- Each challenge is single-use with a 5 s deadline; challenge requests are
  rate-limited to 1/s; invalid signature attempts are rejected and logged
  (defmt feature).
- After a valid signature, the firmware waits (bounded, 2 s) for the PC's
  acknowledgement so the network stack drains the response, then `run`
  returns `RunExit::RestartRequested`: the caller resets the SoC (watchdog or
  system reset). On timeout, it restarts anyway.

### Provisioning

1. Generate a key pair on the PC: `cargo bl-net keygen` (creates
   `bl_key/private.key` and `bl_key/public.key`).
2. Compile the **public key** into the firmware and draw 32 bytes from the
   hardware TRNG at boot: both are **mandatory `NetBootServer::new`
   parameters** with the `secure` feature —
   `NetBootServer::new(socket, &PUB_KEY, boot_seed)`.
3. With the `device-id` feature, the device identifier is also a mandatory
   constructor parameter: `NetBootServer::new(socket, &PUB_KEY, boot_seed,
   DEVICE_ID)` (or `NetBootServer::new(socket, DEVICE_ID)` without `secure`).
   The identifier is a fixed-size array `&[u8; N]` whose length is checked
   **statically at compile time**: `N` must be in `1..=MAX_DEVICE_ID_LEN`
   (16), otherwise the firmware does not compile (const assertion, error
   E0080) — fail-closed provisioning: the degenerate configuration "feature
   enabled, empty identifier" is impossible, and `new` returns `Self`
   directly (no error path). A caller holding a slice converts it first,
   e.g. `<&[u8; 16]>::try_from(slice)?`.
   Every session-opening request (`SessionLogs`, `SessionOta`,
   `RestartRequest`) must then carry it in its payload; a mismatch is refused
   with `Error::BadState`. Pass the same identifier to the PC tool
   (`--device-id <hex>` on `flash`, `logs`, `validate`, `restart`).
4. Handle `RunExit::RestartRequested` returned by `server.run(...)` by
   resetting the SoC (watchdog or system reset).

### Device identifier (`device-id` feature)

When enabled, the identifier provided at construction is verified in every
session-opening request: `SessionLogs` and `RestartRequest` carry it as their
payload, `SessionOta` carries `[candidate (8 bytes, optional)] || device_id`.
A request without a matching identifier is refused with `Error::BadState`
before any state change. Intra-session frames (`Data`, `Fin`, `Keepalive`,
`Validate`) inherit the verified session. Without the feature, request
payloads are interpreted as before.

Without the `device-id` feature, a client **presenting** an identifier is not
blocked: the payload identifier is ignored (the signature binds no
identifier), and with `check` the candidate is taken as the first 8 payload
bytes (`candidate || device_id` layout), a shorter non-empty payload being a
probe carrying a short identifier. Conversely, with the feature enabled, a
client presenting an **empty** or wrong identifier is refused (`BadState`)
before any challenge.

See `api.md` ("Restart" section) for the complete flow and constants, and the
`embassy-net-boot-tools` README for the PC-side usage.

## License

MIT/Apache-2.0
