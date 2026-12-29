# Public API — `embassy-net-boot`

`no_std` crate for network bootloader and `defmt` logs over UDP. All errors
are returned via `Result<T, E>`; no `panic` in production.

## Configuration

```text
pub struct NetBootServer<'a, const PORT: u16 = 4242> { /* socket: embassy_net::udp::UdpSocket<'a> */ }
```

Only the listening port remains a generic const. Protocol timings are
**constants of the `protocol` module** (documented with the other format
constants):

```text
pub const RETRANSMIT_MS: u32 = 500;        // delay before retransmission / send timeout
pub const IDLE_MS: u32 = 10000;            // inactivity before connection reset
pub const VALIDATE_TIMEOUT_MS: u32 = 60000; // window to receive Validate after swap
```

(The keepalive period — 1 s — is a **PC** behavior, not the crate: the SoC
only needs the inactivity threshold `IDLE_MS`.)

The crate works directly on the concrete type `embassy_net::udp::UdpSocket<'a>`
(and not on a generic trait): it is the UDP socket provided by `embassy-net`,
shared between log and OTA flows.

## Protocol (`protocol` module, always compiled)

The binary frame definition (14-byte header: magic `u16`, version `u8`, type
`u8`, seq `u32`, length `u16`, CRC `u32`, little-endian) is exposed in the
`protocol` module, **independently of features**: the PC tool uses it to
serialize/deserialize packets (single format reference).

```text
pub const MAGIC: u16 = 0xD7F1;
pub const VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 14;
pub const CHUNK_SIZE: u16 = 1024;       // nominal OTA chunk size
pub const MAX_PAYLOAD: usize = CHUNK_SIZE as usize; // = 1024 (real bound of len field)
pub const RX_BUF: usize = HEADER_SIZE + CHUNK_SIZE as usize; // 1038
pub const MAX_RETRIES: u8 = 10;          // retransmissions before Error::Timeout
pub const RETRANSMIT_MS: u32 = 500;      // delay before retransmission / send timeout
pub const IDLE_MS: u32 = 10000;          // inactivity before connection reset
pub const VALIDATE_TIMEOUT_MS: u32 = 60000; // boot validation window after swap
pub const CANDIDATE_PAYLOAD_SIZE: usize = 8; // size u32 LE + CRC u32 LE
pub fn firmware_content_len(data: &[u8]) -> usize; // truncates trailing 0xFF
pub fn encode_candidate(firmware_len: u32, firmware_crc: u32) -> [u8; 8];
pub fn decode_candidate(payload: &[u8]) -> Option<(u32, u32)>;

// Restart command (challenge-response, see "Restart" section)
pub const RESTART_CHALLENGE_SIZE: usize = 32;   // challenge payload size
pub const RESTART_SIGNATURE_SIZE: usize = 64;   // Ed25519 signature size
pub const MAX_DEVICE_ID_LEN: usize = 16;        // max device id length
pub const RESTART_COMMAND_TYPE: u8 = 0x50;      // command type in signed message
pub const RESTART_MESSAGE_MAX: usize = 32 + 1; // challenge || type (no device id bound)
pub const RESTART_CHALLENGE_TIMEOUT_MS: u32 = 5000;  // challenge validity window
pub const RESTART_ACK_TIMEOUT_MS: u32 = 2000;   // max wait for the PC step-5 Ack
pub const RESTART_CHALLENGE_MIN_INTERVAL_MS: u32 = 1000; // challenge rate limit
pub fn encode_restart_signature_message<'a>(out: &'a mut [u8],
    challenge: &[u8; 32], command_type: u8) -> Option<&'a [u8]>;
```

The protocol remains in **version 1**. For a flash, the PC always sends in
`SessionOta` the useful length and CRC-32 of the candidate after truncation of
trailing `0xFF`. Without the `check` feature, the board ignores this payload
and preserves the initial behavior: session opening suffices before `Data`.

With `check`, the board reads the ACTIVE image from the `__BL_NET_START` and
`__BL_NET_LEN` symbols, truncates trailing `0xFF` according to the same rule,
then compares useful lengths and CRCs before any `Data`. It responds
`Error(SameFirmware)` (code 13) if they are identical, without writing to
flash. The PC runner then terminates successfully without flashing anything;
if `--log` is passed, it directly opens a log session on the active firmware,
without restart nor `Validate`.

An empty `SessionOta` remains used for probes and `Validate`. With `check`, it
does not allow sending `Data`: only a valid candidate arms the OTA. Trailing
`0xFF` are not part of the compared identity: two images differing only by
this padding are considered identical.

If the symbols describe an invalid range (null address, zero length, overflow,
or impossible size), the board emits `Error(InvalidActiveRange)` (code 14),
then the `Ack` and allows the flash. This warning is voluntarily non-fatal to
allow correction of `memory.x` by a new OTA. The PC keeps it in
`FlashReport::warning` and continues the `Data`, even if code 14 arrives after
the `Ack`.

An OTA packet (`Data`) carries a firmware chunk of **1024 bytes max**
(`CHUNK_SIZE`). Fallback to 512 bytes after failures is managed on the PC side
(the sender); the receiver accepts any payload ≤ `CHUNK`.

### Packet Types

```text
pub enum PacketType {
    SessionLogs = 0x01,  // PC → board: open log session (payload = device id with `device-id`)
    SessionOta  = 0x02,  // PC → board: OTA candidate (8 B) or probe (empty); `device-id` trails the id
    Ack         = 0x10,  // generic acknowledgement / initial OTA ACK (empty payload)
    Ok          = 0x11,  // emitted after flash write of a chunk (pacing)
    Error       = 0x12,  // payload = expected seq (u32 LE) or error code (u32 LE)
    Data        = 0x20,  // firmware chunk
    Fin         = 0x21,  // global CRC (u32 LE) or Ed25519 signature of SHA-512 (64 B)
    OtaStatus   = 0x22,  // OTA status (board → PC, 1-byte code)
    Log         = 0x30,  // serialized defmt frame, not acknowledged, numbered
    Keepalive   = 0x40,  // PC → board, every 1 s
    Validate    = 0x41,  // PC → board after post-OTA restart: confirms boot
    RestartRequest   = 0x50, // PC → board: restart request (payload = device id with `device-id`)
    RestartChallenge = 0x51, // board → PC: 32-byte challenge (secure mode)
    RestartSignature = 0x52, // PC → board: 64-byte Ed25519 signature (secure mode)
}
```

### Frame

```text
pub struct Header { magic: u16, version: u8, ptype: PacketType, seq: u32, len: u16, crc: u32 }
pub struct Packet<'a> { header: Header, payload: &'a [u8] }

impl Header {
    pub fn write_to(&self, buf: &mut [u8]) -> Option<()>;
    pub fn read_from(buf: &[u8]) -> Option<Self>;
}
impl<'a> Packet<'a> {
    pub fn new(ptype: PacketType, seq: u32, payload: &'a [u8]) -> Self;       // auto CRC on payload
    pub fn with_crc(ptype: PacketType, seq: u32, payload: &'a [u8], crc: u32) -> Self;
    pub fn wire_size(&self) -> usize;
    pub fn write_to(&self, buf: &mut [u8]) -> Option<()>;
    pub fn read_from(buf: &'a [u8]) -> Option<Self>;  // verifies magic, version, len, CRC
}
pub fn next_seq(current: u32) -> u32;  // wrapping_add(1)
```

## CRC

IEEE CRC-32 (802.3) computed via the `crc32fast` crate (`default-features =
false`, `no_std`): per-chunk CRC in each OTA packet, useful length + CRC
fingerprint of the truncated candidate in `SessionOta`, then raw global CRC of
the firmware in `Fin`, recalculated from flash at end of transfer. With
`check`, the handshake fingerprint compares the candidate to the active image
before any write; it does not replace the global CRC of `Fin`.

## Error Types

```text
pub enum Error {
    BufferFull,        // receive window full
    Timeout,           // packet not acknowledged after MAX_RETRIES
    InvalidPacket,     // malformed frame (magic, length)
    BadCrc,            // invalid CRC
    OutOfOrder,        // non-strictly-following packet (rejected)
    Duplicate,         // already received packet (seq < expected), ignored
    Flash,             // flash write error via embassy-boot
    Socket,            // UDP I/O error
    BadState,          // previous boot awaiting validation
    FlashNotAligned,   // unaligned flash parameters
    FlashOutOfBounds,  // out-of-partition access
    FlashOther,        // flash controller specific error
    SameFirmware,      // candidate identical to ACTIVE: refusal before any write
    InvalidActiveRange,// invalid __BL_NET_START/__BL_NET_LEN range: fail-open warning
    BadSignature,      // invalid Ed25519 signature of the restart challenge-response
}
impl Error {
    pub fn code(self) -> u32;  // stable code 1..=15 for Error packet
}
```

## Reliable Ordered Transport (OTA flow only, `ota` feature)

```text
pub struct ReliableSender<const CHUNK: usize = 1024, const RETRANSMIT_MS: u32 = 500> { /* ... */ }
impl<const CHUNK: usize, const RETRANSMIT_MS: u32> ReliableSender<CHUNK, RETRANSMIT_MS> {
    pub fn new(peer: IpEndpoint) -> Self;
    pub fn peer(&self) -> IpEndpoint;
    pub fn next_seq(&self) -> u32;
    pub fn build_packet<'a>(&mut self, data: &'a [u8]) -> Result<Packet<'a>, Error>;
    pub fn is_ack_for(&self, seq: u32, ack: &Packet) -> bool;
    pub async fn send(&mut self, socket: &mut UdpSocket<'_>, data: &[u8]) -> Result<(), Error>;
    pub fn chunk_size() -> usize;
    pub fn retransmit_ms() -> u32;
    pub fn max_retries() -> u8;  // protocol::MAX_RETRIES (10)
}

pub struct OrderedReceiver<const CHUNK: usize = 1024> { /* ... */ }
impl<const CHUNK: usize> OrderedReceiver<CHUNK> {
    pub fn new() -> Self;
    pub fn expected(&self) -> u32;
    pub fn last_accepted(&self) -> Option<u32>;
    pub fn receive(&mut self, seq: u32, payload: &[u8]) -> Result<Option<u32>, Error>;
    pub fn rollback_last(&mut self);  // cancel last reception (flash failure)
    pub fn take_for_flash(&mut self) -> Option<&[u8]>;
    pub fn ack_ok(&self) -> Packet<'static>;
    pub fn nack<'b>(&self, reason: Error, buf: &'b mut [u8; 4]) -> Packet<'b>;
}
```

## Session and Permanent Server

```text
pub enum SessionRequest {
    #[cfg(feature = "udp-log")]
    Logs,
    #[cfg(feature = "ota")]
    OtaUpdate,
}
impl SessionRequest {
    pub fn from_packet_type(pt: PacketType) -> Option<Self>;
    pub fn to_packet_type(self) -> PacketType;
}

pub struct ConnectionState { pub ota: bool, pub logs: bool }
impl ConnectionState {
    pub const IDLE: Self;
    pub fn is_idle(&self) -> bool;
}

pub enum RunExit {
    OtaCompleted,       // OTA completed, swap marked — restart the SoC
    BootNotValidated,   // no Validate received within delay — restart for rollback
    RestartRequested,   // restart command authorized — restart the SoC (watchdog/reset)
}

pub trait OtaDriver {
    async fn swap_pending(&mut self) -> bool;
    async fn reset(&mut self);
    async fn write_chunk(&mut self, payload: &[u8], chunk_crc: u32) -> Result<(), Error>;
    async fn mark_booted(&mut self) -> Result<(), Error>;
    async fn finalize(&mut self, fin_crc: u32, public_key: Option<&[u8; 32]>,
                      signature: Option<&[u8; 64]>) -> Result<(), Error>;
}

pub struct NetBootServer<'a, const PORT: u16 = 4242> { /* ... */ }
impl<'a, const PORT: u16> NetBootServer<'a, PORT>
{
    #[cfg(all(not(feature = "secure"), not(feature = "device-id")))]
    pub fn new(socket: UdpSocket<'a>) -> Self;
    #[cfg(all(feature = "secure", not(feature = "device-id")))]
    pub fn new(socket: UdpSocket<'a>, pub_key: &'a [u8; 32], boot_seed: [u8; 32]) -> Self;
    #[cfg(all(not(feature = "secure"), feature = "device-id"))]
    pub fn new<const N: usize>(socket: UdpSocket<'a>, device_id: &'a [u8; N]) -> Self;
    #[cfg(all(feature = "secure", feature = "device-id"))]
    pub fn new<const N: usize>(socket: UdpSocket<'a>, pub_key: &'a [u8; 32], boot_seed: [u8; 32],
               device_id: &'a [u8; N]) -> Self;
    // pub_key: Ed25519 public key compiled into the firmware (secure).
    // boot_seed: 32 bytes drawn once at boot from the hardware TRNG (secure,
    //   mandatory — anti-replay seed of the restart challenge).
    // device_id: device identifier verified in every session-opening request
    //   (device-id, mandatory). The array length N is checked STATICALLY at
    //   compile time: N must be in 1..=MAX_DEVICE_ID_LEN = 16, otherwise
    //   compilation fails (const assertion E0080) — fail-closed, no error
    //   return.

    pub fn port() -> u16;
    pub fn chunk_size() -> u16;       // protocol::CHUNK_SIZE (1024)
    pub fn retransmit_ms() -> u32;
    pub fn max_retries() -> u8;       // protocol::MAX_RETRIES (10)
    pub fn idle_ms() -> u32;

    pub fn set_now_ms(&mut self, now_ms: u32);
    pub fn state(&self) -> ConnectionState;
    pub fn client(&self) -> Option<IpEndpoint>;
    pub fn is_boot_validated(&self) -> bool;
    pub fn handle_packet(&mut self, src: IpEndpoint, packet: &Packet, now_ms: u32) -> Option<Packet<'_>>;
    pub fn is_idle_timeout(&self, now_ms: u32) -> bool;
    pub fn reset(&mut self);
    #[cfg(feature = "ota")]
    pub fn take_pending_chunk(&mut self) -> Option<&[u8]>;

    /// Permanent listening loop. One connection at a time, but log and OTA
    /// sessions of the same client are independent. After a swap, calls
    /// `mark_booted` if a Validate frame is accepted. Returns
    /// RunExit::OtaCompleted after an accepted FIN,
    /// RunExit::BootNotValidated if no Validate frame is received within
    /// VALIDATE_TIMEOUT_MS after a pending swap, or
    /// RunExit::RestartRequested after an authorized restart command (the
    /// step-5 Ack wait is bounded by RESTART_ACK_TIMEOUT_MS: the loop exits
    /// even without it).
    pub async fn run<D: OtaDriver>(&mut self, updater: &mut D) -> RunExit;
}
```

The signature of `run` does not change according to features. With `check`,
the XIP slice is built in the crate from `__BL_NET_START` (absolute address)
and `__BL_NET_LEN` (length in bytes, not end address). The useful length is
determined by walking up this zone in blocks and truncating trailing `0xFF`;
the new firmware size is not used to bound this read.

## Restart (remote reset command, all modes; challenge-response with `secure`)

The restart command reuses the same UDP socket, frame format, and dispatch as
the existing protocol (no parallel channel, no dedicated port).

```text
// `restart` module (`secure` feature)
pub fn derive_challenge(seed: &[u8; 32], counter: u32) -> [u8; 32];
pub fn verify_restart_signature(public_key: &[u8; 32], challenge: &[u8; 32],
                                command_type: u8, signature: &[u8; 64]) -> bool;
```

Flow (6 steps):

1. PC → board: `RestartRequest` (empty payload).
2. With `secure`, board → PC: `RestartChallenge` (32-byte challenge).
   Without `secure` (trusted network), the board skips to step 4 and
   authorizes the restart directly with `Ok` — the existing behavior is
   unchanged when the secure mode is disabled.
3. PC → board: `RestartSignature` (64-byte Ed25519 signature of the SHA-512
   digest of `challenge || RESTART_COMMAND_TYPE`, encoded by
   `encode_restart_signature_message`). Binding the command type prevents
   replaying a signature captured for another command. The device identifier
   is **not** bound into the signature: with the `device-id` feature it is
   enforced by the payload check of step 1 (before the challenge); without
   the feature a client presenting an identifier is still accepted.
4. Board → PC: `Ok` if the signature is valid (verified with the public key
   compiled into the bootloader), otherwise `Error` (error-code form, e.g.
   `BadSignature` code 15). On failure: no restart, the attempt is logged
   (defmt feature).
5. PC → board: `Ack` carrying the `Ok` seq. This step only guarantees that
   the acknowledgement was drained by the network stack before the reset. If
   the `Ack` does not arrive within `RESTART_ACK_TIMEOUT_MS` (2 s), the board
   restarts anyway: the authentication already succeeded.
6. `run` returns `RunExit::RestartRequested`: the caller restarts the SoC
   (watchdog or system reset).

Anti-replay without any flash write (state in RAM only):

- **Boot seed**: drawn **once** at boot by the application from the hardware
  TRNG (or a documented alternative entropy source) and provided as a
  **mandatory `NetBootServer::new` parameter** (`secure` feature). The RNG is
  never solicited per challenge.
- **Monotonic counter**: the **embassy-time monotonic clock**
  (`embassy_time::Instant::now()`, fed to the server as `now_ms` by the
  `run()` loop) — not an operation counter. The rate limit below guarantees
  two challenges derive from distinct clock values (uniqueness within a
  session).
- **Challenge** = `SHA-512(seed || now_ms)[..32]` (`derive_challenge`, via
  `salty` — no additional dependency). A new seed at each boot makes
  challenges non-reproducible across boots.
- Each challenge is **single-use** (consumed by any signature attempt) and
  short-lived (`RESTART_CHALLENGE_TIMEOUT_MS` = 5 s).
- **Rate limiting**: at most one challenge per
  `RESTART_CHALLENGE_MIN_INTERVAL_MS` (1 s); further requests are silently
  dropped.

### Device identifier (`device-id` feature)

Provided as a **mandatory `NetBootServer::new` parameter** (at most
`MAX_DEVICE_ID_LEN` = 16 bytes), the identifier is verified in **every
session-opening request**:

- `SessionLogs` and `RestartRequest` carry it as their whole payload;
- `SessionOta` carries `[candidate (8 bytes, optional)] || device_id` (the
  firmware knows its own identifier length, so the split is unambiguous);
- with `secure`, it is also bound in the restart signed message
  (`challenge || RESTART_COMMAND_TYPE || device_id`).

A request whose identifier is absent or different is refused with
`Error::BadState` (error-code form) before any state change. Intra-session
frames (`Data`, `Fin`, `Keepalive`, `Validate`) are not checked: they inherit
the session opened by an identifier-verified request. The PC tool sends the
identifier with `--device-id <hex>` on `flash`, `logs`, `validate`, and
`restart`.

## Update (NOR flash, `ota` feature)

```text
pub struct FirmwareUpdater<'d, DFU: NorFlash, STATE: NorFlash, const VERIFY_READ: usize = 4> { /* ... */ }
impl<'d, DFU: NorFlash, STATE: NorFlash, const VERIFY_READ: usize> FirmwareUpdater<'d, DFU, STATE, VERIFY_READ> {
    pub fn new(config: embassy_boot::FirmwareUpdaterConfig<DFU, STATE>, aligned: &'d mut [u8]) -> Self;
    pub fn reset(&mut self);
    pub fn validate_chunk(&self, payload: &[u8], chunk_crc: u32) -> Result<(), Error>;
    pub async fn write_chunk(&mut self, payload: &[u8], chunk_crc: u32) -> Result<(), Error>;
    pub fn set_expected_crc(&mut self, fin_crc: u32);
    pub async fn verify_global_crc(&mut self) -> Result<(), Error>;
    pub fn offset(&self) -> u32;
    pub async fn swap_pending(&mut self) -> bool;
    pub async fn mark_booted(&mut self) -> Result<(), Error>;
    #[cfg(not(feature = "secure"))]
    pub async fn mark_valid(&mut self) -> Result<(), Error>;
    #[cfg(feature = "secure")]
    pub async fn mark_valid_secure(&mut self, public_key: &[u8; 32], signature: &[u8; 64]) -> Result<(), Error>;
}
```

`VERIFY_READ` (default 4) sizes the read buffer of final verifications (global
CRC and signature). It is a local of the verification futures; with embassy
tasks (static futures), these bytes are reserved in `.bss` for the entire
firmware lifetime. Memory / speed tradeoff — measurements on RP2350 with a
583,688-byte firmware (global CRC; times vary approximately linearly with
firmware size):

| `VERIFY_READ` | Verification time |
|---------------|-------------------|
| 4 (default)   | 117.1 s           |
| 16            | 34.0 s            |
| 32            | 23.8 s            |
| 64            | 18.8 s            |
| 256           | 13.8 s            |

The curve flattens around ~14 s: beyond 256 bytes, the flash read throughput
(~48 KB/s) becomes the limiting factor. To speed up, declare the value
explicitly in the type, e.g. `FirmwareUpdater<'_, _, _, 64>` (non-zero
multiple of the read page, verified at compile time by `ALIGN_CHECK`).

## defmt Logger over UDP (`udp-log` feature)

> **Log encoding**: the payload of `Log` packets is a serialized frame in
> **`defmt` version 1.0** format (dependency `defmt = "1.0"` in `Cargo.toml`).
> The PC application must refer to the `defmt` 1.x documentation and the
> `defmt-decoder` decoder to interpret these bytes.

```text
pub const ABSOLUT_MAX_LOG: usize = 1024;  // compile-time bound on MAX_LOG

pub struct UdpDefmtLogger<const MAX_LOG: usize = 256, const LOG_CAP: usize = 512> { /* ... */ }
impl<const MAX_LOG: usize, const LOG_CAP: usize> UdpDefmtLogger<MAX_LOG, LOG_CAP> {
    pub const fn new() -> Self;
    /// Always returns Ok(()): the global logger is statically registered
    /// via #[defmt::global_logger]. Kept for API compatibility.
    pub fn init() -> Result<(), Error>;
    pub fn next_seq(&self) -> u32;
    /// Queue a complete defmt frame (truncated to MAX_LOG), increment seq.
    /// Returns Some(seq) or None if bytes is empty.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Option<u32>;
    pub fn drain(&mut self, out: &mut [u8]) -> Option<(u32, usize)>;
    pub fn buffered_len(&self) -> usize;
    pub fn capacity(&self) -> usize;       // MAX_LOG
    pub fn ring_capacity(&self) -> usize;  // LOG_CAP
}

/// Drain a packet from the global logger (MAX_LOG=256, LOG_CAP=512).
pub fn drain_pending_log(out: &mut [u8]) -> Option<(u32, usize)>;

#[defmt::global_logger]
struct GlobalLogger;
impl defmt::Logger for GlobalLogger { /* ... */ }
```

## Feature Flags

- `ota` (default): reliable ordered transport and firmware update via
  `embassy-boot`.
- `check` (optional, disabled by default): refuses a candidate identical to
  the ACTIVE image before any `Data`. Requires `ota`; any `check` without
  `ota` combination is refused at compile time. Without `check`, the candidate
  payload is ignored and the initial behavior is preserved.
- `udp-log` (default): `defmt` logs sent as numbered UDP to the client.
- `device-id` (optional, disabled by default): device identifier provided at
  construction (`NetBootServer::new`) and verified in every session-opening
  request (`SessionLogs`, `SessionOta`, `RestartRequest` carry it in their
  payload; a mismatch is refused with `Error::BadState`). Independent of
  `secure`. See "Device identifier" in the Restart section.
- `defmt` (optional): internal logs of the crate itself.
- `secure` (optional, **enabled by default**): Ed25519 signature verification
  of the firmware's SHA-512 digest before validation, and challenge-response
  authentication of the remote restart command (see "Restart"; boot seed is a
  mandatory `NetBootServer::new` parameter), via `ed25519-salty` used
  directly by `FirmwareUpdater::mark_valid_secure` (DFU re-read page by page —
  generic const `VERIFY_READ`, typically the flash read page — then
  `mark_updated` of embassy-boot; the `_verify` feature of embassy-boot is not
  enabled). Without it, the crate assumes a trusted network: an attacker can
  flash arbitrary firmware (the CRC only protects against corruption). Cost
  with `secure`: reduced flash/RAM footprint vs ed25519-dalek (salty is written
  for microcontrollers).

```toml
default = ["ota", "udp-log", "secure"]
# Activation in firmware, for example:
# embassy-net-boot = { version = "0.1", default-features = false, features = ["ota", "check"] }
```

### Symbols Required by `check` — RP2350B Example

Flash must be readable in XIP during the entire comparison. The range must be
disjoint from the DFU/STATE partitions and contain the ACTIVE image, not the
entire partition. `__BL_NET_START` is an absolute address; `__BL_NET_LEN` is a
length in bytes. In this RP2350B example, the ACTIVE partition starts at
`0x10010000` and `.end_block` terminates the image:

```ld
__BL_NET_START = ABSOLUTE(ORIGIN(FLASH));

SECTIONS {
    .end_block : ALIGN(4)
    {
        __end_block_addr = .;
        KEEP(*(.end_block));
        /* Length after the possible content of .end_block. */
        __BL_NET_LEN = ABSOLUTE(. - __BL_NET_START);
    } > FLASH
} INSERT AFTER .uninit;
```

With `FLASH : ORIGIN = 0x10010000`, the symbols will be for example
`__BL_NET_START = 0x10010000` and `__BL_NET_LEN = 0x0008f720` for an image
whose end is `0x1009f720`. The content at the symbol addresses must not be
read: their address carries their value. The crate uses `addr_of!` and never
dereferences these two symbols.

The `protocol` module remains available without any feature for the PC tool.
