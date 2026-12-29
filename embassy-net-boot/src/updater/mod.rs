//! Firmware update via `embassy-boot`.
//!
//! The [`FirmwareUpdater`] delegates flash writing and swap marking to
//! [`embassy_boot::FirmwareUpdater`] (no reimplementation). It only adds
//! per-chunk CRC-32 verification and global CRC, which is not provided by
//! embassy-boot without the `secure` feature (signature).

use crate::error::Error;
use embassy_boot::FirmwareUpdater as BootUpdater;
use embassy_boot::FirmwareUpdaterConfig;
use embedded_storage_async::nor_flash::NorFlash;

/// Convert a secure validation error to an exploitable OTA code.
///
/// # Parameters
/// - `error`: error returned by `embassy-boot`.
///
/// # Return
/// The corresponding protocol error: invalid signature, incompatible state,
/// or precise NOR error type.
#[cfg(feature = "secure")]
fn map_secure_update_error(error: embassy_boot::FirmwareUpdaterError) -> Error {
    match error {
        embassy_boot::FirmwareUpdaterError::Signature(_) => Error::BadCrc,
        embassy_boot::FirmwareUpdaterError::BadState => Error::BadState,
        // Distinguish actionable NOR failures while retaining a fallback for
        // variants added by future embedded-storage versions.
        embassy_boot::FirmwareUpdaterError::Flash(kind) => match kind {
            embedded_storage_async::nor_flash::NorFlashErrorKind::NotAligned => {
                Error::FlashNotAligned
            }
            embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds => {
                Error::FlashOutOfBounds
            }
            embedded_storage_async::nor_flash::NorFlashErrorKind::Other => Error::FlashOther,
            _ => Error::Flash,
        },
    }
}

/// Number of firmware bytes processed between two explicit yields during
/// final verifications (global CRC in non-secure mode, signature in `secure`
/// mode), via `embassy_futures::yield_now`. Bounds the duration during which
/// a verification loop can monopolize the executor (reads + computation)
/// without yielding.
///
/// Necessary because a flash read of a few bytes can complete before its
/// first poll (`Ready` immediately, never `Pending`), which froze other tasks
/// (LED blinking, network stack) during the entire verification.
const YIELD_EVERY_BYTES: u32 = 512;

/// Size of the dummy write buffer used by
/// [`FirmwareUpdater::force_restart_erase`] (must hold `DFU::WRITE_SIZE`
/// bytes; 32 covers every NOR flash write size in practice — 1, 2, 4, 8, 16).
/// Module-level constant: an associated const would depend on the generic
/// parameters and is phased out in array lengths (issue #76200).
const MAX_WRITE_SIZE: usize = 32;

/// Bridge to `embassy-boot` for writing the new firmware.
///
/// - Delegates `write_firmware` / `mark_updated` to
///   [`embassy_boot::FirmwareUpdater`].
/// - Adds IEEE CRC-32 verification per chunk and the global firmware CRC
///   (transmitted in the FIN packet).
/// - With the `secure` feature, verifies itself the Ed25519 (salty) signature
///   of the firmware's SHA-512 digest re-read from the DFU flash, page by page
///   (`VERIFY_READ` bytes per read, with periodic explicit yield to not
///   monopolize the executor), then marks the swap via `mark_updated`. The
///   `_verify` feature of embassy-boot is intentionally NOT enabled: it would
///   remove `mark_updated` and impose its internal 2-byte read loop.
///
/// # Type parameters
/// - `VERIFY_READ` (default 4): size of the read buffer used during final
///   verifications — global CRC (`verify_global_crc`) and signature
///   (`mark_valid_secure`, `secure` feature). The buffer is a local variable
///   of the verification futures; with embassy tasks (futures stored in
///   static), these bytes are reserved in `.bss` for the entire firmware
///   lifetime, not just during verification. Both buffers (CRC and signature)
///   are never alive simultaneously: peak memory is a single buffer.
///
///   Memory / speed tradeoff: a larger value reduces the number of flash
///   transactions (DMA reads + XIP stream setup) and thus speeds up
///   verification, at the cost of that many reserved bytes. Measurements on
///   RP2350 with a 583,688-byte firmware (global CRC; times vary approximately
///   linearly with firmware size):
///
///   | `VERIFY_READ` | Verification time |
///   |---------------|-------------------|
///   | 4 (default)   | 117.1 s           |
///   | 16            | 34.0 s            |
///   | 32            | 23.8 s            |
///   | 64            | 18.8 s            |
///   | 256           | 13.8 s            |
///
///   The curve flattens around ~14 s: beyond 256 bytes, the flash read
///   throughput (~48 KB/s) becomes the limiting factor and there is nothing
///   more to gain. The default value (4) corresponds to the embassy-rp Async
///   read page (`ASYNC_READ_SIZE`): each `read_dfu` is a minimal aligned flash
///   transaction, memory-efficient. To speed up, declare the value explicitly
///   in the type, e.g. `FirmwareUpdater<'_, _, _, 64>`; alignment compliance
///   (non-zero multiple of the read page) is verified **at compile time** (see
///   [`Self::ALIGN_CHECK`]) and the non-aligned firmware tail is read by
///   rounding to the page (bytes read beyond the firmware are not hashed).
pub struct FirmwareUpdater<'d, DFU: NorFlash, STATE: NorFlash, const VERIFY_READ: usize = 4> {
    /// embassy-boot updater (manages sector erase, DFU write, and state).
    inner: BootUpdater<'d, DFU, STATE>,
    /// Current write offset (received size in bytes).
    offset: u32,
    /// Expected global CRC (FIN packet).
    expected_crc: Option<u32>,
    /// `true` if the next session must force the re-erase of sector 0 before
    /// its first write. Set by [`Self::reset`] when the interrupted session
    /// wrote only into sector 0: embassy-boot's internal erase tracking
    /// (`last_erased_dfu_sector_index`, private, not resettable) then stays
    /// at `Some(0)` and `write_firmware` would skip the erase of sector 0 on
    /// the rewrite at offset 0, corrupting NOR flash (see
    /// [`Self::force_restart_erase`]). Cleared after the first successfully
    /// written chunk of the next session.
    restart_needs_erase: bool,
}

impl<'d, DFU: NorFlash, STATE: NorFlash, const VERIFY_READ: usize>
    FirmwareUpdater<'d, DFU, STATE, VERIFY_READ>
{
    /// Alignment check evaluated **at compile time**: `VERIFY_READ` must be a
    /// non-zero multiple of the flash read page (`DFU::READ_SIZE`), otherwise
    /// the `read_dfu` calls of the verification loops would be refused by the
    /// driver (`Error::Unaligned`). Referenced in [`Self::new`], which forces
    /// its evaluation at compile time for each instantiation, with an explicit
    /// error message.
    const ALIGN_CHECK: () = assert!(
        VERIFY_READ > 0 && VERIFY_READ.is_multiple_of(DFU::READ_SIZE),
        "VERIFY_READ must be a non-zero multiple of DFU::READ_SIZE (flash read page)"
    );

    /// Compile-time check: `DFU::WRITE_SIZE` must fit in the dummy write
    /// buffer of [`Self::force_restart_erase`]. Referenced in [`Self::new`],
    /// which forces its evaluation at compile time for each instantiation.
    const WRITE_SIZE_CHECK: () = assert!(
        DFU::WRITE_SIZE <= MAX_WRITE_SIZE,
        "DFU::WRITE_SIZE exceeds the dummy write buffer (MAX_WRITE_SIZE)"
    );

    /// Build an updater from the embassy-boot config and the aligned buffer.
    ///
    /// # Parameters
    /// - `config`: DFU + STATE partitions (e.g. via
    ///   `FirmwareUpdaterConfig::from_linkerfile`).
    /// - `aligned`: aligned buffer for the state (size = `STATE::ERASE_SIZE`).
    ///
    /// # Panics
    /// At compile time: if `VERIFY_READ` is not a non-zero multiple of
    /// `DFU::READ_SIZE` (see [`Self::ALIGN_CHECK`]).
    pub fn new(config: FirmwareUpdaterConfig<DFU, STATE>, aligned: &'d mut [u8]) -> Self {
        // Force evaluation of ALIGN_CHECK at compile time for each
        // instantiation: explicit error if alignment is invalid. The `()`
        // pattern requires the constant's value (a simple `let _ =` would not
        // force its evaluation).
        let () = Self::ALIGN_CHECK;
        let () = Self::WRITE_SIZE_CHECK;
        Self {
            inner: BootUpdater::new(config, aligned),
            offset: 0,
            expected_crc: None,
            restart_needs_erase: false,
        }
    }

    /// Reset the state for a new update.
    ///
    /// Note: does not erase the DFU — embassy-boot manages sector erase in
    /// `write_firmware`. However, if the interrupted session wrote only into
    /// sector 0 (`offset <= DFU::ERASE_SIZE`), embassy-boot's internal erase
    /// tracking is left at `Some(0)`: the next session would rewrite at
    /// offset 0 without erasing sector 0, corrupting NOR flash (bits only go
    /// 1 -> 0). `reset` therefore arms [`Self::restart_needs_erase`], consumed
    /// by the first [`Self::write_chunk`] of the next session, which forces
    /// the re-erase of sector 0 (see [`Self::force_restart_erase`]).
    ///
    /// The flag is never cleared here: a session whose every chunk failed
    /// validation never wrote, leaving sector 0 dirty with the internal
    /// tracking still at `Some(0)` — the next session must still force the
    /// re-erase.
    pub fn reset(&mut self) {
        // Session interrupted after writing only sector 0: internal tracking
        // is Some(0) and sector 0 is dirty — arm the forced re-erase for the
        // next session (consumed by write_chunk, see force_restart_erase).
        if self.offset > 0 && self.offset <= DFU::ERASE_SIZE as u32 {
            self.restart_needs_erase = true;
        }
        self.offset = 0;
        self.expected_crc = None;
    }

    /// Validate the CRC of a chunk (synchronous, before flash write).
    ///
    /// # Errors
    /// - `Error::BadCrc` if the chunk CRC does not match.
    pub fn validate_chunk(&self, payload: &[u8], chunk_crc: u32) -> Result<(), Error> {
        let actual = crc32fast::hash(payload);
        if actual != chunk_crc {
            return Err(Error::BadCrc);
        }
        Ok(())
    }

    /// Validate the chunk CRC, write it to flash via embassy-boot, advance the
    /// offset.
    ///
    /// # Parameters
    /// - `payload`: firmware chunk.
    /// - `chunk_crc`: CRC-32 of the chunk (packet header).
    ///
    /// # Errors
    /// - `Error::BadCrc` if the chunk CRC does not match.
    /// - `Error::Flash` if the flash write fails (embassy-boot).
    pub async fn write_chunk(&mut self, payload: &[u8], chunk_crc: u32) -> Result<(), Error> {
        self.validate_chunk(payload, chunk_crc)?;
        // First chunk of a session resumed after an interruption confined to
        // sector 0: force the re-erase of sector 0 before the real write,
        // otherwise embassy-boot would skip it (internal tracking Some(0)).
        if self.offset == 0 && self.restart_needs_erase && !payload.is_empty() {
            self.force_restart_erase().await?;
        }
        self.inner
            .write_firmware(self.offset as usize, payload)
            .await
            .map_err(|_| Error::Flash)?;
        // First chunk successfully written: the session start is safe (sector
        // 0 was erased, naturally or via force_restart_erase) — disarm. An
        // empty chunk writes nothing and must not disarm.
        if self.offset == 0 && !payload.is_empty() {
            self.restart_needs_erase = false;
        }
        self.offset += payload.len() as u32;
        Ok(())
    }

    /// Force the re-erase of sector 0 before resuming a session interrupted
    /// within sector 0.
    ///
    /// embassy-boot's `write_firmware` erases a sector only when it differs
    /// from the last erased one (`last_erased_dfu_sector_index`, private and
    /// not resettable). After a [`Self::reset`] following a session that wrote
    /// only sector 0, this tracking is `Some(0)`: rewriting at offset 0 would
    /// skip the erase and corrupt NOR flash. Workaround: a dummy write of
    /// `WRITE_SIZE` 0xFF bytes at offset `ERASE_SIZE` (sector 1) — a sector
    /// the interrupted session never wrote, so `write_firmware` erases it
    /// first and the 0xFF write lands on erased cells (electrically a no-op:
    /// 0xFF clears no bit) — moves the internal tracking to `Some(1)`. The
    /// real write at offset 0 then sees a sector different from the tracking
    /// and re-erases sector 0.
    ///
    /// If the DFU partition holds a single sector (dummy write out of bounds),
    /// fall back to `prepare_update` (full erase, bounded to that one sector):
    /// sector 0 is then clean and the erase skipped by `write_firmware` is
    /// harmless.
    ///
    /// # Errors
    /// - `Error::Flash` if the dummy write or the fallback erase fails.
    async fn force_restart_erase(&mut self) -> Result<(), Error> {
        // Dummy write in sector 1 to move embassy-boot's internal erase
        // tracking away from sector 0 (see method doc). ERASE_SIZE is a
        // multiple of WRITE_SIZE (NorFlash contract), so offset and length
        // are aligned. The buffer size is checked at compile time
        // (WRITE_SIZE_CHECK).
        let dummy_buf = [0xFFu8; MAX_WRITE_SIZE];
        let dummy = &dummy_buf[..DFU::WRITE_SIZE];
        match self.inner.write_firmware(DFU::ERASE_SIZE, dummy).await {
            Ok(()) => Ok(()),
            // Single-sector DFU partition: no sector 1 for the dummy write.
            // Full erase via prepare_update, bounded to that single sector.
            Err(embassy_boot::FirmwareUpdaterError::Flash(
                embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds,
            )) => {
                let _ = self
                    .inner
                    .prepare_update()
                    .await
                    .map_err(|_| Error::Flash)?;
                Ok(())
            }
            Err(_) => Err(Error::Flash),
        }
    }

    /// Record the expected global CRC (FIN packet).
    pub fn set_expected_crc(&mut self, fin_crc: u32) {
        self.expected_crc = Some(fin_crc);
    }

    /// Verify the global CRC by re-reading the DFU flash content.
    ///
    /// The CRC is recalculated from flash memory (not accumulated during
    /// writing): the DFU is read in `VERIFY_READ`-byte pages via
    /// [`embassy_boot::FirmwareUpdater::read_dfu`] — same buffer as the
    /// `secure` mode signature verification — and the CRC-32 is accumulated.
    /// The last read is rounded to the flash read page (`DFU::READ_SIZE`):
    /// bytes read beyond the firmware (in the partition) are not hashed. The
    /// alignment of `VERIFY_READ` is guaranteed at compile time
    /// ([`Self::ALIGN_CHECK`]). The loop yields to the executor every
    /// `YIELD_EVERY_BYTES` bytes (a page read can complete before its first
    /// poll and guarantees no yield).
    ///
    /// # Errors
    /// - `Error::BadCrc` if the two CRCs differ, if no FIN CRC was provided,
    ///   or if the firmware is empty.
    /// - `Error::Flash` if the flash read fails.
    pub async fn verify_global_crc(&mut self) -> Result<(), Error> {
        let expected = match self.expected_crc {
            Some(crc) => crc,
            None => return Err(Error::BadCrc),
        };
        // An empty firmware (no chunk written) is never valid.
        if self.offset == 0 {
            return Err(Error::BadCrc);
        }
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = [0u8; VERIFY_READ];
        let mut offset: u32 = 0;
        let mut since_yield: u32 = 0;
        while offset < self.offset {
            let len = ((self.offset - offset) as usize).min(VERIFY_READ);
            // Read length rounded to the flash page: read_len ≤ VERIFY_READ is
            // guaranteed by ALIGN_CHECK (VERIFY_READ multiple of READ_SIZE);
            // only the first `len` bytes are hashed.
            let read_len = len.div_ceil(DFU::READ_SIZE) * DFU::READ_SIZE;
            self.inner
                .read_dfu(offset, &mut buf[..read_len])
                .await
                .map_err(|_| Error::Flash)?;
            hasher.update(&buf[..len]);
            offset += len as u32;
            since_yield += len as u32;
            if since_yield >= YIELD_EVERY_BYTES {
                since_yield = 0;
                embassy_futures::yield_now().await;
            }
        }
        if hasher.finalize() == expected {
            Ok(())
        } else {
            Err(Error::BadCrc)
        }
    }

    /// Current write offset (size of received firmware in bytes).
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// `true` if the bootloader just performed a swap and awaits boot
    /// confirmation (validation) before `mark_booted` — embassy-boot
    /// `State::Swap` state.
    pub async fn swap_pending(&mut self) -> bool {
        matches!(self.inner.get_state().await, Ok(embassy_boot::State::Swap))
    }

    /// Confirm the boot of the new firmware and disarm rollback.
    ///
    /// # Errors
    /// Returns `Error::Flash` if the bootloader state update fails.
    pub async fn mark_booted(&mut self) -> Result<(), Error> {
        self.inner.mark_booted().await.map_err(|_| Error::Flash)
    }

    /// Mark the DFU partition as valid for swap at the next boot.
    ///
    /// Without the `secure` feature, delegates to
    /// [`embassy_boot::FirmwareUpdater::mark_updated`]. With the `secure`
    /// feature, this method is not available — use [`Self::mark_valid_secure`]
    /// which verifies the signature before marking.
    ///
    /// # Errors
    /// - `Error::Flash` if the state write fails.
    #[cfg(not(feature = "secure"))]
    pub async fn mark_valid(&mut self) -> Result<(), Error> {
        self.inner.mark_updated().await.map_err(|_| Error::Flash)
    }

    /// Verify the firmware's Ed25519 signature then mark the swap.
    ///
    /// Own implementation (does not delegate to
    /// `embassy_boot::FirmwareUpdater::verify_and_mark_updated`, whose hash
    /// loop reads the DFU 2 bytes at a time):
    /// 1. refuses if a previous swap still awaits validation (replica of
    ///    `verify_booted`, non-public: `Boot`/`DfuDetach`/`Revert` states
    ///    accepted, `Swap` refused);
    /// 2. recalculates the firmware's SHA-512 digest by re-reading the DFU in
    ///    `VERIFY_READ`-byte pages via `read_dfu` (last read rounded to the
    ///    flash page, bytes beyond the firmware not hashed; `VERIFY_READ`
    ///    alignment guaranteed at compile time by [`Self::ALIGN_CHECK`]),
    ///    explicitly yielding to the executor every `YIELD_EVERY_BYTES` bytes
    ///    (a page read can complete before its first poll and thus guarantees
    ///    no yield) — other tasks (LED blinking, network stack) remain active
    ///    during the entire verification;
    /// 3. verifies the Ed25519 signature of the digest with salty (the 64-byte
    ///    digest is the signed message, as on the PC side);
    /// 4. marks the swap via `mark_updated`.
    ///
    /// Available only with the `secure` feature.
    ///
    /// # Parameters
    /// - `public_key`: Ed25519 public key (32 bytes).
    /// - `signature`: signature of the firmware's SHA-512 digest (64 bytes).
    ///
    /// # Errors
    /// - `Error::BadCrc` if the firmware is empty, if the key or signature is
    ///   invalid.
    /// - `Error::BadState` if a previous update still awaits validation.
    /// - `Error::FlashNotAligned`, `Error::FlashOutOfBounds`,
    ///   `Error::FlashOther`, or `Error::Flash` depending on the NOR error
    ///   type encountered during reads or marking.
    #[cfg(feature = "secure")]
    pub async fn mark_valid_secure(
        &mut self,
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        // Bootloader state first (`verify_booted` behavior): a swap awaiting
        // validation forbids any new update.
        match self.inner.get_state().await {
            Ok(
                embassy_boot::State::Boot
                | embassy_boot::State::DfuDetach
                | embassy_boot::State::Revert,
            ) => {}
            Ok(embassy_boot::State::Swap) => return Err(Error::BadState),
            Err(e) => return Err(map_secure_update_error(e)),
        }
        // Guard: empty firmware (no chunk written). The VERIFY_READ == 0 case
        // is now a compile error (ALIGN_CHECK).
        if self.offset == 0 {
            return Err(Error::BadCrc);
        }
        // SHA-512 digest recalculated from the DFU flash, page by page.
        // Periodic explicit yield: a page read can complete before its first
        // poll (immediate Ready) and thus guarantees no return to the executor
        // — without this yield, the loop froze other tasks during the entire
        // verification.
        let mut digest = salty::Sha512::new();
        let mut buf = [0u8; VERIFY_READ];
        let mut offset: u32 = 0;
        let mut since_yield: u32 = 0;
        while offset < self.offset {
            let len = ((self.offset - offset) as usize).min(VERIFY_READ);
            // Read length rounded to the flash page (see verify_global_crc);
            // only the first `len` bytes are hashed.
            let read_len = len.div_ceil(DFU::READ_SIZE) * DFU::READ_SIZE;
            self.inner
                .read_dfu(offset, &mut buf[..read_len])
                .await
                .map_err(map_secure_update_error)?;
            digest.update(&buf[..len]);
            offset += len as u32;
            since_yield += len as u32;
            if since_yield >= YIELD_EVERY_BYTES {
                since_yield = 0;
                embassy_futures::yield_now().await;
            }
        }
        let message = digest.finalize();
        // Ed25519 verification of the digest (signed message = 64 B digest,
        // identical to the PC side), then swap marking.
        let pk = salty::PublicKey::try_from(public_key).map_err(|_| Error::BadCrc)?;
        let sig = salty::Signature::from(signature);
        pk.verify(&message, &sig).map_err(|_| Error::BadCrc)?;
        self.inner
            .mark_updated()
            .await
            .map_err(map_secure_update_error)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use embassy_boot::FirmwareUpdaterConfig;
    use embedded_storage_async::nor_flash::ReadNorFlash;

    /// In-memory NOR flash mock for tests (4 sectors of 256 B).
    struct MockFlash {
        data: [u8; 1024],
    }

    #[derive(Debug)]
    struct MockError;

    impl embedded_storage_async::nor_flash::NorFlashError for MockError {
        fn kind(&self) -> embedded_storage_async::nor_flash::NorFlashErrorKind {
            embedded_storage_async::nor_flash::NorFlashErrorKind::Other
        }
    }

    impl MockFlash {
        fn new() -> Self {
            Self { data: [0xFF; 1024] }
        }
    }

    impl embedded_storage_async::nor_flash::ErrorType for MockFlash {
        type Error = MockError;
    }

    impl ReadNorFlash for MockFlash {
        // READ_SIZE = 4 (like embassy-rp Async): consistent with the default
        // VERIFY_READ = 4 verified at compile time by ALIGN_CHECK.
        const READ_SIZE: usize = 4;
        fn capacity(&self) -> usize {
            self.data.len()
        }
        async fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), MockError> {
            let start = offset as usize;
            let end = start + buf.len();
            buf.copy_from_slice(&self.data[start..end]);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const WRITE_SIZE: usize = 1;
        const ERASE_SIZE: usize = 256;
        async fn erase(&mut self, from: u32, to: u32) -> Result<(), MockError> {
            for b in &mut self.data[from as usize..to as usize] {
                *b = 0xFF;
            }
            Ok(())
        }
        async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), MockError> {
            let start = offset as usize;
            let end = start + bytes.len();
            self.data[start..end].copy_from_slice(bytes);
            Ok(())
        }
    }

    /// Mini block_on to execute an async future in a synchronous test.
    fn block_on<F: core::future::Future>(mut fut: F) -> F::Output {
        use std::sync::Arc;
        use std::task::{Context, Poll, Wake, Waker};
        struct NoopWaker;
        impl Wake for NoopWaker {
            fn wake(self: Arc<Self>) {}
        }
        let waker = Waker::from(Arc::new(NoopWaker));
        let mut cx = Context::from_waker(&waker);
        let mut fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return v,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    fn make_updater<'a>(
        dfu: &'a mut MockFlash,
        state: &'a mut MockFlash,
        aligned: &'a mut [u8],
    ) -> FirmwareUpdater<'a, MockFlash, MockFlash, 4> {
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash { data: [0xFF; 1024] },
            state: MockFlash { data: [0xFF; 1024] },
        };
        // dfu/state cannot be moved into the config AND used after, so we
        // just rebuild for the test.
        let _ = (dfu, state);
        FirmwareUpdater::new(config, aligned)
    }

    #[test]
    fn validate_chunk_ok() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [1u8; 10];
        let crc = crc32fast::hash(&data);
        assert!(u.validate_chunk(&data, crc).is_ok());
    }

    #[test]
    fn validate_chunk_bad_crc_rejected() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [1u8; 10];
        assert_eq!(u.validate_chunk(&data, 0xDEADBEEF), Err(Error::BadCrc));
    }

    #[test]
    fn verify_global_crc_match() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        u.validate_chunk(&data, crc).expect("chunk");
        // Actually write to flash so read_dfu re-reads the content.
        block_on(u.write_chunk(&data, crc)).expect("write");
        u.set_expected_crc(crc);
        assert!(block_on(u.verify_global_crc()).is_ok());
    }

    #[test]
    fn verify_global_crc_mismatch() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        u.set_expected_crc(0xDEADBEEF);
        assert_eq!(block_on(u.verify_global_crc()), Err(Error::BadCrc));
    }

    #[test]
    fn verify_global_crc_no_fin() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        assert_eq!(block_on(u.verify_global_crc()), Err(Error::BadCrc));
    }

    #[test]
    fn reset_clears_state() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [1u8; 10];
        let crc = crc32fast::hash(&data);
        u.validate_chunk(&data, crc).expect("chunk");
        u.reset();
        assert_eq!(u.offset(), 0);
        assert_eq!(block_on(u.verify_global_crc()), Err(Error::BadCrc));
    }

    /// NOR-faithful in-memory flash for the restart tests: writes can only
    /// clear bits (AND semantics — programming 1 over 0 is a no-op, as on real
    /// NOR, so a write without prior erase silently corrupts data), erases
    /// restore 0xFF and are counted per sector. `std` is allowed in tests;
    /// the shared state lets the test inspect the flash after it was moved
    /// into the updater config.
    #[derive(Clone)]
    struct NorMockFlash {
        state: std::sync::Arc<std::sync::Mutex<NorMockState>>,
    }

    struct NorMockState {
        data: std::vec::Vec<u8>,
        /// Erase count per sector (sector = 64 bytes, see ERASE_SIZE).
        erases: std::vec::Vec<u32>,
    }

    #[derive(Debug)]
    struct NorMockError(embedded_storage_async::nor_flash::NorFlashErrorKind);

    impl embedded_storage_async::nor_flash::NorFlashError for NorMockError {
        fn kind(&self) -> embedded_storage_async::nor_flash::NorFlashErrorKind {
            self.0
        }
    }

    impl NorMockFlash {
        /// Build an erased flash of `capacity` bytes (multiple of ERASE_SIZE).
        fn new(capacity: usize) -> Self {
            assert_eq!(capacity % Self::ERASE_SIZE, 0);
            Self {
                state: std::sync::Arc::new(std::sync::Mutex::new(NorMockState {
                    data: std::vec![0xFF; capacity],
                    erases: std::vec![0; capacity / Self::ERASE_SIZE],
                })),
            }
        }

        /// Erase count of sector `sector`.
        fn erase_count(&self, sector: usize) -> u32 {
            self.state.lock().unwrap().erases[sector]
        }
    }

    impl embedded_storage_async::nor_flash::ErrorType for NorMockFlash {
        type Error = NorMockError;
    }

    impl ReadNorFlash for NorMockFlash {
        const READ_SIZE: usize = 4;
        fn capacity(&self) -> usize {
            self.state.lock().unwrap().data.len()
        }
        async fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), NorMockError> {
            let s = self.state.lock().unwrap();
            let start = offset as usize;
            if start + buf.len() > s.data.len() {
                return Err(NorMockError(
                    embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds,
                ));
            }
            buf.copy_from_slice(&s.data[start..start + buf.len()]);
            Ok(())
        }
    }

    impl NorFlash for NorMockFlash {
        const WRITE_SIZE: usize = 1;
        const ERASE_SIZE: usize = 64;
        async fn erase(&mut self, from: u32, to: u32) -> Result<(), NorMockError> {
            let mut s = self.state.lock().unwrap();
            if from >= to || to as usize > s.data.len() {
                return Err(NorMockError(
                    embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds,
                ));
            }
            for b in &mut s.data[from as usize..to as usize] {
                *b = 0xFF;
            }
            // Count one erase per covered sector (ranges are sector-aligned:
            // embassy-boot erases whole sectors, prepare_update erases
            // 0..capacity with capacity a multiple of ERASE_SIZE).
            for e in &mut s.erases[from as usize / Self::ERASE_SIZE..to as usize / Self::ERASE_SIZE]
            {
                *e += 1;
            }
            Ok(())
        }
        async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), NorMockError> {
            let mut s = self.state.lock().unwrap();
            let start = offset as usize;
            if start + bytes.len() > s.data.len() {
                return Err(NorMockError(
                    embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds,
                ));
            }
            // NOR semantics: programming can only clear bits (1 -> 0).
            for (dst, src) in s.data[start..start + bytes.len()]
                .iter_mut()
                .zip(bytes.iter())
            {
                *dst &= *src;
            }
            Ok(())
        }
    }

    /// Build an updater on NOR-faithful mocks; also return a handle on the
    /// DFU mock (shared state) for post-hoc inspection.
    fn make_nor_updater<'a>(
        dfu: &NorMockFlash,
        aligned: &'a mut [u8],
    ) -> (
        FirmwareUpdater<'a, NorMockFlash, NorMockFlash, 4>,
        NorMockFlash,
    ) {
        let config = FirmwareUpdaterConfig {
            dfu: dfu.clone(),
            state: NorMockFlash::new(256),
        };
        (FirmwareUpdater::new(config, aligned), dfu.clone())
    }

    /// Regression test: a session interrupted within sector 0 then resumed
    /// must re-erase sector 0 before rewriting at offset 0. Without the fix,
    /// embassy-boot's internal tracking (Some(0)) skips the erase and the NOR
    /// AND semantics leave A & B = 0x00 instead of B — the global CRC then
    /// fails and the update is impossible until reboot.
    #[test]
    fn reset_resume_within_sector0_reerases() {
        let dfu = NorMockFlash::new(256); // 4 sectors of 64 B
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 10];
        let b = [0xF0u8; 10];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        // Sector 0 erased once per session; the dummy write erased sector 1.
        assert_eq!(dfu.erase_count(0), 2);
        assert_eq!(dfu.erase_count(1), 1);
    }

    /// Boundary: offset == ERASE_SIZE exactly — the interrupted session still
    /// never left sector 0 (last byte at ERASE_SIZE - 1), re-erase required.
    #[test]
    fn reset_resume_at_sector_boundary_reerases() {
        let dfu = NorMockFlash::new(256);
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 64];
        let b = [0xF0u8; 64];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        assert_eq!(dfu.erase_count(0), 2);
        assert_eq!(dfu.erase_count(1), 1); // dummy write only
    }

    /// Boundary: offset == ERASE_SIZE + 1 — the internal tracking is Some(1)
    /// and the resumed session re-erases every dirty sector naturally
    /// (sectors are touched in increasing order): no dummy write, hence no
    /// extra erase of sector 1.
    #[test]
    fn reset_resume_beyond_sector0_needs_no_dummy() {
        let dfu = NorMockFlash::new(256);
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 65];
        let b = [0xF0u8; 65];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        // Each session erased sectors 0 and 1 once; a dummy write would have
        // added a third erase of sector 1.
        assert_eq!(dfu.erase_count(0), 2);
        assert_eq!(dfu.erase_count(1), 2);
    }

    /// Boundary: single-sector DFU partition — the dummy write in sector 1 is
    /// out of bounds, fall back to prepare_update (full erase bounded to that
    /// sector); the erase skipped by write_firmware is then harmless.
    #[test]
    fn reset_resume_single_sector_partition_falls_back_to_full_erase() {
        let dfu = NorMockFlash::new(64); // 1 sector
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 10];
        let b = [0xF0u8; 10];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        // Session 1 erase + prepare_update erase.
        assert_eq!(dfu.erase_count(0), 2);
    }

    /// A session whose chunks all fail CRC validation never writes: reset
    /// must not disarm the forced re-erase armed by the previous reset
    /// (sector 0 is still dirty, internal tracking still Some(0)).
    #[test]
    fn reset_resume_after_failed_chunks_still_reerases() {
        let dfu = NorMockFlash::new(256);
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 10];
        let b = [0xF0u8; 10];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        // Session 2: chunk rejected before any flash write.
        assert_eq!(block_on(u.write_chunk(&b, 0xDEADBEEF)), Err(Error::BadCrc));
        u.reset();
        // Session 3: the forced re-erase must still happen.
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        assert_eq!(dfu.erase_count(0), 2);
    }

    /// Boundary: an empty chunk writes nothing and must not disarm the forced
    /// re-erase armed by reset.
    #[test]
    fn empty_chunk_does_not_disarm_restart_erase() {
        let dfu = NorMockFlash::new(256);
        let mut aligned = [0u8; 4];
        let (mut u, dfu) = make_nor_updater(&dfu, &mut aligned);
        let a = [0x0Fu8; 10];
        let b = [0xF0u8; 10];
        block_on(u.write_chunk(&a, crc32fast::hash(&a))).expect("write A");
        u.reset();
        let empty: [u8; 0] = [];
        block_on(u.write_chunk(&empty, crc32fast::hash(&empty))).expect("empty chunk");
        block_on(u.write_chunk(&b, crc32fast::hash(&b))).expect("write B");
        u.set_expected_crc(crc32fast::hash(&b));
        assert!(block_on(u.verify_global_crc()).is_ok());
        assert_eq!(dfu.erase_count(0), 2);
    }

    #[test]
    fn offset_starts_at_zero() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let u = make_updater(&mut dfu, &mut state, &mut aligned);
        assert_eq!(u.offset(), 0);
    }

    /// The CRC loop yields at least once for a firmware larger than
    /// `YIELD_EVERY_BYTES` (here 600 B, VERIFY_READ = 4).
    #[test]
    fn verify_global_crc_yields_periodically() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 600];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        u.set_expected_crc(crc);
        let (result, pendings) = block_on_counting(u.verify_global_crc());
        assert!(result.is_ok());
        assert!(
            pendings >= 1,
            "no explicit yield during CRC verification ({pendings} Pending)"
        );
    }

    /// Without an explicit generic const, the default `VERIFY_READ = 4`
    /// applies and CRC verification works with 4-byte reads.
    #[test]
    fn verify_read_default_applies() {
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash::new(),
            state: MockFlash::new(),
        };
        // Type without generic const: the default (4) is used.
        let mut u: FirmwareUpdater<'_, MockFlash, MockFlash> =
            FirmwareUpdater::new(config, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        u.set_expected_crc(crc);
        assert!(block_on(u.verify_global_crc()).is_ok());
    }

    /// Verify that successful firmware marking disarms the swap state.
    #[test]
    fn mark_booted_clears_swap_pending() {
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        // Embassy-boot stores the pending-swap marker as 0xF0.
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash::new(),
            state: MockFlash { data: [0xF0; 1024] },
        };
        let mut updater: FirmwareUpdater<'_, _, _, 4> = FirmwareUpdater::new(config, &mut aligned);
        assert!(block_on(updater.swap_pending()));
        assert!(block_on(updater.mark_booted()).is_ok());
        assert!(!block_on(updater.swap_pending()));
    }

    /// Distinguish a pending swap from a real flash access error.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_reports_pending_swap_state() {
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash::new(),
            state: MockFlash { data: [0xF0; 1024] },
        };
        let mut updater: FirmwareUpdater<'_, _, _, 4> = FirmwareUpdater::new(config, &mut aligned);
        let result = block_on(updater.mark_valid_secure(&[0x01; 32], &[0; 64]));
        assert_eq!(result, Err(Error::BadState));
    }

    /// Verify that the NOR error type returned by embassy-boot is preserved.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_preserves_flash_error_kind() {
        let kinds = [
            (
                embedded_storage_async::nor_flash::NorFlashErrorKind::NotAligned,
                Error::FlashNotAligned,
            ),
            (
                embedded_storage_async::nor_flash::NorFlashErrorKind::OutOfBounds,
                Error::FlashOutOfBounds,
            ),
            (
                embedded_storage_async::nor_flash::NorFlashErrorKind::Other,
                Error::FlashOther,
            ),
        ];
        for (kind, expected) in kinds {
            assert_eq!(
                map_secure_update_error(embassy_boot::FirmwareUpdaterError::Flash(kind)),
                expected
            );
        }
    }

    /// Strict flash (READ_SIZE = 4, like embassy-rp Async) directly on the DFU,
    /// without wrapper: verification loops read aligned lengths and round the
    /// firmware tail (here 21 bytes, not a multiple of 4) to the page. An
    /// invalid signature reports `BadCrc` (not `FlashNotAligned`): signature
    /// verification is reached.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_strict_flash_tail_rounded() {
        /// Mock requiring READ_SIZE = 4 (like embassy-rp Async): any read not
        /// aligned on 4 fails with NotAligned.
        struct StrictFlash {
            data: [u8; 1024],
        }
        #[derive(Debug)]
        struct StrictError;
        impl embedded_storage_async::nor_flash::NorFlashError for StrictError {
            fn kind(&self) -> embedded_storage_async::nor_flash::NorFlashErrorKind {
                embedded_storage_async::nor_flash::NorFlashErrorKind::NotAligned
            }
        }
        impl embedded_storage_async::nor_flash::ErrorType for StrictFlash {
            type Error = StrictError;
        }
        impl ReadNorFlash for StrictFlash {
            const READ_SIZE: usize = 4;
            fn capacity(&self) -> usize {
                self.data.len()
            }
            async fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StrictError> {
                let (off, len) = (offset as usize, buf.len());
                assert_eq!(off % 4, 0, "unaligned offset");
                assert_eq!(len % 4, 0, "unaligned length");
                buf.copy_from_slice(&self.data[off..off + len]);
                Ok(())
            }
        }
        impl NorFlash for StrictFlash {
            const WRITE_SIZE: usize = 1;
            const ERASE_SIZE: usize = 256;
            async fn erase(&mut self, from: u32, to: u32) -> Result<(), StrictError> {
                for b in &mut self.data[from as usize..to as usize] {
                    *b = 0xFF;
                }
                Ok(())
            }
            async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), StrictError> {
                let off = offset as usize;
                self.data[off..off + bytes.len()].copy_from_slice(bytes);
                Ok(())
            }
        }

        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let config = FirmwareUpdaterConfig {
            dfu: StrictFlash { data: [0xFF; 1024] },
            state: MockFlash::new(),
        };
        let mut updater: FirmwareUpdater<'_, _, _, 4> = FirmwareUpdater::new(config, &mut aligned);
        // 21 bytes: 1-byte tail, rounded to 4 for the last read.
        let data = [0xAAu8; 21];
        let crc = crc32fast::hash(&data);
        block_on(updater.write_chunk(&data, crc)).expect("write");
        let result = block_on(updater.mark_valid_secure(&[0x01; 32], &[0; 64]));
        assert_eq!(result, Err(Error::BadCrc));
    }

    /// Sign the SHA-512 digest of `data` with the key derived from `seed`;
    /// return (public key, signature) in the format transmitted in FIN.
    #[cfg(feature = "secure")]
    fn sign_data(seed: &[u8; 32], data: &[u8]) -> ([u8; 32], [u8; 64]) {
        let secret = salty::SecretKey::from(seed);
        let pk = salty::PublicKey::from(&secret);
        let kp = salty::Keypair::from(seed);
        let mut dg = salty::Sha512::new();
        dg.update(data);
        let message = dg.finalize();
        let sig = kp.sign(&message);
        (pk.to_bytes(), sig.to_bytes())
    }

    /// Nominal path: valid signature → swap marked (Swap state afterwards).
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_valid_signature_marks_swap() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        let (pk, sig) = sign_data(&[0x42; 32], &data);
        assert!(block_on(u.mark_valid_secure(&pk, &sig)).is_ok());
        // mark_updated wrote the SWAP magic: a swap is now pending.
        assert!(block_on(u.swap_pending()));
    }

    /// Valid signature but on another message → rejected.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_wrong_message_rejected() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        let (pk, sig) = sign_data(&[0x42; 32], &[0xBBu8; 20]);
        assert_eq!(block_on(u.mark_valid_secure(&pk, &sig)), Err(Error::BadCrc));
        // Verification failure: no swap marking.
        assert!(!block_on(u.swap_pending()));
    }

    /// Upper bound: VERIFY_READ larger than the firmware → single read.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_verify_read_larger_than_firmware() {
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash::new(),
            state: MockFlash::new(),
        };
        let mut u: FirmwareUpdater<'_, _, _, 64> = FirmwareUpdater::new(config, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        let (pk, sig) = sign_data(&[0x42; 32], &data);
        assert!(block_on(u.mark_valid_secure(&pk, &sig)).is_ok());
    }

    /// Empty firmware (no chunk written): rejected even with a valid signature
    /// of the empty digest.
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_empty_firmware_rejected() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let (pk, sig) = sign_data(&[0x42; 32], &[]);
        assert_eq!(block_on(u.mark_valid_secure(&pk, &sig)), Err(Error::BadCrc));
    }

    /// `block_on` that counts `Pending` returns: allows verifying that the
    /// verification loops actually yield periodically.
    fn block_on_counting<F: core::future::Future>(mut fut: F) -> (F::Output, usize) {
        use std::sync::Arc;
        use std::task::{Context, Poll, Wake, Waker};
        struct NoopWaker;
        impl Wake for NoopWaker {
            fn wake(self: Arc<Self>) {}
        }
        let waker = Waker::from(Arc::new(NoopWaker));
        let mut cx = Context::from_waker(&waker);
        let mut fut = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
        let mut pendings = 0;
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => return (v, pendings),
                Poll::Pending => {
                    pendings += 1;
                    std::thread::yield_now();
                }
            }
        }
    }

    /// The hash loop yields at least once for a firmware larger than
    /// `YIELD_EVERY_BYTES` (here 600 B, VERIFY_READ = 4).
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_yields_periodically() {
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let config = FirmwareUpdaterConfig {
            dfu: MockFlash::new(),
            state: MockFlash::new(),
        };
        let mut u: FirmwareUpdater<'_, _, _, 4> = FirmwareUpdater::new(config, &mut aligned);
        let data = [0xAAu8; 600];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        let (pk, sig) = sign_data(&[0x42; 32], &data);
        let (result, pendings) = block_on_counting(u.mark_valid_secure(&pk, &sig));
        assert!(result.is_ok());
        assert!(
            pendings >= 1,
            "no explicit yield during verification ({pendings} Pending)"
        );
    }

    /// Below `YIELD_EVERY_BYTES`, no yield is needed and the future completes
    /// without Pending (synchronous mock reads).
    #[cfg(feature = "secure")]
    #[test]
    fn secure_update_small_firmware_no_yield() {
        let mut dfu = MockFlash::new();
        let mut state = MockFlash::new();
        let mut aligned = [0u8; 4]; // size = max(WRITE_SIZE, READ_SIZE) of the mock, required by embassy-boot
        let mut u = make_updater(&mut dfu, &mut state, &mut aligned);
        let data = [0xAAu8; 20];
        let crc = crc32fast::hash(&data);
        block_on(u.write_chunk(&data, crc)).expect("write");
        let (pk, sig) = sign_data(&[0x42; 32], &data);
        let (result, pendings) = block_on_counting(u.mark_valid_secure(&pk, &sig));
        assert!(result.is_ok());
        assert_eq!(pendings, 0, "unexpected yield for such a small firmware");
    }
}
