//! Pure-Rust, zero-dependency ChaCha20 CSPRNG (RFC 8439) with fast-key-erasure.
//!
//! Seeding hierarchy (defense-in-depth):
//! 1. `virtio-rng` hardware entropy (`EntropyDevice::fill_entropy`)
//! 2. FDT `/chosen/rng-seed` (mixed and immediately volatile-zeroed in place)
//! 3. ARMv8.5-RNG `RNDR` instruction (probed safely via `ID_AA64ISAR0_EL1.RNDR`)
//! 4. ARM Generic Timer `CNTVCT_EL0` jitter sampling fallback/supplement
//!
//! Powers `getrandom(2)`, `/dev/urandom`, `/dev/random`, `AT_RANDOM`, ASLR,
//! and per-task kernel stack canaries.

use alloc::sync::Arc;
use core::arch::asm;

use crate::drivers::traits::EntropyDevice;
use crate::errno::{KResult, EOPNOTSUPP};
use crate::sync::{zero_slice_volatile, zero_volatile, IrqSpinLock};
use crate::vfs::types::{FileOps, Stat, POLLIN, POLLOUT, S_IFCHR};

/// Reseed from hardware entropy every 64 KiB of generated output.
const RESEED_INTERVAL_BYTES: usize = 64 * 1024;

/// RFC 8439 ChaCha20 constant: "expand 32-byte k".
const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RngSource {
    Uninit,
    CntvctJitter,
    FdtSeed,
    ArmRndr,
    VirtioRng,
}

impl RngSource {
    const fn as_str(self) -> &'static str {
        match self {
            RngSource::Uninit => "uninitialized",
            RngSource::CntvctJitter => "cntvct-jitter",
            RngSource::FdtSeed => "fdt-rng-seed",
            RngSource::ArmRndr => "arm-rndr",
            RngSource::VirtioRng => "virtio-rng",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            RngSource::Uninit => 0,
            RngSource::CntvctJitter => 1,
            RngSource::FdtSeed => 2,
            RngSource::ArmRndr => 3,
            RngSource::VirtioRng => 4,
        }
    }

    const fn entropy_bits(self) -> u32 {
        match self {
            RngSource::Uninit => 0,
            RngSource::CntvctJitter => 128,
            RngSource::FdtSeed | RngSource::ArmRndr | RngSource::VirtioRng => 256,
        }
    }
}

use core::sync::atomic::{AtomicUsize, Ordering};

struct ChaChaRng {
    key: [u32; 8],
    counter: u32,
    nonce: [u32; 3],
    source: RngSource,
    initialized: bool,
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Generate one 64-byte RFC 8439 ChaCha20 block from `(key, counter, nonce)` and advance counter/nonce.
fn chacha20_block_raw(
    key: &[u32; 8],
    counter: &mut u32,
    nonce: &mut [u32; 3],
    out: &mut [u8; 64],
) {
    let mut init = [0u32; 16];
    init[0..4].copy_from_slice(&CHACHA_CONST);
    init[4..12].copy_from_slice(key);
    init[12] = *counter;
    init[13..16].copy_from_slice(nonce);

    let mut x = init;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }

    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }

    // Advance counter, rolling into nonce[0] on 32-bit wrap.
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        nonce[0] = nonce[0].wrapping_add(1);
    }

    // Scrub temporary ChaCha state from stack.
    zero_volatile(x.as_mut_ptr() as *mut u8, core::mem::size_of_val(&x));
    zero_volatile(init.as_mut_ptr() as *mut u8, core::mem::size_of_val(&init));
}

impl ChaChaRng {
    const fn new() -> Self {
        Self {
            key: [
                0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344,
                0xa409_3822, 0x299f_31d0, 0x082e_fa98, 0xec4e_6c89,
            ],
            counter: 1,
            nonce: [0x4528_21e6, 0x38d0_1377, 0xbe54_66cf],
            source: RngSource::Uninit,
            initialized: false,
        }
    }

    fn chacha20_block(&mut self, out: &mut [u8; 64]) {
        chacha20_block_raw(&self.key, &mut self.counter, &mut self.nonce, out);
    }

    /// Fast-key-erasure ratchet: overwrite the 256-bit key with fresh ChaCha20
    /// output so a future state compromise cannot recover past outputs.
    fn ratchet(&mut self) {
        let mut block = [0u8; 64];
        self.chacha20_block(&mut block);
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        zero_slice_volatile(&mut block);
    }

    /// Mix arbitrary entropy bytes into the key with full 256-bit ChaCha20 diffusion.
    fn mix_bytes(&mut self, data: &[u8]) {
        let mut idx = 0;
        while idx < data.len() {
            let mut chunk = [0u8; 32];
            let take = (data.len() - idx).min(32);
            chunk[..take].copy_from_slice(&data[idx..idx + take]);
            for i in 0..8 {
                let w = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
                self.key[i] ^= w;
            }
            let t = read_cntvct();
            self.nonce[1] ^= t as u32;
            self.nonce[2] ^= (t >> 32) as u32;
            self.ratchet();
            zero_slice_volatile(&mut chunk);
            idx += take;
        }
        if data.is_empty() {
            let t = read_cntvct();
            self.nonce[1] ^= t as u32;
            self.nonce[2] ^= (t >> 32) as u32;
            self.ratchet();
        }
    }

    fn upgrade_source(&mut self, src: RngSource) {
        if src.rank() > self.source.rank() {
            self.source = src;
        }
    }

    fn init_early_locked(&mut self) {
        if self.initialized {
            return;
        }
        // Sample ARM Generic Timer counter jitter across ISB barriers.
        let mut jitter = [0u8; 64];
        let mut acc: u64 = read_cntvct();
        for (i, slot) in jitter.iter_mut().enumerate() {
            unsafe { asm!("isb", options(nomem, nostack)) };
            let now = read_cntvct();
            let delta = now.wrapping_sub(acc);
            acc = acc.rotate_left(7) ^ now ^ delta.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            *slot = (acc ^ (i as u64)) as u8;
        }
        self.mix_bytes(&jitter);
        zero_slice_volatile(&mut jitter);
        self.upgrade_source(RngSource::CntvctJitter);

        // Probe ARMv8.5-RNG (`RNDR`) safely via ID_AA64ISAR0_EL1[63:60].
        if has_arm_rndr() {
            let mut hw = [0u8; 32];
            let mut ok = true;
            for chunk in hw.chunks_exact_mut(8) {
                if let Some(v) = read_arm_rndr() {
                    chunk.copy_from_slice(&v.to_le_bytes());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                self.mix_bytes(&hw);
                self.upgrade_source(RngSource::ArmRndr);
            }
            zero_slice_volatile(&mut hw);
        }

        self.initialized = true;
        BYTES_SINCE_RESEED.store(0, Ordering::Relaxed);
    }

    /// Fast-key-erasure draw under `RNG.lock()`:
    /// - For `<= 32` bytes, produces the output directly in one ChaCha20 block.
    /// - For `> 32` bytes, ratchets `self.key` and returns an independent ephemeral
    ///   `(key, nonce)` so the caller streams the output outside `RNG.lock()` with IRQs enabled.
    fn draw_or_derive_locked(&mut self, out: &mut [u8]) -> Option<([u32; 8], [u32; 3])> {
        if !self.initialized {
            self.init_early_locked();
        }
        let mut block = [0u8; 64];
        self.chacha20_block(&mut block);
        // First 32 bytes immediately replace the global RNG key (fast-key-erasure).
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        if out.len() <= 32 {
            out.copy_from_slice(&block[32..32 + out.len()]);
            zero_slice_volatile(&mut block);
            None
        } else {
            let mut eph_key = [0u32; 8];
            for i in 0..8 {
                eph_key[i] = u32::from_le_bytes([
                    block[32 + i * 4],
                    block[32 + i * 4 + 1],
                    block[32 + i * 4 + 2],
                    block[32 + i * 4 + 3],
                ]);
            }
            let eph_nonce = self.nonce;
            self.nonce[0] = self.nonce[0].wrapping_add(1);
            zero_slice_volatile(&mut block);
            Some((eph_key, eph_nonce))
        }
    }
}

static RNG: IrqSpinLock<ChaChaRng> = IrqSpinLock::new(ChaChaRng::new());
static HW_SOURCE: IrqSpinLock<Option<Arc<dyn EntropyDevice>>> = IrqSpinLock::new(None);
static BYTES_SINCE_RESEED: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn read_cntvct() -> u64 {
    let val: u64;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) val, options(nomem, nostack)) };
    val
}

/// Returns true if CPU advertises FEAT_RNG (`ID_AA64ISAR0_EL1.RNDR != 0`).
#[inline]
fn has_arm_rndr() -> bool {
    let isar0: u64;
    unsafe { asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack)) };
    ((isar0 >> 60) & 0xf) != 0
}

/// Read 64 bits from ARMv8.5 `RNDR` (`S3_3_C2_C4_0`). Retries briefly on NZCV.Z=1.
fn read_arm_rndr() -> Option<u64> {
    for _ in 0..4 {
        let val: u64;
        let ok: u64;
        unsafe {
            asm!(
                "mrs {val}, s3_3_c2_c4_0",
                "cset {ok}, ne",
                val = out(reg) val,
                ok = out(reg) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Early boot initialization (jitter + optional ARMv8.5 RNDR).
pub fn init_early() {
    RNG.lock().init_early_locked();
}

/// Mix FDT `/chosen/rng-seed` into the CSPRNG and immediately volatile-zero
/// the seed bytes in FDT RAM so userspace cannot read the boot seed.
pub fn mix_fdt_seed(seed: &mut [u8]) {
    if !seed.is_empty() {
        let mut rng = RNG.lock();
        rng.init_early_locked();
        rng.mix_bytes(seed);
        rng.upgrade_source(RngSource::FdtSeed);
        BYTES_SINCE_RESEED.store(0, Ordering::Relaxed);
    }
    zero_slice_volatile(seed);
}

/// Register a hardware entropy driver (e.g. `virtio-rng`) and immediately pull
/// 64 bytes of hardware entropy to seed the CSPRNG.
pub fn register_hw_source(dev: Arc<dyn EntropyDevice>) {
    let mut seed = [0u8; 64];
    let got = dev.fill_entropy(&mut seed).unwrap_or(0);
    if got > 0 {
        let mut rng = RNG.lock();
        rng.init_early_locked();
        rng.mix_bytes(&seed[..got]);
        rng.upgrade_source(RngSource::VirtioRng);
        BYTES_SINCE_RESEED.store(0, Ordering::Relaxed);
    }
    zero_slice_volatile(&mut seed);
    *HW_SOURCE.lock() = Some(dev);
}

/// Attempt a periodic hardware reseed without holding `RNG` across driver I/O.
/// Lock-free on the common path (`BYTES_SINCE_RESEED < RESEED_INTERVAL_BYTES`).
fn maybe_reseed_from_hw() {
    if BYTES_SINCE_RESEED.load(Ordering::Relaxed) < RESEED_INTERVAL_BYTES {
        return;
    }
    // Reset counter upfront so a failing hardware RNG never causes a per-call retry storm.
    BYTES_SINCE_RESEED.store(0, Ordering::Relaxed);

    let mut reseeded = false;
    let dev = HW_SOURCE.lock().clone();
    if let Some(dev) = dev {
        let mut buf = [0u8; 32];
        if let Ok(n) = dev.fill_entropy(&mut buf) {
            if n > 0 {
                let mut rng = RNG.lock();
                rng.mix_bytes(&buf[..n]);
                rng.upgrade_source(RngSource::VirtioRng);
                reseeded = true;
            }
        }
        zero_slice_volatile(&mut buf);
    }
    if !reseeded && has_arm_rndr() {
        if let Some(v) = read_arm_rndr() {
            let mut b = v.to_le_bytes();
            let mut rng = RNG.lock();
            rng.mix_bytes(&b);
            zero_slice_volatile(&mut b);
            reseeded = true;
        }
    }
    if !reseeded {
        // Fallback: refresh with timer counter jitter.
        let mut rng = RNG.lock();
        rng.mix_bytes(&[]);
    }
}

/// Fill `out` with cryptographically strong random bytes.
/// Large outputs stream lock-free with IRQs enabled from an ephemeral fast-key-erasure key.
pub fn fill_bytes(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    maybe_reseed_from_hw();
    let eph = RNG.lock().draw_or_derive_locked(out);
    if let Some((mut eph_key, mut eph_nonce)) = eph {
        let mut eph_counter: u32 = 1;
        let mut block = [0u8; 64];
        let mut off = 0usize;
        while off < out.len() {
            chacha20_block_raw(&eph_key, &mut eph_counter, &mut eph_nonce, &mut block);
            let n = (out.len() - off).min(64);
            out[off..off + n].copy_from_slice(&block[..n]);
            off += n;
        }
        zero_slice_volatile(&mut block);
        zero_volatile(
            eph_key.as_mut_ptr() as *mut u8,
            core::mem::size_of_val(&eph_key),
        );
        zero_volatile(
            eph_nonce.as_mut_ptr() as *mut u8,
            core::mem::size_of_val(&eph_nonce),
        );
    }
    BYTES_SINCE_RESEED.fetch_add(out.len(), Ordering::Relaxed);
}

/// Generate a cryptographically strong random `u64` (for ASLR, stack canaries, etc.).
pub fn next_u64() -> u64 {
    let mut buf = [0u8; 8];
    fill_bytes(&mut buf);
    let val = u64::from_le_bytes(buf);
    zero_slice_volatile(&mut buf);
    val
}

/// Estimated available entropy in bits (exposed via `/sys/kernel/security/entropy_avail`).
pub fn entropy_avail() -> u32 {
    let mut rng = RNG.lock();
    if !rng.initialized {
        rng.init_early_locked();
    }
    rng.source.entropy_bits()
}

/// Active entropy source name (exposed via `/sys/kernel/security/rng_source`).
pub fn source_name() -> &'static str {
    let mut rng = RNG.lock();
    if !rng.initialized {
        rng.init_early_locked();
    }
    rng.source.as_str()
}

/// Character device `FileOps` backing `/dev/random` and `/dev/urandom`.
pub struct CharRngDevice {
    pub rdev: u64,
}

impl FileOps for CharRngDevice {
    fn read(&self, _offset: usize, buf: &mut [u8], _flags: u32) -> KResult<usize> {
        fill_bytes(buf);
        Ok(buf.len())
    }

    fn write(&self, _offset: usize, buf: &[u8], _flags: u32) -> KResult<usize> {
        // Writing to /dev/{u,}random mixes caller bytes without inflating entropy estimate.
        if !buf.is_empty() {
            let mut rng = RNG.lock();
            rng.init_early_locked();
            rng.mix_bytes(&buf[..buf.len().min(512)]);
        }
        Ok(buf.len())
    }

    fn poll_events(&self) -> u16 {
        POLLIN | POLLOUT
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            mode: S_IFCHR | 0o666,
            nlink: 1,
            rdev: self.rdev,
            blksize: 4096,
            ..Stat::default()
        })
    }

    fn is_device(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn ioctl(&self, _req: u64, _arg: u64, _caller_pid: u32) -> KResult<u64> {
        Err(EOPNOTSUPP)
    }
}
