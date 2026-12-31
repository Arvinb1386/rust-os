//! Entropy source and custom `getrandom` backend for bare-metal TLS cryptography.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::interrupts::ticks;
use crate::rtc;

static RNG_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
/// Cached result of the CPUID check for RDRAND: 0 = unknown, 1 = unsupported, 2 = supported.
static HAS_RDRAND: AtomicU8 = AtomicU8::new(0);

#[inline]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

fn has_rdrand() -> bool {
    match HAS_RDRAND.load(Ordering::Relaxed) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    let ecx: u32;
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "pop rbx",
            out("ecx") ecx,
            out("eax") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    let supported = (ecx & (1 << 30)) != 0;
    HAS_RDRAND.store(if supported { 2 } else { 1 }, Ordering::Relaxed);
    supported
}

fn try_rdrand() -> Option<u64> {
    if !has_rdrand() {
        return None;
    }
    let mut val: u64 = 0;
    let mut ok: u8;
    for _ in 0..8 {
        unsafe {
            asm!(
                "rdrand {v}",
                "setc {ok}",
                v = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub fn next_u64() -> u64 {
    let hw = try_rdrand().unwrap_or(0);
    let tsc = rdtsc();
    let t = ticks();
    // Advance the shared state atomically so concurrent callers never lose an update
    // (e.g. a timer IRQ and a syscall/thread drawing entropy at the same time).
    let mut prev = RNG_STATE.load(Ordering::Relaxed);
    let mut mixed;
    loop {
        mixed = splitmix64(prev ^ tsc ^ t.rotate_left(17) ^ hw);
        match RNG_STATE.compare_exchange_weak(prev, mixed, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(current) => prev = current,
        }
    }
    splitmix64(mixed ^ rdtsc().rotate_right(13) ^ hw.rotate_left(29))
}

/// Deterministic PCG32 generator (64-bit LCG state, XSH-RR output) for the
/// syscall fuzz harness: a seed replays the exact same sequence.
pub struct Pcg32 {
    state: u64,
    inc: u64,
}

impl Pcg32 {
    pub fn new(seed: u64) -> Self {
        let mut g = Self {
            state: 0,
            inc: (seed ^ 0xDA3E_39CB_94B9_5BDB) | 1,
        };
        g.next_u32();
        g.state = g.state.wrapping_add(seed);
        g.next_u32();
        g
    }

    pub fn next_u32(&mut self) -> u32 {
        let old = self.state;
        self.state = old
            .wrapping_mul(6364136223846793005)
            .wrapping_add(self.inc);
        let xorshifted = (((old >> 18) ^ old) >> 27) as u32;
        let rot = (old >> 59) as u32;
        xorshifted.rotate_right(rot)
    }

    pub fn next_u64(&mut self) -> u64 {
        ((self.next_u32() as u64) << 32) | self.next_u32() as u64
    }

    /// Uniform value in `[0, bound)` (returns 0 for `bound <= 1`).
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        ((self.next_u64() as u128 * bound as u128) >> 64) as u64
    }
}

pub fn seed() {
    let ts = rtc::unix_timestamp();
    let tsc = rdtsc();
    let hw = try_rdrand().unwrap_or(0);
    let initial = splitmix64(ts ^ tsc ^ hw ^ 0xD6E8_FEB8_6659_FD93);
    RNG_STATE.store(initial, Ordering::Relaxed);
}

pub fn fill_bytes(dest: &mut [u8]) {
    let mut i = 0;
    while i < dest.len() {
        let word = next_u64().to_le_bytes();
        let take = (dest.len() - i).min(8);
        dest[i..i + take].copy_from_slice(&word[..take]);
        i += take;
    }
}

/// Custom backend hook for `getrandom` v0.4 (`--cfg getrandom_backend="custom"`).
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(dest, len) };
    fill_bytes(slice);
    Ok(())
}
