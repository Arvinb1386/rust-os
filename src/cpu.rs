//! CPU memory-protection features: SMEP/SMAP detection and CR4 control.
//!
//! `enable_protections` runs once during boot on the BSP: it checks CPUID leaf 7
//! for Supervisor Mode Execution Prevention (EBX bit 7) and Supervisor Mode Access
//! Prevention (EBX bit 20), sets the matching CR4 bits (20 and 21), and records the
//! live state. All kernel reads/writes of user memory go through the HHDM (see
//! `task::copy_from_current` / `copy_to_current`), so SMAP never sees a supervisor
//! access to a user virtual address.

use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;

const CPUID_SMEP_BIT: u32 = 1 << 7;
const CPUID_SMAP_BIT: u32 = 1 << 20;

const STATE_SMEP_SUPPORTED: u8 = 1 << 0;
const STATE_SMAP_SUPPORTED: u8 = 1 << 1;
const STATE_SMEP_ENABLED: u8 = 1 << 2;
const STATE_SMAP_ENABLED: u8 = 1 << 3;

static STATE: AtomicU8 = AtomicU8::new(0);

#[inline]
/// Enables SSE/SSE2 state saving in the kernel (CR4.OSFXSR/OSXMMEXCPT). x86_64
/// requires SSE2, but firmware may leave the enable bits clear, which turns the
/// first XMM instruction (MSVC's `memset` uses `movq xmm`) into a #UD.
pub fn enable_sse_state() {
    let cr4 = read_cr4();
    let want = cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT;
    if want != cr4 {
        unsafe { write_cr4(want) };
    }
}

pub fn read_cr4() -> u64 {
    let cr4: u64;
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    cr4
}

/// Loads `cr4` directly. The caller must keep all required bits (PAE, PGE, OSFXSR,
/// OSXMMEXCPT, ...) intact.
///
/// # Safety
/// Writing CR4 with bit changes can fault or change the paging/feature contract of
/// the running kernel; only call with values derived from the current CR4.
#[inline]
pub unsafe fn write_cr4(cr4: u64) {
    unsafe {
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
    }
}

/// Allows supervisor access to user pages (clears SMAP's AC blocking) for the
/// current critical region. Pair with [`clac`].
///
/// # Safety
/// Only use around a deliberately validated user-memory access.
#[allow(dead_code)]
#[inline]
pub unsafe fn stac() {
    unsafe {
        asm!("stac", options(nomem, nostack, preserves_flags));
    }
}

/// Ends a [`stac`] region.
///
/// # Safety
/// Must pair with a preceding `stac`.
#[allow(dead_code)]
#[inline]
pub unsafe fn clac() {
    unsafe {
        asm!("clac", options(nomem, nostack, preserves_flags));
    }
}

fn max_basic_leaf() -> u32 {
    let eax: u32;
    unsafe {
        asm!(
            "push rbx",
            "xor eax, eax",
            "cpuid",
            "pop rbx",
            out("eax") eax,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    eax
}

fn leaf7_ebx() -> u32 {
    let eax: u32;
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 7",
            "xor ecx, ecx",
            "cpuid",
            "mov eax, ebx",
            "pop rbx",
            out("eax") eax,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    eax
}

/// Returns `(smep_supported, smap_supported)` from CPUID leaf 7 EBX.
pub fn detect() -> (bool, bool) {
    if max_basic_leaf() < 7 {
        return (false, false);
    }
    let ebx = leaf7_ebx();
    (ebx & CPUID_SMEP_BIT != 0, ebx & CPUID_SMAP_BIT != 0)
}

/// Enables CR4.SMEP / CR4.SMAP when the CPU supports them and returns the resulting
/// `(smep_enabled, smap_enabled)` read back from CR4.
pub fn enable_protections() -> (bool, bool) {
    let (smep_ok, smap_ok) = detect();
    let mut bits = 0u8;
    if smep_ok {
        bits |= STATE_SMEP_SUPPORTED;
    }
    if smap_ok {
        bits |= STATE_SMAP_SUPPORTED;
    }
    let mut cr4 = read_cr4();
    if smep_ok {
        cr4 |= CR4_SMEP;
    }
    if smap_ok {
        cr4 |= CR4_SMAP;
    }
    if smep_ok || smap_ok {
        unsafe {
            write_cr4(cr4);
        }
    }
    let after = read_cr4();
    let smep_on = after & CR4_SMEP != 0;
    let smap_on = after & CR4_SMAP != 0;
    if smep_on {
        bits |= STATE_SMEP_ENABLED;
    }
    if smap_on {
        bits |= STATE_SMAP_ENABLED;
    }
    STATE.store(bits, Ordering::Relaxed);
    (smep_on, smap_on)
}

/// `(smep_supported, smap_supported, smep_enabled, smap_enabled)`.
pub fn state() -> (bool, bool, bool, bool) {
    let s = STATE.load(Ordering::Relaxed);
    (
        s & STATE_SMEP_SUPPORTED != 0,
        s & STATE_SMAP_SUPPORTED != 0,
        s & STATE_SMEP_ENABLED != 0,
        s & STATE_SMAP_ENABLED != 0,
    )
}
