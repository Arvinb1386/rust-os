#![no_std]
#![no_main]

use user::*;

/// Deliberately dereferences an unmapped kernel address: the kernel kills this task
/// with a page fault (vector 14) and reports the fault status to its parent.
#[unsafe(no_mangle)]
pub extern "C" fn user_main(_argc: i64, _argv: *const *const u8) -> i64 {
    eprint("crash: about to touch an unmapped kernel address\n");
    let bad = 0xffff_ffff_8000_0000u64 as *const u64;
    let _ = unsafe { core::ptr::read_volatile(bad) };
    eprint("crash: survived?!\n");
    1
}
