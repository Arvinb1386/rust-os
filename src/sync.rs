//! Synchronization primitives: IRQ-safe Mutex (with guard), counting Semaphore,
//! and re-exported `spin::Once` / `spin::Mutex`.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[allow(unused_imports)]
pub use spin::{Mutex as SpinMutex, Once};

/// Saves RFLAGS and disables interrupts. Every kernel spinlock must hold the CPU
/// with interrupts off: a timer tick can preempt the kernel main context in the
/// middle of a critical section, and the ring-3 syscall that then spins on the
/// same lock runs with interrupts disabled (interrupt gate), so it could never
/// be preempted again and the preempted holder could never resume.
#[inline]
pub(crate) fn irq_save_disable() -> u64 {
    let rflags: u64;
    unsafe {
        asm!("pushfq; pop {}", out(reg) rflags, options(nomem, preserves_flags));
        asm!("cli", options(nomem, nostack));
    }
    rflags
}

/// Restores the interrupt flag saved by [`irq_save_disable`].
#[inline]
pub(crate) fn irq_restore(rflags: u64) {
    if (rflags & (1 << 9)) != 0 {
        unsafe {
            asm!("sti", options(nomem, nostack));
        }
    }
}

/// Simple IRQ-safe spinlock exposing a closure-based `with`.
pub struct IrqSpin<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqSpin<T> {}

impl<T> IrqSpin<T> {
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let rflags = irq_save_disable();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let r = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        irq_restore(rflags);
        r
    }

    /// Non-blocking variant for exception/panic paths.
    pub fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let rflags = irq_save_disable();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            irq_restore(rflags);
            return None;
        }
        let r = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        irq_restore(rflags);
        Some(r)
    }
}

/// Cooperative IRQ-safe mutex suitable for kernel subsystems and future SMP.
pub struct Mutex<T> {
    locked: AtomicBool,
    waiters: AtomicUsize,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Mutex<T> {}
unsafe impl<T: Send> Send for Mutex<T> {}

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
    rflags: u64,
}

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            waiters: AtomicUsize::new(0),
            data: UnsafeCell::new(value),
        }
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }

    #[inline]
    #[allow(dead_code)]
    pub fn waiters(&self) -> usize {
        self.waiters.load(Ordering::Relaxed)
    }

    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        let rflags = irq_save_disable();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(MutexGuard { mutex: self, rflags })
        } else {
            irq_restore(rflags);
            None
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        let rflags = irq_save_disable();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.waiters.fetch_add(1, Ordering::Relaxed);
            loop {
                if self
                    .locked
                    .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    break;
                }
                core::hint::spin_loop();
            }
            self.waiters.fetch_sub(1, Ordering::Relaxed);
        }
        MutexGuard { mutex: self, rflags }
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex.locked.store(false, Ordering::Release);
        irq_restore(self.rflags);
    }
}

/// Counting semaphore for resource limits and producer/consumer coordination.
pub struct Semaphore {
    count: AtomicUsize,
    waiters: AtomicUsize,
}

impl Semaphore {
    pub const fn new(initial: usize) -> Self {
        Self {
            count: AtomicUsize::new(initial),
            waiters: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn available(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    pub fn try_acquire(&self) -> bool {
        let mut cur = self.count.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return false;
            }
            match self.count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    #[allow(dead_code)]
    pub fn acquire(&self) {
        if self.try_acquire() {
            return;
        }
        self.waiters.fetch_add(1, Ordering::Relaxed);
        while !self.try_acquire() {
            core::hint::spin_loop();
        }
        self.waiters.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn release(&self) {
        self.count.fetch_add(1, Ordering::Release);
    }
}
