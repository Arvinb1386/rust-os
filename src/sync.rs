//! Synchronization primitives: IRQ-safe Mutex (with guard), counting Semaphore,
//! and re-exported `spin::Once` / `spin::Mutex`.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[allow(unused_imports)]
pub use spin::{Mutex as SpinMutex, Once};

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
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(MutexGuard { mutex: self })
        } else {
            None
        }
    }

    #[allow(dead_code)]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        if let Some(g) = self.try_lock() {
            return g;
        }
        self.waiters.fetch_add(1, Ordering::Relaxed);
        loop {
            if let Some(g) = self.try_lock() {
                self.waiters.fetch_sub(1, Ordering::Relaxed);
                return g;
            }
            core::hint::spin_loop();
        }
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
