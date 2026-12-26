//! Minimal, stable-Rust implementation of the Limine boot protocol structs we need.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char};
use core::ptr::null_mut;

pub const COMMON_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];

#[repr(C)]
pub struct BaseRevision {
    magic: UnsafeCell<[u64; 3]>,
}

unsafe impl Send for BaseRevision {}
unsafe impl Sync for BaseRevision {}

impl BaseRevision {
    pub const fn with_revision(revision: u64) -> Self {
        Self {
            magic: UnsafeCell::new([0xf9562b2d5c95a6c8, 0x6a7b384944536bdc, revision]),
        }
    }

    #[allow(dead_code)]
    pub fn is_supported(&self) -> bool {
        unsafe { (self.magic.get() as *const u64).add(2).read_volatile() == 0 }
    }

    #[allow(dead_code)]
    pub fn actual_revision(&self) -> Option<u64> {
        let val = unsafe { (self.magic.get() as *const u64).add(1).read_volatile() };
        if val == 0x6a7b384944536bdc {
            None
        } else {
            Some(val)
        }
    }
}

#[repr(C)]
pub struct RequestsStartMarker([u64; 4]);

impl RequestsStartMarker {
    pub const fn new() -> Self {
        Self([
            0xf6b8f4b39de7d1ae,
            0xfab91a6940fcb9cf,
            0x785c6ed015d3e316,
            0x181e920a7852b9d9,
        ])
    }
}

#[repr(C)]
pub struct RequestsEndMarker([u64; 2]);

impl RequestsEndMarker {
    pub const fn new() -> Self {
        Self([0xadc0e0531bb10d03, 0x9572709f31764c62])
    }
}

#[repr(C)]
pub struct Request<Resp> {
    magic: [u64; 2],
    id: [u64; 2],
    revision: u64,
    response: UnsafeCell<*mut Response<Resp>>,
}

unsafe impl<Resp> Send for Request<Resp> {}
unsafe impl<Resp> Sync for Request<Resp> {}

impl<Resp> Request<Resp> {
    pub const fn new(id: [u64; 2], revision: u64) -> Self {
        Self {
            magic: COMMON_MAGIC,
            id,
            revision,
            response: UnsafeCell::new(null_mut()),
        }
    }

    pub fn response(&self) -> Option<&'static Response<Resp>> {
        let ptr = unsafe { self.response.get().read_volatile() };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*ptr })
        }
    }
}

#[repr(C)]
pub struct Response<T> {
    pub revision: u64,
    pub data: T,
}

unsafe impl<T> Send for Response<T> {}
unsafe impl<T> Sync for Response<T> {}

// --- Bootloader Info ---
#[repr(C)]
pub struct BootloaderInfoData {
    name: *const c_char,
    version: *const c_char,
}

impl BootloaderInfoData {
    pub fn name(&self) -> &str {
        if self.name.is_null() {
            "unknown"
        } else {
            unsafe { CStr::from_ptr(self.name).to_str().unwrap_or("invalid-utf8") }
        }
    }

    pub fn version(&self) -> &str {
        if self.version.is_null() {
            "unknown"
        } else {
            unsafe {
                CStr::from_ptr(self.version)
                    .to_str()
                    .unwrap_or("invalid-utf8")
            }
        }
    }
}

pub type BootloaderInfoRequest = Request<BootloaderInfoData>;

impl BootloaderInfoRequest {
    pub const fn default() -> Self {
        Self::new([0xf55038d8e2a1202f, 0x279426fcf5f59740], 0)
    }
}

// --- Firmware Type ---
pub const FIRMWARE_X86_BIOS: u64 = 0;
pub const FIRMWARE_EFI32: u64 = 1;
pub const FIRMWARE_EFI64: u64 = 2;

#[repr(C)]
pub struct FirmwareTypeData {
    pub firmware_type: u64,
}

pub type FirmwareTypeRequest = Request<FirmwareTypeData>;

impl FirmwareTypeRequest {
    pub const fn default() -> Self {
        Self::new([0x8c2f75d90bef28a8, 0x7045a4688eac00c3], 0)
    }
}

// --- Higher-Half Direct Map (HHDM) ---
#[repr(C)]
pub struct HhdmData {
    pub offset: u64,
}

pub type HhdmRequest = Request<HhdmData>;

impl HhdmRequest {
    pub const fn default() -> Self {
        Self::new([0x48dcf1cb8ad2b852, 0x63984e959a98244b], 0)
    }
}

// --- Memory Map ---
pub const MEMMAP_USABLE: u64 = 0;
#[allow(dead_code)]
pub const MEMMAP_RESERVED: u64 = 1;
#[allow(dead_code)]
pub const MEMMAP_ACPI_RECLAIMABLE: u64 = 2;
#[allow(dead_code)]
pub const MEMMAP_ACPI_NVS: u64 = 3;
#[allow(dead_code)]
pub const MEMMAP_BAD_MEMORY: u64 = 4;
#[allow(dead_code)]
pub const MEMMAP_BOOTLOADER_RECLAIMABLE: u64 = 5;
#[allow(dead_code)]
pub const MEMMAP_EXECUTABLE_AND_MODULES: u64 = 6;
#[allow(dead_code)]
pub const MEMMAP_FRAMEBUFFER: u64 = 7;

#[repr(C)]
pub struct MemmapEntry {
    pub base: u64,
    pub length: u64,
    pub entry_type: u64,
}

#[repr(C)]
pub struct MemmapData {
    entry_count: u64,
    entries: *const *const MemmapEntry,
}

impl MemmapData {
    pub fn entries(&self) -> &[&'static MemmapEntry] {
        if self.entries.is_null() {
            &[]
        } else {
            unsafe {
                core::slice::from_raw_parts(
                    self.entries as *const &'static MemmapEntry,
                    self.entry_count as usize,
                )
            }
        }
    }
}

pub type MemmapRequest = Request<MemmapData>;

impl MemmapRequest {
    pub const fn default() -> Self {
        Self::new([0x67cf3d9d378a806f, 0xe304acdfc50c3c62], 0)
    }
}

// --- Framebuffer ---
#[repr(C)]
pub struct Framebuffer {
    pub address: *mut u8,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    _reserved: [u8; 7],
    pub edid_size: u64,
    pub edid: *const u8,
}

#[repr(C)]
pub struct FramebufferData {
    framebuffer_count: u64,
    framebuffers: *const *const Framebuffer,
}

impl FramebufferData {
    pub fn framebuffers(&self) -> &[&'static Framebuffer] {
        if self.framebuffers.is_null() {
            &[]
        } else {
            unsafe {
                core::slice::from_raw_parts(
                    self.framebuffers as *const &'static Framebuffer,
                    self.framebuffer_count as usize,
                )
            }
        }
    }
}

pub type FramebufferRequest = Request<FramebufferData>;

impl FramebufferRequest {
    pub const fn default() -> Self {
        Self::new([0x9d5827dcd881dd75, 0xa3148604f6fab11b], 0)
    }
}
