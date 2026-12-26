#![no_std]
#![no_main]

extern crate alloc;

mod console;
mod e1000;
mod font;
mod framebuffer;
mod gdt;
mod gui;
mod interrupts;
mod io;
mod keyboard;
mod limine;
mod memory;
mod mouse;
mod net;
mod nic;
mod pci;
mod pcnet;
mod pic;
mod ramfs;
mod rng;
mod rtc;
mod rtl8139;
mod serial;
mod sysinfo;
mod tls;
mod updater;
mod version;
mod virtio_net;

use core::arch::asm;
use core::panic::PanicInfo;

use limine::{
    BaseRevision, BootloaderInfoRequest, FIRMWARE_EFI32, FIRMWARE_EFI64, FIRMWARE_X86_BIOS,
    FirmwareTypeRequest, FramebufferRequest, HhdmRequest, MemmapRequest, RequestsEndMarker,
    RequestsStartMarker,
};

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static _REQUESTS_START_MARKER: RequestsStartMarker = RequestsStartMarker::new();

#[used]
#[unsafe(link_section = ".limine_requests")]
static BASE_REVISION: BaseRevision = BaseRevision::with_revision(3);

#[used]
#[unsafe(link_section = ".limine_requests")]
static BOOTLOADER_INFO_REQUEST: BootloaderInfoRequest = BootloaderInfoRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FIRMWARE_TYPE_REQUEST: FirmwareTypeRequest = FirmwareTypeRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP_REQUEST: MemmapRequest = MemmapRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static _REQUESTS_END_MARKER: RequestsEndMarker = RequestsEndMarker::new();

fn hlt_loop() -> ! {
    loop {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

fn firmware_label() -> &'static str {
    match FIRMWARE_TYPE_REQUEST
        .response()
        .map(|r| r.data.firmware_type)
    {
        Some(FIRMWARE_X86_BIOS) => "BIOS",
        Some(FIRMWARE_EFI32) => "UEFI-32",
        Some(FIRMWARE_EFI64) => "UEFI-64",
        _ => "UNKNOWN",
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    serial::init();

    let fw = firmware_label();
    serial::_print(format_args!(
        "=== {} (x86_64, {}) ===\n",
        version::OS_TITLE,
        fw
    ));

    if let Some(info) = BOOTLOADER_INFO_REQUEST.response() {
        serial::_print(format_args!(
            "[INFO] Bootloader: {} {}\n",
            info.data.name(),
            info.data.version()
        ));
    }

    let (fb_width, fb_height) = FRAMEBUFFER_REQUEST
        .response()
        .and_then(|resp| resp.data.framebuffers().first().copied())
        .and_then(console::init)
        .unwrap_or((1280, 800));

    serial::_print(format_args!(
        "[ OK ] Framebuffer: {}x{}\n",
        fb_width, fb_height
    ));

    gdt::init();
    pic::init();
    pic::init_pit(interrupts::TIMER_HZ as u32);
    interrupts::init();
    rng::seed();
    let dt = rtc::read_datetime();
    serial::_print(format_args!(
        "[ OK ] GDT/TSS, PIC, PIT, IDT, RTC ({:04}-{:02}-{:02} {:02}:{:02}:{:02}Z) ready\n",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    ));

    let hhdm_offset = HHDM_REQUEST.response().map(|r| r.data.offset).unwrap_or(0);
    let memmap = MEMMAP_REQUEST
        .response()
        .map(|r| r.data.entries())
        .unwrap_or(&[]);

    match memory::init(memmap, hhdm_offset) {
        Some((frames, heap_bytes)) => {
            serial::_print(format_args!(
                "[ OK ] PMM & Heap ready ({} frames @ 4 KiB, {} MiB heap)\n",
                frames,
                heap_bytes / (1024 * 1024)
            ));
        }
        None => panic!("Failed to initialize PMM or kernel heap!"),
    }

    let mut ramfs = ramfs::RamFs::new();
    let (file_count, fs_bytes) = ramfs.stats();
    serial::_print(format_args!(
        "[ OK ] RamFS mounted ({} files, {} bytes)\n",
        file_count, fs_bytes
    ));

    keyboard::init();
    mouse::init(fb_width, fb_height);
    interrupts::enable();
    serial::_print(format_args!("[ OK ] PS/2 keyboard & mouse enabled\n"));

    // Auto-detect any supported Ethernet NIC across all PCI buses and acquire DHCP.
    let nic = nic::init_auto(hhdm_offset);
    if nic.present {
        serial::_print(format_args!(
            "[ OK ] {} NIC at PCI {:02x}:{:02x} (dev={:#06x}, mac={}, link={})\n",
            nic.driver_name,
            nic.pci_bus,
            nic.pci_slot,
            nic.device_id,
            net::format_mac(nic.mac),
            if nic.link_up { "UP" } else { "DOWN" }
        ));
    } else if let Some((vid, did)) = nic.unknown_pci {
        serial::_print(format_args!(
            "[WARN] Unsupported network controller {:04x}:{:04x}\n",
            vid, did
        ));
    } else {
        serial::_print(format_args!("[WARN] No network controller detected on PCI bus.\n"));
    }

    let cpu_vendor = sysinfo::cpu_vendor_string();
    let cpu_brand = sysinfo::cpu_brand_string();

    // Launch straight into the Dark Clay + Glassmorphism desktop!
    gui::run(&mut ramfs, fw, cpu_vendor, &cpu_brand);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    console::blank_line();
    log_err!("KERNEL PANIC");
    console::_print_colored(console::ROSE, format_args!("{}\n", info));
    hlt_loop();
}
