#![no_std]
#![no_main]

extern crate alloc;

mod ac97;
mod acpi_info;
mod allinfs;
mod apic;
mod audio;
mod block_cache;
mod boot_splash;
mod browser;
mod console;
mod cpu;
mod disk;
mod disk_crypto;
mod driver;
mod e1000;
mod elf;
mod fat32;
mod file_manager;
mod font;
mod framebuffer;
mod gdt;
mod gui;
mod installer;
mod interrupts;
mod io;
mod ipc;
mod journal;
mod keyboard;
mod limine;
mod logger;
mod memory;
mod mouse;
mod net;
mod nic;
mod nvme;
mod xhci;
mod objects;
mod pci;
mod pcnet;
mod pe;
mod pic;
mod power;
mod program;
mod ramfs;
mod registry;
mod rng;
mod rtc;
mod rtl8139;
mod sandbox;
mod security;
mod selftest;
mod serial;
mod service;
mod shm;
mod smp;
mod sync;
mod syscall;
mod sysinfo;
mod task;
mod terminal;
mod text_bidi;
mod tls;
mod ui;
mod updater;
mod verify;
mod version;
mod vfs;
mod virtio_bus;
mod virtio_net;
mod vmm;
mod win32;
mod window;
mod win_abi;

use core::panic::PanicInfo;

use limine::{
    BaseRevision, BootloaderInfoRequest, ExecutableFileRequest, FIRMWARE_EFI32, FIRMWARE_EFI64,
    FIRMWARE_X86_BIOS, FirmwareTypeRequest, FramebufferRequest, HhdmRequest, MemmapRequest,
    ModuleRequest, RequestsEndMarker, RequestsStartMarker, RsdpRequest,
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
static RSDP_REQUEST: RsdpRequest = RsdpRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MEMMAP_REQUEST: MemmapRequest = MemmapRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static EXECUTABLE_FILE_REQUEST: ExecutableFileRequest = ExecutableFileRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests")]
static MODULE_REQUEST: ModuleRequest = ModuleRequest::default();

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static _REQUESTS_END_MARKER: RequestsEndMarker = RequestsEndMarker::new();

fn hlt_loop() -> ! {
    power::idle_loop()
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
    logger::init();

    let fw = firmware_label();
    log::info!("{} (x86_64, {}) boot started", version::OS_TITLE, fw);
    log::info!(
        "x86_64 interrupts enabled: {}",
        x86_64::instructions::interrupts::are_enabled()
    );

    // Verified boot: authenticate the Limine-loaded kernel image before anything else runs.
    if let Some(exec_resp) = EXECUTABLE_FILE_REQUEST.response()
        && let Some(exec_file) = exec_resp.data.file()
    {
        let bytes = exec_file.bytes();
        verify::record_kernel_image(bytes);
        match verify::verify_image(bytes) {
            Ok(()) => serial::_print(format_args!(
                "[ OK ] verified boot: kernel signature ok ({}; image={} bytes)\n",
                verify::KEY_ALGO,
                bytes.len()
            )),
            Err(e) => {
                serial::_print(format_args!(
                    "[FAIL] verified boot: kernel image rejected ({})\n",
                    e.as_str()
                ));
                panic!("verified boot: kernel image is not signed by the trusted key");
            }
        }
    } else {
        serial::_print(format_args!(
            "[WARN] verified boot: Limine executable file response missing\n"
        ));
    }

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

    boot_splash::show("Initializing core systems...");
    serial::_print(format_args!(
        "[ OK ] {} ({}, {}x{})\n",
        version::OS_TITLE,
        fw,
        fb_width,
        fb_height
    ));

    gdt::init();
    cpu::enable_sse_state();
    let (smep_on, smap_on) = cpu::enable_protections();
    let (smep_sup, smap_sup, _, _) = cpu::state();
    serial::_print(format_args!(
        "[ OK ] CPU hardening: SMEP={} (cpuid={}) SMAP={} (cpuid={}) cr4={:#x}\n",
        if smep_on { "on" } else { "off" },
        smep_sup,
        if smap_on { "on" } else { "off" },
        smap_sup,
        cpu::read_cr4()
    ));
    pic::init();
    pic::init_pit(interrupts::TIMER_HZ as u32);
    interrupts::init();
    interrupts::init_syscall();
    rng::seed();
    let dt = rtc::read_datetime();
    boot_splash::set_progress(20, "Initializing memory...");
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
            serial::_print(format_args!(
                "[ OK ] KASLR: kernel_heap_base={:#x} heap_phys={:#x} pmm_start={} | kernel_image=0xffffffff80000000 (fixed, non-PIE) hhdm={:#x} (Limine)\n",
                memory::heap_base(),
                memory::heap_base().wrapping_sub(hhdm_offset),
                memory::pmm_start_frame(),
                hhdm_offset
            ));
        }
        None => panic!("Failed to initialize PMM or kernel heap!"),
    }

    if let Some(rsdp_resp) = RSDP_REQUEST.response() {
        match acpi_info::init(rsdp_resp.data.address, hhdm_offset) {
            Some(info) => {
                log::info!(
                    "ACPI rev={} RSDP=0x{:x} CPUs={} APIC={}",
                    info.revision,
                    info.rsdp_phys,
                    info.cpu_count,
                    info.has_apic
                );
                if let Some(ap) = apic::init(info, hhdm_offset) {
                    log::info!(
                        "APIC ready: LAPIC id={} ver={:#x} bsp={} IOAPIC ver={:#x} redirs={}",
                        ap.lapic_id,
                        ap.lapic_version,
                        ap.is_bsp,
                        ap.ioapic_version,
                        ap.ioapic_max_redirs
                    );
                }
                smp::init(&info);
                log::info!(
                    "SMP topology: max_cpus={} online_cpus={} bsp_apic={}",
                    smp::max_cpus(),
                    smp::online_cpus(),
                    smp::current_cpu_id()
                );
                power::init(info.rsdp_phys, hhdm_offset);
            }
            None => log::warn!("ACPI tables unavailable"),
        }
    }
    task::init();
    serial::_print(format_args!(
        "[ OK ] sandbox: {}\n",
        sandbox::boot_summary()
    ));
    serial::_print(format_args!(
        "[ OK ] ASLR: per-process stack_top in [{:#x}, {:#x}), mmap_base in [{:#x}, {:#x}) | ET_EXEC image base fixed 0x400000, ET_DYN load bias randomized\n",
        task::USER_STACK_TOP - task::ASLR_STACK_SPAN_PAGES * vmm::PAGE,
        task::USER_STACK_TOP - vmm::PAGE,
        task::MMAP_BASE,
        task::MMAP_BASE + task::ASLR_MMAP_SPAN_PAGES * vmm::PAGE
    ));

    log::info!("Text BiDi/Persian shaping self-check: {}", text_bidi::self_check());
    let mut ramfs = ramfs::RamFs::new();
    let (file_count, fs_bytes) = ramfs.stats();
    serial::_print(format_args!(
        "[ OK ] RamFS mounted ({} files, {} bytes)\n",
        file_count, fs_bytes
    ));

    keyboard::init();
    mouse::init(fb_width, fb_height);
    interrupts::enable();
    if let Some(cal) = apic::calibrate_timer() {
        log::info!("APIC timer calibrated: {} ticks / 10ms (div 16)", cal);
    }
    boot_splash::set_progress(45, "Detecting network adapter...");
    serial::_print(format_args!("[ OK ] PS/2 keyboard & mouse enabled\n"));

    // Auto-detect any supported Ethernet NIC across all PCI buses and acquire DHCP.
    let virtio_count = virtio_bus::init();
    let nvme_count = nvme::init(hhdm_offset);
    let xhci_devices = xhci::init(hhdm_offset);
    if let Some(x) = xhci::summary() {
        serial::_print(format_args!(
            "[ OK ] xHCI: {:04x}:{:04x} at PCI {:02x}:{:02x} bar0={:#x} ports={} connected={} devices={} (kbd={})\n",
            x.vendor_id,
            x.device_id,
            x.bus,
            x.pci_slot,
            x.bar0_phys,
            x.max_ports,
            x.connected_ports,
            x.devices,
            x.hid_keyboards
        ));
    } else {
        serial::_print(format_args!("[WARN] No xHCI controller detected.\n"));
    }
    let _ = xhci_devices;
    let audio_info = ac97::init();
    if let Some(a) = audio_info {
        serial::_print(format_args!(
            "[ OK ] AC'97 audio: {:04x}:{:04x} at PCI {:02x}:{:02x} nam={:#x} nabm={:#x} codec={:#06x} ext={:#06x} rate={} master_vol={:#06x} pcm_vol={:#06x} codec_ready={}\n",
            a.vendor_id,
            a.device_id,
            a.pci_bus,
            a.pci_slot,
            a.nam_base,
            a.nabm_base,
            a.codec_id,
            a.ext_id,
            a.sample_rate,
            a.master_vol,
            a.pcm_vol,
            a.codec_ready
        ));
        driver::register("ac97", driver::DriverKind::Audio, a.pci_bus, a.pci_slot, a.codec_ready);
    } else {
        serial::_print(format_args!("[WARN] No AC'97 audio controller detected.\n"));
    }
    let nic = nic::init_auto(hhdm_offset);
    if nic.present {
        driver::register(nic.driver_name, driver::DriverKind::Network, nic.pci_bus, nic.pci_slot, true);
    }
    log::info!(
        "Driver registry: {} entries (virtio={}, nvme={})",
        driver::count(),
        virtio_count,
        nvme_count
    );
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

    // Probe writable hard disks (AHCI SATA + ATA IDE) and mount FAT32 if installed.
    boot_splash::set_progress(70, "Mounting storage...");
    let disks = disk::init(hhdm_offset);
    let mut setup_payload = installer::SetupPayload::empty();
    let mut smoke_cfg: Option<selftest::SmokeConfig> = None;
    let mut setup_requested = false;
    if let Some(exec_resp) = EXECUTABLE_FILE_REQUEST.response()
        && let Some(exec_file) = exec_resp.data.file()
    {
        setup_payload.kernel_elf = exec_file.bytes();
        let cmdline = exec_file.cmdline();
        if cmdline.contains("setup=1") || exec_file.media_type == 1 {
            setup_payload.is_setup_iso = true;
        }
        setup_requested = cmdline.contains("setup=1");
        smoke_cfg = selftest::parse_cmdline(cmdline);
    }
    if let Some(mod_resp) = MODULE_REQUEST.response() {
        for m in mod_resp.data.modules() {
            let bytes: &'static [u8] = m.bytes();
            match m.cmdline() {
                "bootx64.efi" => setup_payload.bootx64_efi = bytes,
                "limine-bios.sys" => setup_payload.limine_bios_sys = bytes,
                "limine-hdd-boot.bin" => setup_payload.limine_hdd_boot = bytes,
                "user:sh" => setup_payload.user_sh = bytes,
                "user:hello" => setup_payload.user_hello = bytes,
                "user:echo" => setup_payload.user_echo = bytes,
                "user:cat" => setup_payload.user_cat = bytes,
                "user:ls" => setup_payload.user_ls = bytes,
                "user:crash" => setup_payload.user_crash = bytes,
                "user:rm" => setup_payload.user_rm = bytes,
                "user:cp" => setup_payload.user_cp = bytes,
                "user:touch" => setup_payload.user_touch = bytes,
                "user:init" => setup_payload.user_init = bytes,
                "user:svc" => setup_payload.user_svc = bytes,
                "user:idle" => setup_payload.user_idle = bytes,
                "user:wget" => setup_payload.user_wget = bytes,
                "user:beep" => setup_payload.user_beep = bytes,
                "user:reg" => setup_payload.user_reg = bytes,
                "user:sandbox" => setup_payload.user_sandbox = bytes,
                "user:vault" => setup_payload.user_vault = bytes,
                "user:sysfuzz" => setup_payload.user_sysfuzz = bytes,
                "user:guihello" => setup_payload.user_guihello = bytes,
                "user:pefile.exe" => setup_payload.user_pefile_exe = bytes,
                "user:pegui.exe" => setup_payload.user_pegui_exe = bytes,
                "user:dlltest.exe" => setup_payload.user_dlltest_exe = bytes,
                "user:pethreads.exe" => setup_payload.user_pethreads_exe = bytes,
                "user:pecrt.exe" => setup_payload.user_pecrt_exe = bytes,
                "user:pehttp.exe" => setup_payload.user_pehttp_exe = bytes,
                "user:pecom.exe" => setup_payload.user_pecom_exe = bytes,
                "user:pecrypto.exe" => setup_payload.user_pecrypto_exe = bytes,
                "user:peuictl.exe" => setup_payload.user_peuictl_exe = bytes,
                "user:peseh.exe" => setup_payload.user_peseh_exe = bytes,
                "user:hello.dll" => setup_payload.user_hello_dll = bytes,
                _ => {}
            }
        }
        if !setup_payload.bootx64_efi.is_empty() {
            setup_payload.is_setup_iso = true;
        }
    }

    let mut mounted_vol = None;
    for d in &disks {
        if let Ok(vol) = fat32::mount(d.id) {
            serial::_print(format_args!(
                "[ OK ] FAT32 mounted on Disk {} ({} MiB)\n",
                d.id, d.size_mib
            ));
            program::set_boot_volume(vol.clone());
            mounted_vol = Some(vol);
            break;
        }
    }
    // Built-in registry defaults plus /registry.dat from the boot volume when present.
    registry::init();

    // Normal boot (not the Setup ISO, not headless smoke): start /bin/init as the
    // first user process when the boot volume carries it.
    if smoke_cfg.is_none() && !setup_requested && mounted_vol.is_some() {
        match program::spawn_path_named("init", "/bin/init", &["init"], None) {
            Ok(pid) => serial::_print(format_args!("[ OK ] /bin/init started as pid {}\n", pid)),
            Err(e) => serial::_print(format_args!("[WARN] /bin/init not started: {}\n", e)),
        }
    }

    let cpu_vendor = sysinfo::cpu_vendor_string();
    let cpu_brand = sysinfo::cpu_brand_string();
    boot_splash::set_progress(100, "Launching desktop...");

    // Headless diagnostic mode (`smoke=1` on the kernel cmdline): runs DHCP, ping and
    // OTA checks, prints `SMOKE:` markers to COM1 and powers off without opening the GUI.
    if let Some(smoke) = smoke_cfg {
        selftest::run(&smoke, &mut ramfs);
    }

    // Launch straight into the Dark Clay + Glassmorphism desktop!
    gui::run(&mut ramfs, fw, cpu_vendor, &cpu_brand, setup_payload, mounted_vol);
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // Emergency (non-blocking) console path: a panic often happens while the normal
    // console lock is already held, and blocking there would deadlock instead of reporting.
    console::emergency_blank_line();
    log_err_emergency!("KERNEL PANIC");
    console::emergency_print_colored(console::ROSE, format_args!("{}\n", info));
    hlt_loop();
}
