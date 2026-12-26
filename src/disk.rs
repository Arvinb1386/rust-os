//! Unified block storage driver supporting both **AHCI (SATA)** and **ATA/IDE (PIO)**.
//! Automatically skips ATAPI optical drives (CD/DVD-ROM) so only writable hard disks are exposed.

use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::io::{inb, outb};
use crate::{memory, pci, serial};

pub const SECTOR_SIZE: usize = 512;

#[derive(Clone, Debug)]
pub struct DiskInfo {
    pub id: usize,
    pub driver: &'static str,
    pub model: String,
    pub sectors: u64,
    pub size_mib: u64,
}

#[derive(Clone, Copy)]
enum DiskBackend {
    AtaPio {
        io_base: u16,
        ctrl_base: u16,
        slave: bool,
        lba48: bool,
    },
    Ahci {
        port_mmio: usize,
        cmd_list_virt: usize,
        cmd_tbl_virt: usize,
        cmd_tbl_phys: u64,
        dma_virt: usize,
        dma_phys: u64,
    },
}

struct DiskDev {
    info: DiskInfo,
    backend: DiskBackend,
}

struct DiskManager {
    hhdm_offset: u64,
    disks: Vec<DiskDev>,
}

impl DiskManager {
    const fn new() -> Self {
        Self {
            hhdm_offset: 0,
            disks: Vec::new(),
        }
    }
}

struct DiskLock {
    locked: AtomicBool,
    data: UnsafeCell<DiskManager>,
}

unsafe impl Sync for DiskLock {}

impl DiskLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(DiskManager::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut DiskManager) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let r = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        r
    }
}

static DISKS: DiskLock = DiskLock::new();

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let ret: u16;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
fn io_wait_ctrl(ctrl_base: u16) {
    unsafe {
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
        let _ = inb(ctrl_base);
    }
}

fn parse_ata_model(words: &[u16; 256]) -> String {
    let mut bytes = [0u8; 40];
    for i in 0..20 {
        let w = words[27 + i];
        bytes[i * 2] = (w >> 8) as u8;
        bytes[i * 2 + 1] = (w & 0xFF) as u8;
    }
    let s = core::str::from_utf8(&bytes).unwrap_or("Disk").trim();
    if s.is_empty() {
        String::from("Virtual Disk")
    } else {
        String::from(s)
    }
}

// --- ATA/IDE PIO Driver ---
const ATA_SR_BSY: u8 = 0x80;
const ATA_SR_DRQ: u8 = 0x08;
const ATA_SR_ERR: u8 = 0x01;
const ATA_SR_DF: u8 = 0x20;

fn ata_wait_not_busy(io_base: u16) -> bool {
    for _ in 0..2_000_000 {
        let st = unsafe { inb(io_base + 7) };
        if (st & ATA_SR_BSY) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn ata_wait_drq(io_base: u16) -> Result<(), &'static str> {
    for _ in 0..2_000_000 {
        let st = unsafe { inb(io_base + 7) };
        if (st & ATA_SR_BSY) == 0 {
            if (st & (ATA_SR_ERR | ATA_SR_DF)) != 0 {
                return Err("ATA I/O error");
            }
            if (st & ATA_SR_DRQ) != 0 {
                return Ok(());
            }
        }
        core::hint::spin_loop();
    }
    Err("ATA DRQ timeout")
}

fn ata_identify(io_base: u16, ctrl_base: u16, slave: bool) -> Option<(String, u64, bool)> {
    unsafe {
        if inb(io_base + 7) == 0xFF {
            return None;
        }
        // Disable IRQs on this channel (nIEN = bit 1)
        outb(ctrl_base, 0x02);
        outb(io_base + 6, if slave { 0xB0 } else { 0xA0 });
        io_wait_ctrl(ctrl_base);
        outb(io_base + 2, 0);
        outb(io_base + 3, 0);
        outb(io_base + 4, 0);
        outb(io_base + 5, 0);
        outb(io_base + 7, 0xEC); // IDENTIFY
        io_wait_ctrl(ctrl_base);

        let st = inb(io_base + 7);
        if st == 0 {
            return None;
        }
    }
    if !ata_wait_not_busy(io_base) {
        return None;
    }
    // Check signature for ATAPI / SATA (non-ATA-disk)
    let cl = unsafe { inb(io_base + 4) };
    let ch = unsafe { inb(io_base + 5) };
    if cl != 0 || ch != 0 {
        return None;
    }
    if ata_wait_drq(io_base).is_err() {
        return None;
    }

    let mut words = [0u16; 256];
    for w in &mut words {
        *w = unsafe { inw(io_base) };
    }

    let lba28 = (words[60] as u64) | ((words[61] as u64) << 16);
    let lba48_supported = (words[83] & (1 << 10)) != 0;
    let lba48 = (words[100] as u64)
        | ((words[101] as u64) << 16)
        | ((words[102] as u64) << 32)
        | ((words[103] as u64) << 48);

    let sectors = if lba48_supported && lba48 > 0 { lba48 } else { lba28 };
    if sectors < 20480 {
        return None;
    }
    let model = parse_ata_model(&words);
    Some((model, sectors, lba48_supported && lba48 > 0x0FFF_FFFF))
}

fn ata_rw(
    io_base: u16,
    ctrl_base: u16,
    slave: bool,
    lba48: bool,
    lba: u64,
    count: usize,
    buf: &mut [u8],
    write: bool,
) -> Result<(), &'static str> {
    if count == 0 {
        return Ok(());
    }
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(if lba48 { 128 } else { 128 });
        let cur_lba = lba + done as u64;
        if !ata_wait_not_busy(io_base) {
            return Err("ATA busy timeout");
        }
        unsafe {
            outb(ctrl_base, 0x02);
            if lba48 || cur_lba > 0x0FFF_FFFF {
                let drv = if slave { 0x50 } else { 0x40 };
                outb(io_base + 6, drv);
                io_wait_ctrl(ctrl_base);
                outb(io_base + 2, ((chunk >> 8) & 0xFF) as u8);
                outb(io_base + 3, ((cur_lba >> 24) & 0xFF) as u8);
                outb(io_base + 4, ((cur_lba >> 32) & 0xFF) as u8);
                outb(io_base + 5, ((cur_lba >> 40) & 0xFF) as u8);
                outb(io_base + 2, (chunk & 0xFF) as u8);
                outb(io_base + 3, (cur_lba & 0xFF) as u8);
                outb(io_base + 4, ((cur_lba >> 8) & 0xFF) as u8);
                outb(io_base + 5, ((cur_lba >> 16) & 0xFF) as u8);
                outb(io_base + 7, if write { 0x34 } else { 0x24 });
            } else {
                let drv = (if slave { 0xF0 } else { 0xE0 }) | (((cur_lba >> 24) & 0x0F) as u8);
                outb(io_base + 6, drv);
                io_wait_ctrl(ctrl_base);
                outb(io_base + 2, (chunk & 0xFF) as u8);
                outb(io_base + 3, (cur_lba & 0xFF) as u8);
                outb(io_base + 4, ((cur_lba >> 8) & 0xFF) as u8);
                outb(io_base + 5, ((cur_lba >> 16) & 0xFF) as u8);
                outb(io_base + 7, if write { 0x30 } else { 0x20 });
            }
        }

        for s in 0..chunk {
            ata_wait_drq(io_base)?;
            let off = (done + s) * SECTOR_SIZE;
            if write {
                for w in 0..256 {
                    let word = u16::from_le_bytes([buf[off + w * 2], buf[off + w * 2 + 1]]);
                    unsafe { outw(io_base, word) };
                }
            } else {
                for w in 0..256 {
                    let word = unsafe { inw(io_base) };
                    let bytes = word.to_le_bytes();
                    buf[off + w * 2] = bytes[0];
                    buf[off + w * 2 + 1] = bytes[1];
                }
            }
        }
        if write {
            ata_wait_not_busy(io_base);
        }
        done += chunk;
    }
    Ok(())
}

fn ata_flush(io_base: u16, slave: bool) -> Result<(), &'static str> {
    if !ata_wait_not_busy(io_base) {
        return Err("ATA flush timeout");
    }
    unsafe {
        outb(io_base + 6, if slave { 0xB0 } else { 0xA0 });
        outb(io_base + 7, 0xE7); // CACHE FLUSH
    }
    if !ata_wait_not_busy(io_base) {
        return Err("ATA flush timeout");
    }
    Ok(())
}

// --- AHCI (SATA) Driver ---
const AHCI_GHC: usize = 0x04;
const AHCI_PI: usize = 0x0C;

const PORT_CLB: usize = 0x00;
const PORT_CLBU: usize = 0x04;
const PORT_FB: usize = 0x08;
const PORT_FBU: usize = 0x0C;
const PORT_IS: usize = 0x10;
const PORT_IE: usize = 0x14;
const PORT_CMD: usize = 0x18;
const PORT_TFD: usize = 0x20;
const PORT_SIG: usize = 0x24;
const PORT_SSTS: usize = 0x28;
const PORT_SERR: usize = 0x30;
const PORT_CI: usize = 0x38;

const HBA_PXCMD_ST: u32 = 1 << 0;
const HBA_PXCMD_FRE: u32 = 1 << 4;
const HBA_PXCMD_FR: u32 = 1 << 14;
const HBA_PXCMD_CR: u32 = 1 << 15;

#[inline]
unsafe fn mmio_r32(addr: usize) -> u32 {
    unsafe { ptr::read_volatile(addr as *const u32) }
}

#[inline]
unsafe fn mmio_w32(addr: usize, val: u32) {
    unsafe { ptr::write_volatile(addr as *mut u32, val) }
}

#[repr(C)]
struct HbaCmdHeader {
    flags: u16,
    prdtl: u16,
    prdbc: u32,
    ctba: u32,
    ctbau: u32,
    rsv: [u32; 4],
}

#[repr(C)]
struct HbaPrdtEntry {
    dba: u32,
    dbau: u32,
    rsv0: u32,
    dbc: u32,
}

#[repr(C)]
struct HbaCmdTable {
    cfis: [u8; 64],
    acmd: [u8; 16],
    rsv: [u8; 48],
    prdt: [HbaPrdtEntry; 1],
}

fn ahci_stop_port(port: usize) {
    unsafe {
        let mut cmd = mmio_r32(port + PORT_CMD);
        cmd &= !HBA_PXCMD_ST;
        cmd &= !HBA_PXCMD_FRE;
        mmio_w32(port + PORT_CMD, cmd);
        for _ in 0..500_000 {
            let c = mmio_r32(port + PORT_CMD);
            if (c & (HBA_PXCMD_FR | HBA_PXCMD_CR)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

fn ahci_start_port(port: usize) {
    unsafe {
        for _ in 0..500_000 {
            if (mmio_r32(port + PORT_CMD) & HBA_PXCMD_CR) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let cmd = mmio_r32(port + PORT_CMD);
        mmio_w32(port + PORT_CMD, cmd | HBA_PXCMD_FRE | HBA_PXCMD_ST);
    }
}

fn ahci_issue_cmd(
    port: usize,
    cmd_list_virt: usize,
    cmd_tbl_virt: usize,
    cmd_tbl_phys: u64,
    dma_phys: u64,
    ata_cmd: u8,
    lba: u64,
    sectors: u16,
    byte_len: usize,
    write: bool,
) -> Result<(), &'static str> {
    unsafe {
        for _ in 0..1_000_000 {
            if (mmio_r32(port + PORT_TFD) & 0x88) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        mmio_w32(port + PORT_IS, 0xFFFF_FFFF);

        let hdr = &mut *(cmd_list_virt as *mut HbaCmdHeader);
        let cfl = 5u16; // 20 bytes / 4
        hdr.flags = cfl | if write { 1 << 6 } else { 0 };
        hdr.prdtl = if byte_len > 0 { 1 } else { 0 };
        hdr.prdbc = 0;
        hdr.ctba = cmd_tbl_phys as u32;
        hdr.ctbau = (cmd_tbl_phys >> 32) as u32;

        let tbl = &mut *(cmd_tbl_virt as *mut HbaCmdTable);
        ptr::write_bytes(tbl as *mut HbaCmdTable as *mut u8, 0, core::mem::size_of::<HbaCmdTable>());
        tbl.cfis[0] = 0x27; // Register H2D FIS
        tbl.cfis[1] = 0x80; // Command
        tbl.cfis[2] = ata_cmd;
        tbl.cfis[4] = (lba & 0xFF) as u8;
        tbl.cfis[5] = ((lba >> 8) & 0xFF) as u8;
        tbl.cfis[6] = ((lba >> 16) & 0xFF) as u8;
        tbl.cfis[7] = 1 << 6; // LBA mode
        tbl.cfis[8] = ((lba >> 24) & 0xFF) as u8;
        tbl.cfis[9] = ((lba >> 32) & 0xFF) as u8;
        tbl.cfis[10] = ((lba >> 40) & 0xFF) as u8;
        tbl.cfis[12] = (sectors & 0xFF) as u8;
        tbl.cfis[13] = ((sectors >> 8) & 0xFF) as u8;

        if byte_len > 0 {
            tbl.prdt[0].dba = dma_phys as u32;
            tbl.prdt[0].dbau = (dma_phys >> 32) as u32;
            tbl.prdt[0].dbc = ((byte_len - 1) as u32) | (1 << 31);
        }

        core::sync::atomic::fence(Ordering::SeqCst);
        mmio_w32(port + PORT_CI, 1);

        for _ in 0..5_000_000 {
            let ci = mmio_r32(port + PORT_CI);
            let is = mmio_r32(port + PORT_IS);
            if (is & (1 << 30)) != 0 {
                return Err("AHCI task file error");
            }
            if (ci & 1) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
    }
    Err("AHCI command timeout")
}

fn probe_ahci(hhdm_offset: u64, out: &mut Vec<DiskDev>) {
    for dev in pci::list_storage_devices() {
        if dev.subclass != 0x06 {
            continue;
        }
        let Some(abar_phys) = pci::read_bar_mmio(dev, 5) else {
            continue;
        };
        pci::enable_bus_master(dev);
        let Some(abar) = memory::map_mmio(abar_phys, 0x2000, hhdm_offset) else {
            continue;
        };
        unsafe {
            let ghc = mmio_r32(abar + AHCI_GHC);
            mmio_w32(abar + AHCI_GHC, ghc | (1 << 31)); // Enable AHCI mode
        }
        let pi = unsafe { mmio_r32(abar + AHCI_PI) };
        for p in 0..32usize {
            if (pi & (1 << p)) == 0 {
                continue;
            }
            let port = abar + 0x100 + p * 0x80;
            let ssts = unsafe { mmio_r32(port + PORT_SSTS) };
            let det = ssts & 0x0F;
            let ipm = (ssts >> 8) & 0x0F;
            if det != 3 || ipm != 1 {
                continue;
            }
            let sig = unsafe { mmio_r32(port + PORT_SIG) };
            if sig != 0x0000_0101 {
                continue; // Skip ATAPI / enclosure / port multiplier
            }

            let Some(clb_phys) = memory::alloc_frame() else {
                continue;
            };
            let Some(fb_phys) = memory::alloc_frame() else {
                continue;
            };
            let Some(tbl_phys) = memory::alloc_frame() else {
                continue;
            };
            let Some(dma_phys) = memory::alloc_frame() else {
                continue;
            };
            let clb_virt = (hhdm_offset + clb_phys) as usize;
            let fb_virt = (hhdm_offset + fb_phys) as usize;
            let tbl_virt = (hhdm_offset + tbl_phys) as usize;
            let dma_virt = (hhdm_offset + dma_phys) as usize;

            unsafe {
                ptr::write_bytes(clb_virt as *mut u8, 0, memory::PAGE_SIZE);
                ptr::write_bytes(fb_virt as *mut u8, 0, memory::PAGE_SIZE);
                ptr::write_bytes(tbl_virt as *mut u8, 0, memory::PAGE_SIZE);
                ptr::write_bytes(dma_virt as *mut u8, 0, memory::PAGE_SIZE);

                ahci_stop_port(port);
                mmio_w32(port + PORT_CLB, clb_phys as u32);
                mmio_w32(port + PORT_CLBU, (clb_phys >> 32) as u32);
                mmio_w32(port + PORT_FB, fb_phys as u32);
                mmio_w32(port + PORT_FBU, (fb_phys >> 32) as u32);
                mmio_w32(port + PORT_IE, 0);
                mmio_w32(port + PORT_IS, 0xFFFF_FFFF);
                mmio_w32(port + PORT_SERR, 0xFFFF_FFFF);
                ahci_start_port(port);
            }

            if ahci_issue_cmd(port, clb_virt, tbl_virt, tbl_phys, dma_phys, 0xEC, 0, 1, 512, false).is_err() {
                continue;
            }
            let mut words = [0u16; 256];
            for i in 0..256 {
                words[i] = unsafe { ptr::read_volatile((dma_virt + i * 2) as *const u16) };
            }
            let lba28 = (words[60] as u64) | ((words[61] as u64) << 16);
            let lba48_supported = (words[83] & (1 << 10)) != 0;
            let lba48 = (words[100] as u64)
                | ((words[101] as u64) << 16)
                | ((words[102] as u64) << 32)
                | ((words[103] as u64) << 48);
            let sectors = if lba48_supported && lba48 > 0 { lba48 } else { lba28 };
            if sectors < 20480 {
                continue;
            }
            let model = parse_ata_model(&words);
            let id = out.len();
            let size_mib = (sectors * SECTOR_SIZE as u64) / (1024 * 1024);
            out.push(DiskDev {
                info: DiskInfo {
                    id,
                    driver: "AHCI SATA",
                    model,
                    sectors,
                    size_mib,
                },
                backend: DiskBackend::Ahci {
                    port_mmio: port,
                    cmd_list_virt: clb_virt,
                    cmd_tbl_virt: tbl_virt,
                    cmd_tbl_phys: tbl_phys,
                    dma_virt,
                    dma_phys,
                },
            });
        }
    }
}

pub fn init(hhdm_offset: u64) -> Vec<DiskInfo> {
    DISKS.with(|mgr| {
        mgr.hhdm_offset = hhdm_offset;
        mgr.disks.clear();

        // 1. Probe AHCI SATA controllers first
        probe_ahci(hhdm_offset, &mut mgr.disks);

        // 2. Probe legacy ATA/IDE channels if no AHCI disks (or additional IDE disks)
        if mgr.disks.is_empty() {
            let channels = [(0x1F0u16, 0x3F6u16), (0x170u16, 0x376u16)];
            for &(io_base, ctrl_base) in &channels {
                for slave in [false, true] {
                    if let Some((model, sectors, lba48)) = ata_identify(io_base, ctrl_base, slave) {
                        let id = mgr.disks.len();
                        let size_mib = (sectors * SECTOR_SIZE as u64) / (1024 * 1024);
                        mgr.disks.push(DiskDev {
                            info: DiskInfo {
                                id,
                                driver: "ATA IDE",
                                model,
                                sectors,
                                size_mib,
                            },
                            backend: DiskBackend::AtaPio {
                                io_base,
                                ctrl_base,
                                slave,
                                lba48,
                            },
                        });
                    }
                }
            }
        }

        for d in &mgr.disks {
            serial::_print(format_args!(
                "[ OK ] Disk {}: {} '{}' ({} MiB, {} sectors)\n",
                d.info.id, d.info.driver, d.info.model, d.info.size_mib, d.info.sectors
            ));
        }

        mgr.disks.iter().map(|d| d.info.clone()).collect()
    })
}

pub fn list() -> Vec<DiskInfo> {
    DISKS.with(|mgr| mgr.disks.iter().map(|d| d.info.clone()).collect())
}

pub fn read_sectors(disk_id: usize, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.len() < count * SECTOR_SIZE {
        return Err("Buffer too small");
    }
    DISKS.with(|mgr| {
        let dev = mgr.disks.get(disk_id).ok_or("Invalid disk ID")?;
        if lba + count as u64 > dev.info.sectors {
            return Err("LBA out of range");
        }
        match dev.backend {
            DiskBackend::AtaPio { io_base, ctrl_base, slave, lba48 } => {
                ata_rw(io_base, ctrl_base, slave, lba48, lba, count, buf, false)
            }
            DiskBackend::Ahci { port_mmio, cmd_list_virt, cmd_tbl_virt, cmd_tbl_phys, dma_virt, dma_phys } => {
                // Transfer up to 8 sectors (4 KiB = 1 PMM page) per DMA command.
                let mut done = 0usize;
                while done < count {
                    let chunk = (count - done).min(8);
                    let bytes = chunk * SECTOR_SIZE;
                    ahci_issue_cmd(
                        port_mmio,
                        cmd_list_virt,
                        cmd_tbl_virt,
                        cmd_tbl_phys,
                        dma_phys,
                        0x25, // READ DMA EXT
                        lba + done as u64,
                        chunk as u16,
                        bytes,
                        false,
                    )?;
                    unsafe {
                        ptr::copy_nonoverlapping(dma_virt as *const u8, buf.as_mut_ptr().add(done * SECTOR_SIZE), bytes);
                    }
                    done += chunk;
                }
                Ok(())
            }
        }
    })
}

pub fn write_sectors(disk_id: usize, lba: u64, count: usize, buf: &[u8]) -> Result<(), &'static str> {
    if buf.len() < count * SECTOR_SIZE {
        return Err("Buffer too small");
    }
    DISKS.with(|mgr| {
        let dev = mgr.disks.get(disk_id).ok_or("Invalid disk ID")?;
        if lba + count as u64 > dev.info.sectors {
            return Err("LBA out of range");
        }
        match dev.backend {
            DiskBackend::AtaPio { io_base, ctrl_base, slave, lba48 } => {
                // Copy chunk into a scratch mutable slice? ata_rw only writes from buf, let's do sector loop safely.
                let mut tmp = [0u8; SECTOR_SIZE * 16];
                let mut done = 0usize;
                while done < count {
                    let chunk = (count - done).min(16);
                    let bytes = chunk * SECTOR_SIZE;
                    tmp[..bytes].copy_from_slice(&buf[done * SECTOR_SIZE..done * SECTOR_SIZE + bytes]);
                    ata_rw(io_base, ctrl_base, slave, lba48, lba + done as u64, chunk, &mut tmp[..bytes], true)?;
                    done += chunk;
                }
                Ok(())
            }
            DiskBackend::Ahci { port_mmio, cmd_list_virt, cmd_tbl_virt, cmd_tbl_phys, dma_virt, dma_phys } => {
                let mut done = 0usize;
                while done < count {
                    let chunk = (count - done).min(8);
                    let bytes = chunk * SECTOR_SIZE;
                    unsafe {
                        ptr::copy_nonoverlapping(buf.as_ptr().add(done * SECTOR_SIZE), dma_virt as *mut u8, bytes);
                    }
                    ahci_issue_cmd(
                        port_mmio,
                        cmd_list_virt,
                        cmd_tbl_virt,
                        cmd_tbl_phys,
                        dma_phys,
                        0x35, // WRITE DMA EXT
                        lba + done as u64,
                        chunk as u16,
                        bytes,
                        true,
                    )?;
                    done += chunk;
                }
                Ok(())
            }
        }
    })
}

pub fn flush(disk_id: usize) -> Result<(), &'static str> {
    DISKS.with(|mgr| {
        let dev = mgr.disks.get(disk_id).ok_or("Invalid disk ID")?;
        match dev.backend {
            DiskBackend::AtaPio { io_base, slave, .. } => ata_flush(io_base, slave),
            DiskBackend::Ahci { port_mmio, cmd_list_virt, cmd_tbl_virt, cmd_tbl_phys, dma_phys, .. } => {
                ahci_issue_cmd(port_mmio, cmd_list_virt, cmd_tbl_virt, cmd_tbl_phys, dma_phys, 0xEA, 0, 0, 0, false)
            }
        }
    })
}
