//! Polling-mode Intel e1000 (82540EM / 82545EM / 82574L) Gigabit Ethernet driver.
//!
//! Uses Limine's HHDM for MMIO register access and PMM-allocated physical frames for
//! DMA descriptor rings and packet buffers. Compatible with QEMU (`-device e1000`)
//! and VirtualBox's default `Intel PRO/1000 MT Desktop (82540EM)` adapter.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::memory;
use crate::pci::{self, PciDevice};

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const E1000_DEVICE_IDS: &[u16] = &[
    0x100E, // 82540EM (VirtualBox / QEMU default)
    0x100F, // 82545EM (VMware / VirtualBox Server)
    0x1004, // 82543GC (VirtualBox T Server)
    0x1008, 0x1009, 0x1010, 0x1011, 0x1012, 0x1013, 0x1015, 0x1016, 0x1017, 0x1019, 0x101D, 0x101E,
    0x1026, 0x1075, 0x1076, 0x1077, 0x1079, 0x107C, 0x108B, 0x108C, 0x109A, 0x10B9, 0x10BD, 0x10CC,
    0x10CE, 0x10D3, // 82574L (QEMU/VMware e1000e)
    0x10EA, 0x10EB, 0x10EF, 0x10F0, 0x10F5, 0x1502, 0x1503, 0x153A, 0x153B, 0x155A, 0x1559, 0x156F,
    0x1570, 0x15B7, 0x15B8, 0x15B9, 0x15D7, 0x15D8, 0x15E3,
];

// e1000 MMIO register offsets
const REG_CTRL: usize = 0x0000;
const REG_STATUS: usize = 0x0008;
const REG_EERD: usize = 0x0014;
const REG_IMC: usize = 0x00D8;
const REG_RCTL: usize = 0x0100;
const REG_TCTL: usize = 0x0400;
const REG_TIPG: usize = 0x0410;
const REG_RDBAL: usize = 0x2800;
const REG_RDBAH: usize = 0x2804;
const REG_RDLEN: usize = 0x2808;
const REG_RDH: usize = 0x2810;
const REG_RDT: usize = 0x2818;
const REG_TDBAL: usize = 0x3800;
const REG_TDBAH: usize = 0x3804;
const REG_TDLEN: usize = 0x3808;
const REG_TDH: usize = 0x3810;
const REG_TDT: usize = 0x3818;
const REG_MTA: usize = 0x5200;
const REG_RAL0: usize = 0x5400;
const REG_RAH0: usize = 0x5404;

// Control / status flags
const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const RCTL_EN: u32 = 1 << 1;
const RCTL_SBP: u32 = 1 << 2;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT_SHIFT: u32 = 4;
const TCTL_COLD_SHIFT: u32 = 12;

const RX_DESC_COUNT: usize = 32;
const TX_DESC_COUNT: usize = 32;
const BUF_SIZE: usize = 2048;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;
const TX_STATUS_DD: u8 = 1 << 0;
const RX_STATUS_DD: u8 = 1 << 0;

struct E1000State {
    initialized: bool,
    mmio: usize,
    pci_bus: u8,
    pci_slot: u8,
    device_id: u16,
    mac: [u8; 6],
    rx_descs: *mut RxDesc,
    rx_bufs_virt: [*mut u8; RX_DESC_COUNT],
    rx_cur: usize,
    tx_descs: *mut TxDesc,
    tx_bufs_virt: [*mut u8; TX_DESC_COUNT],
    tx_cur: usize,
    tx_packets: u64,
    rx_packets: u64,
}

unsafe impl Send for E1000State {}

impl E1000State {
    const fn empty() -> Self {
        Self {
            initialized: false,
            mmio: 0,
            pci_bus: 0,
            pci_slot: 0,
            device_id: 0,
            mac: [0; 6],
            rx_descs: ptr::null_mut(),
            rx_bufs_virt: [ptr::null_mut(); RX_DESC_COUNT],
            rx_cur: 0,
            tx_descs: ptr::null_mut(),
            tx_bufs_virt: [ptr::null_mut(); TX_DESC_COUNT],
            tx_cur: 0,
            tx_packets: 0,
            rx_packets: 0,
        }
    }

    #[inline]
    fn read_reg(&self, offset: usize) -> u32 {
        unsafe { ((self.mmio + offset) as *const u32).read_volatile() }
    }

    #[inline]
    fn write_reg(&self, offset: usize, val: u32) {
        unsafe { ((self.mmio + offset) as *mut u32).write_volatile(val) }
    }

    fn read_eeprom(&self, addr: u8) -> u16 {
        self.write_reg(REG_EERD, 1 | ((addr as u32) << 8));
        for _ in 0..100_000 {
            let val = self.read_reg(REG_EERD);
            if (val & (1 << 4)) != 0 {
                return (val >> 16) as u16;
            }
            core::hint::spin_loop();
        }
        0
    }

    fn read_mac(&mut self) {
        let ral = self.read_reg(REG_RAL0);
        let rah = self.read_reg(REG_RAH0);
        // Address Valid (bit 31 of RAH0) must be set for RAL0/RAH0 to hold a valid MAC.
        if (rah & (1 << 31)) != 0 {
            self.mac[0] = (ral & 0xFF) as u8;
            self.mac[1] = ((ral >> 8) & 0xFF) as u8;
            self.mac[2] = ((ral >> 16) & 0xFF) as u8;
            self.mac[3] = ((ral >> 24) & 0xFF) as u8;
            self.mac[4] = (rah & 0xFF) as u8;
            self.mac[5] = ((rah >> 8) & 0xFF) as u8;
        } else {
            let w0 = self.read_eeprom(0);
            let w1 = self.read_eeprom(1);
            let w2 = self.read_eeprom(2);
            self.mac = [
                (w0 & 0xFF) as u8,
                (w0 >> 8) as u8,
                (w1 & 0xFF) as u8,
                (w1 >> 8) as u8,
                (w2 & 0xFF) as u8,
                (w2 >> 8) as u8,
            ];
            let low = (self.mac[0] as u32)
                | ((self.mac[1] as u32) << 8)
                | ((self.mac[2] as u32) << 16)
                | ((self.mac[3] as u32) << 24);
            let high = (self.mac[4] as u32) | ((self.mac[5] as u32) << 8) | (1 << 31);
            self.write_reg(REG_RAL0, low);
            self.write_reg(REG_RAH0, high);
        }
    }

    fn init_with(&mut self, dev: PciDevice, hhdm_offset: u64) -> bool {
        let bar0_phys = match pci::read_bar_mmio(dev, 0) {
            Some(p) if p != 0 => p,
            _ => return false,
        };
        pci::enable_bus_master(dev);

        self.mmio = match memory::map_mmio(bar0_phys, 0x20000, hhdm_offset) {
            Some(addr) => addr,
            None => return false,
        };
        self.pci_bus = dev.bus;
        self.pci_slot = dev.slot;
        self.device_id = dev.device_id;

        // Disable interrupts (we operate in clean polling mode)
        self.write_reg(REG_IMC, 0xFFFF_FFFF);

        // Reset NIC
        let ctrl = self.read_reg(REG_CTRL);
        self.write_reg(REG_CTRL, ctrl | CTRL_RST);
        for _ in 0..100_000 {
            if (self.read_reg(REG_CTRL) & CTRL_RST) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.write_reg(REG_IMC, 0xFFFF_FFFF);

        // Set Link Up
        let ctrl = self.read_reg(REG_CTRL);
        self.write_reg(REG_CTRL, (ctrl | CTRL_SLU) & !(1 << 3) & !(1 << 31));

        // Read MAC address
        self.read_mac();

        // Clear multicast table array
        for i in 0..128 {
            self.write_reg(REG_MTA + i * 4, 0);
        }

        // Allocate RX descriptor ring (1 frame = 4096 bytes >= 32 * 16 = 512 bytes)
        let rx_ring_phys = match memory::alloc_frame() {
            Some(p) => p,
            None => return false,
        };
        let rx_ring_virt = (hhdm_offset + rx_ring_phys) as *mut RxDesc;
        unsafe {
            ptr::write_bytes(rx_ring_virt as *mut u8, 0, memory::PAGE_SIZE);
        }

        // Each 4 KiB PMM frame holds two 2048-byte packet buffers
        for i in 0..(RX_DESC_COUNT / 2) {
            let page_phys = match memory::alloc_frame() {
                Some(p) => p,
                None => return false,
            };
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe {
                ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE);
            }
            for sub in 0..2 {
                let idx = i * 2 + sub;
                let buf_phys = page_phys + (sub * BUF_SIZE) as u64;
                let buf_virt = unsafe { page_virt.add(sub * BUF_SIZE) };
                self.rx_bufs_virt[idx] = buf_virt;
                unsafe {
                    (*rx_ring_virt.add(idx)).addr = buf_phys;
                    (*rx_ring_virt.add(idx)).status = 0;
                }
            }
        }
        self.rx_descs = rx_ring_virt;
        self.rx_cur = 0;

        self.write_reg(REG_RDBAL, rx_ring_phys as u32);
        self.write_reg(REG_RDBAH, (rx_ring_phys >> 32) as u32);
        self.write_reg(REG_RDLEN, (RX_DESC_COUNT * core::mem::size_of::<RxDesc>()) as u32);
        self.write_reg(REG_RDH, 0);
        self.write_reg(REG_RDT, (RX_DESC_COUNT - 1) as u32);
        self.write_reg(
            REG_RCTL,
            RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC,
        );

        // Allocate TX descriptor ring
        let tx_ring_phys = match memory::alloc_frame() {
            Some(p) => p,
            None => return false,
        };
        let tx_ring_virt = (hhdm_offset + tx_ring_phys) as *mut TxDesc;
        unsafe {
            ptr::write_bytes(tx_ring_virt as *mut u8, 0, memory::PAGE_SIZE);
        }

        for i in 0..(TX_DESC_COUNT / 2) {
            let page_phys = match memory::alloc_frame() {
                Some(p) => p,
                None => return false,
            };
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe {
                ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE);
            }
            for sub in 0..2 {
                let idx = i * 2 + sub;
                let buf_phys = page_phys + (sub * BUF_SIZE) as u64;
                let buf_virt = unsafe { page_virt.add(sub * BUF_SIZE) };
                self.tx_bufs_virt[idx] = buf_virt;
                unsafe {
                    (*tx_ring_virt.add(idx)).addr = buf_phys;
                    (*tx_ring_virt.add(idx)).status = TX_STATUS_DD;
                }
            }
        }
        self.tx_descs = tx_ring_virt;
        self.tx_cur = 0;

        self.write_reg(REG_TDBAL, tx_ring_phys as u32);
        self.write_reg(REG_TDBAH, (tx_ring_phys >> 32) as u32);
        self.write_reg(REG_TDLEN, (TX_DESC_COUNT * core::mem::size_of::<TxDesc>()) as u32);
        self.write_reg(REG_TDH, 0);
        self.write_reg(REG_TDT, 0);
        self.write_reg(
            REG_TCTL,
            TCTL_EN | TCTL_PSP | (15 << TCTL_CT_SHIFT) | (64 << TCTL_COLD_SHIFT),
        );
        self.write_reg(REG_TIPG, 0x0060_200A);

        self.initialized = true;
        true
    }

    fn send(&mut self, data: &[u8]) -> bool {
        if !self.initialized || data.is_empty() || data.len() > BUF_SIZE {
            return false;
        }
        let idx = self.tx_cur;
        let desc = unsafe { &mut *self.tx_descs.add(idx) };

        // Wait until descriptor is done; never overwrite an in-flight descriptor.
        let mut ready = false;
        for _ in 0..100_000 {
            if (unsafe { ptr::read_volatile(&desc.status) } & TX_STATUS_DD) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return false;
        }

        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), self.tx_bufs_virt[idx], data.len());
            ptr::write_volatile(&mut desc.length, data.len() as u16);
            ptr::write_volatile(&mut desc.cmd, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS);
            ptr::write_volatile(&mut desc.status, 0);
        }

        self.tx_cur = (idx + 1) % TX_DESC_COUNT;
        core::sync::atomic::fence(Ordering::SeqCst);
        self.write_reg(REG_TDT, self.tx_cur as u32);
        self.tx_packets += 1;
        true
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        if !self.initialized {
            return None;
        }
        let idx = self.rx_cur;
        let desc = unsafe { &mut *self.rx_descs.add(idx) };
        let status = unsafe { ptr::read_volatile(&desc.status) };
        if (status & RX_STATUS_DD) == 0 {
            return None;
        }

        let len = unsafe { ptr::read_volatile(&desc.length) } as usize;
        let packet = if len > 0 && len <= BUF_SIZE {
            let slice = unsafe { core::slice::from_raw_parts(self.rx_bufs_virt[idx], len) };
            Some(Vec::from(slice))
        } else {
            None
        };

        unsafe {
            ptr::write_volatile(&mut desc.status, 0);
        }
        self.write_reg(REG_RDT, idx as u32);
        self.rx_cur = (idx + 1) % RX_DESC_COUNT;
        if packet.is_some() {
            self.rx_packets += 1;
        }
        packet
    }

    fn link_up(&self) -> bool {
        if !self.initialized {
            return false;
        }
        (self.read_reg(REG_STATUS) & (1 << 1)) != 0
    }
}

struct NicLock {
    locked: AtomicBool,
    data: UnsafeCell<E1000State>,
}

unsafe impl Sync for NicLock {}

impl NicLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(E1000State::empty()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut E1000State) -> R) -> R {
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

static NIC: NicLock = NicLock::new();

pub use crate::nic::NicInfo;

pub fn init_device(dev: PciDevice, hhdm_offset: u64) -> Option<NicInfo> {
    let ok = NIC.with(|nic| nic.init_with(dev, hhdm_offset));
    if ok { Some(info()) } else { None }
}

pub fn info() -> NicInfo {
    NIC.with(|nic| NicInfo {
        present: nic.initialized,
        link_up: nic.link_up(),
        pci_bus: nic.pci_bus,
        pci_slot: nic.pci_slot,
        device_id: nic.device_id,
        mac: nic.mac,
        tx_packets: nic.tx_packets,
        rx_packets: nic.rx_packets,
    })
}

#[allow(dead_code)]
pub fn mac_addr() -> [u8; 6] {
    NIC.with(|nic| nic.mac)
}

pub fn send_frame(frame: &[u8]) -> bool {
    NIC.with(|nic| nic.send(frame))
}

pub fn recv_frame() -> Option<Vec<u8>> {
    NIC.with(|nic| nic.recv())
}
