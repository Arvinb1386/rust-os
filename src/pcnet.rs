//! Polling-mode AMD PCnet-PCI II / PCnet-FAST III (Am79C970A / Am79C973) Ethernet driver.
//!
//! Default network adapter in VirtualBox for `Other/Unknown (64-bit)` VMs!
//! Uses 32-bit DWIO mode with `SWSTYLE = 2` descriptor rings.

use alloc::vec::Vec;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::io::inb;
use crate::memory;
use crate::pci::{self, PciDevice};

pub const AMD_VENDOR_ID: u16 = 0x1022;
pub const PCNET_DEVICE_IDS: &[u16] = &[0x2000, 0x2001];

const DESC_COUNT: usize = 32; // Must be power of 2 (rlen/tlen = 5)
const LOG2_DESC: u8 = 5;
const BUF_SIZE: usize = 2048;

const DWIO_RDP: u16 = 0x10;
const DWIO_RAP: u16 = 0x14;
const DWIO_RST: u16 = 0x18;
const DWIO_BDP: u16 = 0x1C;
const WIO_RST: u16 = 0x14;

const CSR0_INIT: u32 = 1 << 0;
const CSR0_STRT: u32 = 1 << 1;
const CSR0_STOP: u32 = 1 << 2;
const CSR0_IDON: u32 = 1 << 8;

const DESC_OWN: u32 = 1 << 31;
const DESC_STP: u32 = 1 << 25;
const DESC_ENP: u32 = 1 << 24;

#[inline]
unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let ret: u32;
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let ret: u16;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct InitBlock32 {
    mode: u16,
    rlen: u8,
    tlen: u8,
    padr: [u8; 6],
    _res: u16,
    ladr: [u8; 8],
    rdra: u32,
    tdra: u32,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RxDesc32 {
    addr: u32,
    flags: u32, // [31]=OWN, [15:12]=0xF, [11:0]=two's complement length
    mcnt: u32,  // [11:0]=received message byte count
    user: u32,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct TxDesc32 {
    addr: u32,
    flags: u32, // [31]=OWN, [25]=STP, [24]=ENP, [15:12]=0xF, [11:0]=two's complement length
    misc: u32,
    user: u32,
}

struct PcnetState {
    initialized: bool,
    io_base: u16,
    pci_bus: u8,
    pci_slot: u8,
    device_id: u16,
    mac: [u8; 6],
    rx_descs: *mut RxDesc32,
    rx_bufs: [*mut u8; DESC_COUNT],
    rx_cur: usize,
    tx_descs: *mut TxDesc32,
    tx_bufs: [*mut u8; DESC_COUNT],
    tx_cur: usize,
    tx_packets: u64,
    rx_packets: u64,
}

unsafe impl Send for PcnetState {}

impl PcnetState {
    const fn empty() -> Self {
        Self {
            initialized: false,
            io_base: 0,
            pci_bus: 0,
            pci_slot: 0,
            device_id: 0,
            mac: [0; 6],
            rx_descs: ptr::null_mut(),
            rx_bufs: [ptr::null_mut(); DESC_COUNT],
            rx_cur: 0,
            tx_descs: ptr::null_mut(),
            tx_bufs: [ptr::null_mut(); DESC_COUNT],
            tx_cur: 0,
            tx_packets: 0,
            rx_packets: 0,
        }
    }

    #[inline]
    fn write_csr(&self, idx: u32, val: u32) {
        unsafe {
            outl(self.io_base + DWIO_RAP, idx);
            outl(self.io_base + DWIO_RDP, val);
        }
    }

    #[inline]
    fn read_csr(&self, idx: u32) -> u32 {
        unsafe {
            outl(self.io_base + DWIO_RAP, idx);
            inl(self.io_base + DWIO_RDP)
        }
    }

    #[inline]
    fn write_bcr(&self, idx: u32, val: u32) {
        unsafe {
            outl(self.io_base + DWIO_RAP, idx);
            outl(self.io_base + DWIO_BDP, val);
        }
    }

    #[inline]
    fn read_bcr(&self, idx: u32) -> u32 {
        unsafe {
            outl(self.io_base + DWIO_RAP, idx);
            inl(self.io_base + DWIO_BDP)
        }
    }

    fn init_with(&mut self, dev: PciDevice, hhdm_offset: u64) -> bool {
        let io_base = match pci::find_io_bar(dev) {
            Some(p) => p,
            None => return false,
        };
        pci::enable_bus_master(dev);

        self.io_base = io_base;
        self.pci_bus = dev.bus;
        self.pci_slot = dev.slot;
        self.device_id = dev.device_id;

        // Reset card (both 32-bit and 16-bit reset reads for full compatibility)
        unsafe {
            let _ = inl(io_base + DWIO_RST);
            let _ = inw(io_base + WIO_RST);
        }
        for _ in 0..50_000 {
            core::hint::spin_loop();
        }

        // Read 6-byte MAC address from APROM (io_base + 0..6)
        for i in 0..6 {
            self.mac[i] = unsafe { inb(io_base + i as u16) };
        }

        // Switch into 32-bit DWIO mode by writing 0 to RDP (0x10)
        unsafe {
            outl(io_base + DWIO_RDP, 0);
        }

        // Select SWSTYLE = 2 (PCnet-PCI II 32-bit software style)
        let mut bcr20 = self.read_bcr(20);
        bcr20 = (bcr20 & !0xFF) | 0x0002;
        self.write_bcr(20, bcr20);

        // Stop device before programming init block
        self.write_csr(0, CSR0_STOP);

        // Enable auto-pad transmit (APAD_XMT, bit 11) and DMAPLUS (bit 14)
        let csr4 = self.read_csr(4);
        self.write_csr(4, csr4 | (1 << 11) | (1 << 14));

        // Allocate descriptor rings and init block from low PMM frames (< 4 GiB).
        // Track every frame so partial failures do not leak PMM frames.
        let mut allocated: Vec<u64> = Vec::new();
        macro_rules! alloc_low {
            () => {
                match memory::alloc_frame() {
                    Some(p) if p < (1u64 << 32) => {
                        allocated.push(p);
                        p
                    }
                    Some(p) => {
                        memory::free_frame(p);
                        for f in allocated.iter() {
                            memory::free_frame(*f);
                        }
                        return false;
                    }
                    None => {
                        for f in allocated.iter() {
                            memory::free_frame(*f);
                        }
                        return false;
                    }
                }
            };
        }
        let rx_ring_phys = alloc_low!();
        let tx_ring_phys = alloc_low!();
        let init_phys = alloc_low!();

        let rx_ring_virt = (hhdm_offset + rx_ring_phys) as *mut RxDesc32;
        let tx_ring_virt = (hhdm_offset + tx_ring_phys) as *mut TxDesc32;
        let init_virt = (hhdm_offset + init_phys) as *mut InitBlock32;

        unsafe {
            ptr::write_bytes(rx_ring_virt as *mut u8, 0, memory::PAGE_SIZE);
            ptr::write_bytes(tx_ring_virt as *mut u8, 0, memory::PAGE_SIZE);
            ptr::write_bytes(init_virt as *mut u8, 0, memory::PAGE_SIZE);
        }

        // Allocate 2048-byte RX buffers (2 per 4 KiB PMM frame)
        for i in 0..(DESC_COUNT / 2) {
            let page_phys = alloc_low!();
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe {
                ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE);
            }
            for sub in 0..2 {
                let idx = i * 2 + sub;
                let buf_phys = (page_phys + (sub * BUF_SIZE) as u64) as u32;
                let buf_virt = unsafe { page_virt.add(sub * BUF_SIZE) };
                self.rx_bufs[idx] = buf_virt;
                let bcnt = ((-(BUF_SIZE as i32)) as u32) & 0x0FFF;
                unsafe {
                    (*rx_ring_virt.add(idx)) = RxDesc32 {
                        addr: buf_phys,
                        flags: DESC_OWN | 0x0000_F000 | bcnt,
                        mcnt: 0,
                        user: 0,
                    };
                }
            }
        }

        // Allocate 2048-byte TX buffers
        for i in 0..(DESC_COUNT / 2) {
            let page_phys = alloc_low!();
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe {
                ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE);
            }
            for sub in 0..2 {
                let idx = i * 2 + sub;
                let buf_phys = (page_phys + (sub * BUF_SIZE) as u64) as u32;
                let buf_virt = unsafe { page_virt.add(sub * BUF_SIZE) };
                self.tx_bufs[idx] = buf_virt;
                unsafe {
                    (*tx_ring_virt.add(idx)) = TxDesc32 {
                        addr: buf_phys,
                        flags: 0, // CPU owns TX descriptors until send
                        misc: 0,
                        user: 0,
                    };
                }
            }
        }

        self.rx_descs = rx_ring_virt;
        self.tx_descs = tx_ring_virt;
        self.rx_cur = 0;
        self.tx_cur = 0;

        // Populate 32-bit Initialization Block
        unsafe {
            init_virt.write(InitBlock32 {
                mode: 0x0000, // Normal mode (accept unicast + broadcast)
                rlen: LOG2_DESC << 4,
                tlen: LOG2_DESC << 4,
                padr: self.mac,
                _res: 0,
                ladr: [0xFF; 8], // Accept all multicast (harmless for ARP/DHCP)
                rdra: rx_ring_phys as u32,
                tdra: tx_ring_phys as u32,
            });
        }

        self.write_csr(1, init_phys as u32 & 0xFFFF);
        self.write_csr(2, (init_phys as u32) >> 16);

        // Trigger INIT and wait for IDON (bit 8)
        self.write_csr(0, CSR0_INIT);
        let mut init_ok = false;
        for _ in 0..500_000 {
            if (self.read_csr(0) & CSR0_IDON) != 0 {
                init_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !init_ok {
            for f in allocated.iter() {
                memory::free_frame(*f);
            }
            return false;
        }

        // Clear IDON and start controller (polling mode, IENA = 0)
        self.write_csr(0, CSR0_STRT | CSR0_IDON);
        self.initialized = true;
        true
    }

    fn send(&mut self, data: &[u8]) -> bool {
        if !self.initialized || data.is_empty() || data.len() > BUF_SIZE {
            return false;
        }
        let idx = self.tx_cur;
        let desc = unsafe { &mut *self.tx_descs.add(idx) };

        let mut ready = false;
        for _ in 0..100_000 {
            if (unsafe { ptr::read_volatile(&desc.flags) } & DESC_OWN) == 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return false;
        }

        let len = data.len().max(60);
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), self.tx_bufs[idx], data.len());
            if data.len() < 60 {
                ptr::write_bytes(self.tx_bufs[idx].add(data.len()), 0, 60 - data.len());
            }
            let bcnt = ((-(len as i32)) as u32) & 0x0FFF;
            ptr::write_volatile(&mut desc.misc, 0);
            core::sync::atomic::fence(Ordering::SeqCst);
            ptr::write_volatile(
                &mut desc.flags,
                DESC_OWN | DESC_STP | DESC_ENP | 0x0000_F000 | bcnt,
            );
        }

        // Trigger immediate transmit demand (TDMD = bit 3)
        self.write_csr(0, self.read_csr(0) & 0x0002 | (1 << 3));
        self.tx_cur = (idx + 1) % DESC_COUNT;
        self.tx_packets += 1;
        true
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        if !self.initialized {
            return None;
        }
        let idx = self.rx_cur;
        let desc = unsafe { &mut *self.rx_descs.add(idx) };
        let flags = unsafe { ptr::read_volatile(&desc.flags) };
        if (flags & DESC_OWN) != 0 {
            return None;
        }

        let mcnt = (unsafe { ptr::read_volatile(&desc.mcnt) } & 0x0FFF) as usize;
        // Strip 4-byte FCS if present
        let frame_len = mcnt.saturating_sub(4).min(BUF_SIZE);
        let pkt = if frame_len >= 14 {
            let slice = unsafe { core::slice::from_raw_parts(self.rx_bufs[idx], frame_len) };
            Some(Vec::from(slice))
        } else {
            None
        };

        let bcnt = ((-(BUF_SIZE as i32)) as u32) & 0x0FFF;
        unsafe {
            ptr::write_volatile(&mut desc.mcnt, 0);
            core::sync::atomic::fence(Ordering::SeqCst);
            ptr::write_volatile(&mut desc.flags, DESC_OWN | 0x0000_F000 | bcnt);
        }
        self.rx_cur = (idx + 1) % DESC_COUNT;
        if pkt.is_some() {
            self.rx_packets += 1;
        }
        pkt
    }

    fn link_up(&self) -> bool {
        if !self.initialized {
            return false;
        }
        // BCR4 (LNKST) bit 15 = LEDOUT: mirrors current link status when LNKSTE (bit 6)
        // is enabled, which is the default (BCR4 = 0x00C0). QEMU/VirtualBox clear it on link down.
        let bcr4 = self.read_bcr(4);
        if (bcr4 & (1 << 6)) != 0 || (bcr4 & 0x8000) != 0 {
            (bcr4 & 0x8000) != 0
        } else {
            true
        }
    }
}

struct PcnetLock {
    locked: AtomicBool,
    data: UnsafeCell<PcnetState>,
}

unsafe impl Sync for PcnetLock {}

impl PcnetLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(PcnetState::empty()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut PcnetState) -> R) -> R {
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

static PCNET: PcnetLock = PcnetLock::new();

pub fn init_device(dev: PciDevice, hhdm_offset: u64) -> Option<crate::nic::NicInfo> {
    let ok = PCNET.with(|n| n.init_with(dev, hhdm_offset));
    if ok { Some(info()) } else { None }
}

pub fn info() -> crate::nic::NicInfo {
    PCNET.with(|n| crate::nic::NicInfo {
        present: n.initialized,
        link_up: n.link_up(),
        pci_bus: n.pci_bus,
        pci_slot: n.pci_slot,
        device_id: n.device_id,
        mac: n.mac,
        tx_packets: n.tx_packets,
        rx_packets: n.rx_packets,
    })
}

pub fn send_frame(frame: &[u8]) -> bool {
    PCNET.with(|n| n.send(frame))
}

pub fn recv_frame() -> Option<Vec<u8>> {
    PCNET.with(|n| n.recv())
}
