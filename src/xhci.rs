//! USB xHCI host controller driver (PCI class 0x0C, subclass 0x03, prog-if 0x30).
//!
//! Brings the controller up from scratch (halt, reset, DCBAA, command ring, event
//! ring + ERST), enumerates the root-hub ports, addresses every attached device,
//! reads its device/configuration descriptors, and drives a USB HID boot keyboard
//! (interrupt IN endpoint) whose reports feed `crate::keyboard`.

use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use crate::sync::Mutex;

use crate::driver::{self, DriverKind};
use crate::{keyboard, memory, pci};

pub const XHCI_CLASS: u8 = 0x0C;
pub const XHCI_SUBCLASS: u8 = 0x03;
pub const XHCI_PROG_IF: u8 = 0x30;

// Capability registers (offsets from BAR0).
const CAP_CAPLENGTH: usize = 0x00;
const CAP_HCSPARAMS1: usize = 0x04;
const CAP_HCCPARAMS1: usize = 0x10;
const CAP_DBOFF: usize = 0x14;
const CAP_RTSOFF: usize = 0x18;

// Operational registers (offsets from BAR0 + CAPLENGTH).
const OP_USBCMD: usize = 0x00;
const OP_USBSTS: usize = 0x04;
const OP_CRCR: usize = 0x18;
const OP_DCBAAP: usize = 0x30;
const OP_CONFIG: usize = 0x38;
const OP_PORTSC: usize = 0x400;

// Runtime registers: interrupter 0 lives at RTSOFF + 0x20.
const RT_INTR0: usize = 0x20;
const INTR_ERSTSZ: usize = 0x08;
const INTR_ERSTBA: usize = 0x10;
const INTR_ERDP: usize = 0x18;

const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_CNR: u32 = 1 << 11;

const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_SPEED_SHIFT: u32 = 10;
const PORTSC_SPEED_MASK: u32 = 0xF;
const PORTSC_CSC: u32 = 1 << 17;
const PORTSC_PEC: u32 = 1 << 18;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_OCC: u32 = 1 << 20;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_PLC: u32 = 1 << 22;
const PORTSC_CEC: u32 = 1 << 23;
const PORTSC_CHANGE_BITS: u32 =
    PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;

// TRB types.
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const CR_ENABLE_SLOT: u32 = 9;
const CR_ADDRESS_DEVICE: u32 = 11;
const CR_CONFIGURE_ENDPOINT: u32 = 12;
const ER_TRANSFER: u32 = 32;
const ER_COMMAND_COMPLETE: u32 = 33;

// TRB control bits.
const TRB_C: u32 = 1 << 0;
const TRB_TC: u32 = 1 << 1;
const TRB_CH: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_DIR: u32 = 1 << 16;

// Endpoint context types (xHCI Table 6-8).
const EP_TYPE_CONTROL: u32 = 4;
const EP_TYPE_INTR_IN: u32 = 7;

// Completion codes that mean "the transfer finished".
const CC_SUCCESS: u8 = 1;
const CC_SHORT_PACKET: u8 = 13;

const EV_RING_ENTRIES: usize = 256;
const RING_TRBS: usize = memory::PAGE_SIZE / 16;
const MMIO_SIZE: usize = 0x4000;
const WAIT_LIMIT: u32 = 30_000_000;

fn mmio_r32(addr: usize) -> u32 {
    unsafe { read_volatile(addr as *const u32) }
}

fn mmio_w32(addr: usize, val: u32) {
    unsafe { write_volatile(addr as *mut u32, val) }
}

fn mmio_w64(addr: usize, val: u64) {
    mmio_w32(addr, val as u32);
    mmio_w32(addr + 4, (val >> 32) as u32);
}

#[derive(Clone, Copy)]
struct DmaPage {
    phys: u64,
    virt: usize,
}

impl DmaPage {
    fn alloc_zeroed() -> Option<Self> {
        let phys = memory::alloc_frame()?;
        let virt = (memory::hhdm_offset() + phys) as usize;
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, memory::PAGE_SIZE) };
        Some(Self { phys, virt })
    }

    fn r32(&self, off: usize) -> u32 {
        unsafe { read_volatile((self.virt + off) as *const u32) }
    }

    fn w32(&self, off: usize, val: u32) {
        unsafe { write_volatile((self.virt + off) as *mut u32, val) };
    }

    fn w64(&self, off: usize, val: u64) {
        self.w32(off, val as u32);
        self.w32(off + 4, (val >> 32) as u32);
    }

    fn bytes(&self, off: usize, len: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self.virt + off) as *const u8, len) }
    }
}

#[derive(Clone, Copy)]
struct Event {
    parameter: u64,
    status: u32,
    control: u32,
}

impl Event {
    fn kind(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    fn completion_code(&self) -> u8 {
        ((self.status >> 24) & 0xFF) as u8
    }

    fn slot_id(&self) -> u8 {
        ((self.control >> 24) & 0xFF) as u8
    }

    fn endpoint_id(&self) -> u8 {
        ((self.control >> 16) & 0x1F) as u8
    }

    fn remaining(&self) -> u32 {
        self.status & 0x00FF_FFFF
    }
}

/// Producer side of a transfer/command ring: 16-byte TRBs with a trailing Link TRB.
#[derive(Clone, Copy)]
struct Ring {
    mem: DmaPage,
    enq: usize,
    cycle: bool,
}

impl Ring {
    fn new() -> Option<Self> {
        Some(Self {
            mem: DmaPage::alloc_zeroed()?,
            enq: 0,
            cycle: true,
        })
    }

    fn wrap(&mut self) {
        let idx = RING_TRBS - 1;
        let control = (TRB_LINK << 10) | TRB_TC | if self.cycle { TRB_C } else { 0 };
        write_trb(&self.mem, idx, self.mem.phys, 0, control);
        self.cycle = !self.cycle;
        self.enq = 0;
    }

    fn ensure_space(&mut self, n: usize) {
        if self.enq + n > RING_TRBS - 1 {
            self.wrap();
        }
    }

    fn push(&mut self, parameter: u64, status: u32, control: u32) -> u64 {
        let idx = self.enq;
        let addr = self.mem.phys + (idx * 16) as u64;
        let cycle = if self.cycle { TRB_C } else { 0 };
        write_trb(&self.mem, idx, parameter, status, control | cycle);
        self.enq = idx + 1;
        addr
    }
}

fn write_trb(mem: &DmaPage, idx: usize, parameter: u64, status: u32, control: u32) {
    let off = idx * 16;
    mem.w64(off, parameter);
    mem.w32(off + 8, status);
    mem.w32(off + 12, control);
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct UsbDevice {
    pub slot: u8,
    pub port: u8,
    pub speed: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub dev_class: u8,
    pub dev_subclass: u8,
    pub dev_protocol: u8,
    pub num_configs: u8,
    pub config_value: u8,
    pub if_class: u8,
    pub if_subclass: u8,
    pub if_protocol: u8,
    pub is_hid_keyboard: bool,
    pub ep_in: u8,
    pub ep_max_packet: u16,
    pub ep_interval: u8,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct XhciSummary {
    pub bus: u8,
    pub pci_slot: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_phys: u64,
    pub version_major: u8,
    pub version_minor: u8,
    pub max_slots: u8,
    pub max_ports: u8,
    pub connected_ports: u8,
    pub devices: usize,
    pub hid_keyboards: usize,
}

struct Slot {
    id: u8,
    ep0: Ring,
    #[allow(dead_code)]
    dev_ctx: DmaPage,
}

struct HidKeyboard {
    slot: u8,
    ep_id: u8,
    ring: Ring,
    report: DmaPage,
    last_report: [u8; 8],
    pending: bool,
}

struct Controller {
    #[allow(dead_code)]
    mmio: usize,
    op: usize,
    rt: usize,
    db: usize,
    max_slots: u8,
    max_ports: u8,
    csz: usize,
    cmd_ring: Ring,
    ev_ring: DmaPage,
    erst: DmaPage,
    ev_idx: usize,
    ev_cycle: bool,
    dcbaa: DmaPage,
    input: DmaPage,
    scratch: DmaPage,
    slots: Vec<Slot>,
    devices: Vec<UsbDevice>,
    keyboard: Option<HidKeyboard>,
    summary: XhciSummary,
}

static CONTROLLER: Mutex<Option<Controller>> = Mutex::new(None);

impl Controller {
    fn usbcmd(&self, val: u32) {
        mmio_w32(self.op + OP_USBCMD, val);
    }

    fn usbsts(&self) -> u32 {
        mmio_r32(self.op + OP_USBSTS)
    }

    fn ring_doorbell(&self, slot: u8, value: u32) {
        let off = self.db + 4 * slot as usize;
        mmio_w32(off, value);
    }

    fn halt(&self) {
        let cmd = mmio_r32(self.op + OP_USBCMD);
        self.usbcmd(cmd & !USBCMD_RS);
        for _ in 0..WAIT_LIMIT {
            if self.usbsts() & USBSTS_HCH != 0 {
                return;
            }
            core::hint::spin_loop();
        }
    }

    fn reset(&self) -> bool {
        self.usbcmd(USBCMD_HCRST);
        let mut ok = false;
        for _ in 0..WAIT_LIMIT {
            let cmd = mmio_r32(self.op + OP_USBCMD);
            let sts = self.usbsts();
            if (cmd & USBCMD_HCRST) == 0 && (sts & USBSTS_CNR) == 0 {
                ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        ok
    }

    fn pop_event(&mut self) -> Option<Event> {
        if self.ev_idx >= EV_RING_ENTRIES {
            return None;
        }
        let off = self.ev_idx * 16;
        let control = self.ev_ring.r32(off + 12);
        let cycle = (control & TRB_C) != 0;
        if cycle != self.ev_cycle {
            return None;
        }
        let parameter = (self.ev_ring.r32(off) as u64) | ((self.ev_ring.r32(off + 4) as u64) << 32);
        let status = self.ev_ring.r32(off + 8);
        self.ev_idx += 1;
        if self.ev_idx >= EV_RING_ENTRIES {
            self.ev_idx = 0;
            self.ev_cycle = !self.ev_cycle;
        }
        let erdp = self.ev_ring.phys + (self.ev_idx * 16) as u64;
        let intr = self.rt + RT_INTR0;
        mmio_w32(intr + INTR_ERDP + 4, (erdp >> 32) as u32);
        mmio_w32(intr + INTR_ERDP, (erdp as u32) | 0x8);
        Some(Event {
            parameter,
            status,
            control,
        })
    }

    fn wait_event(&mut self, mut pred: impl FnMut(&Event) -> bool) -> Option<Event> {
        for _ in 0..WAIT_LIMIT {
            while let Some(ev) = self.pop_event() {
                if pred(&ev) {
                    return Some(ev);
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    fn send_command(&mut self, parameter: u64, control: u32) -> Result<Event, u8> {
        self.cmd_ring.ensure_space(1);
        let addr = self.cmd_ring.push(parameter, 0, control);
        self.ring_doorbell(0, 0);
        match self.wait_event(|ev| {
            ev.kind() == ER_COMMAND_COMPLETE && ev.parameter == addr
        }) {
            Some(ev) => {
                let cc = ev.completion_code();
                if cc == CC_SUCCESS {
                    Ok(ev)
                } else {
                    Err(cc)
                }
            }
            None => Err(0xFF),
        }
    }

    fn enable_slot(&mut self) -> Result<u8, u8> {
        let ev = self.send_command(0, CR_ENABLE_SLOT << 10)?;
        Ok(ev.slot_id())
    }

    fn slot_index(&self, slot: u8) -> Option<usize> {
        self.slots.iter().position(|s| s.id == slot)
    }

    fn control_transfer(
        &mut self,
        slot: u8,
        setup: [u8; 8],
        len: u16,
        dir_in: bool,
    ) -> Result<usize, u8> {
        let si = self.slot_index(slot).ok_or(0xFEu8)?;
        let buf_phys = self.scratch.phys;
        let setup_u64 = u64::from_le_bytes(setup);
        let trt: u32 = if len == 0 {
            0
        } else if dir_in {
            3
        } else {
            2
        };
        let (trb_addr, data_len) = {
            let ring = &mut self.slots[si].ep0;
            let need = 2 + usize::from(len > 0);
            ring.ensure_space(need);
            ring.push(
                setup_u64,
                8,
                (TRB_SETUP << 10) | TRB_IDT | TRB_CH | (trt << 16),
            );
            if len > 0 {
                let mut ctrl = (TRB_DATA << 10) | TRB_CH | TRB_IOC;
                if dir_in {
                    ctrl |= TRB_DIR;
                }
                let addr = ring.push(buf_phys, len as u32, ctrl);
                let status_dir = if dir_in { 0 } else { TRB_DIR };
                ring.push(0, 0, (TRB_STATUS << 10) | status_dir);
                (addr, len as usize)
            } else {
                // Status stage direction is IN when there is no data stage.
                let addr = ring.push(0, 0, (TRB_STATUS << 10) | TRB_IOC | TRB_DIR);
                (addr, 0)
            }
        };
        self.ring_doorbell(slot, 1);
        let ep_id = 1u32;
        match self.wait_event(|ev| {
            ev.kind() == ER_TRANSFER
                && ev.parameter == trb_addr
                && ev.slot_id() == slot
                && ev.endpoint_id() as u32 == ep_id
        }) {
            Some(ev) => {
                let cc = ev.completion_code();
                if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                    let remaining = ev.remaining() as usize;
                    Ok(data_len.saturating_sub(remaining))
                } else {
                    Err(cc)
                }
            }
            None => Err(0xFF),
        }
    }

    fn control_in(&mut self, slot: u8, req: [u8; 8]) -> Result<usize, u8> {
        let len = u16::from_le_bytes([req[6], req[7]]);
        self.control_transfer(slot, req, len, true)
    }

    fn control_out_nodata(&mut self, slot: u8, req: [u8; 8]) -> Result<usize, u8> {
        self.control_transfer(slot, req, 0, false)
    }

    fn configure_keyboard_endpoint(&mut self, slot: u8, e: &UsbDevice) -> Result<(), u8> {
        let ep_num = e.ep_in & 0x0F;
        let ep_id = 2 * ep_num + 1; // IN endpoint id
        let kbd_ring = Ring::new().ok_or(0xFDu8)?;
        let report = DmaPage::alloc_zeroed().ok_or(0xFDu8)?;
        self.input.w32(0, 0);
        self.input.w32(4, (1 << 0) | (1 << ep_id));
        // Slot context: context entries = endpoint id.
        let slot_off = self.csz;
        self.input.w32(slot_off, (ep_id as u32) << 27);
        let ep_off = self.csz * (1 + ep_id as usize);
        let interval = if e.ep_interval == 0 { 1 } else { e.ep_interval as u32 };
        self.input.w32(ep_off, interval << 16);
        let dword1 = (3 << 1) | (EP_TYPE_INTR_IN << 3) | ((e.ep_max_packet as u32) << 16);
        self.input.w32(ep_off + 4, dword1);
        self.input
            .w32(ep_off + 8, (kbd_ring.mem.phys as u32 & !0xF) | 1);
        self.input.w32(ep_off + 12, (kbd_ring.mem.phys >> 32) as u32);
        self.input.w32(ep_off + 16, e.ep_max_packet as u32);
        self.send_command(
            self.input.phys,
            (CR_CONFIGURE_ENDPOINT << 10) | ((slot as u32) << 24),
        )?;
        self.keyboard = Some(HidKeyboard {
            slot,
            ep_id: ep_id as u8,
            ring: kbd_ring,
            report,
            last_report: [0u8; 8],
            pending: false,
        });
        Ok(())
    }

    fn enumerate_device(&mut self, port: u8, speed: u8, pci_bus: u8, pci_slot: u8) -> Option<UsbDevice> {
        let slot = match self.enable_slot() {
            Ok(s) if s != 0 => s,
            other => {
                crate::serial::_print(format_args!("[xhci] enable_slot failed: {:?}\n", other));
                return None;
            }
        };
        crate::serial::_print(format_args!("[xhci] port {} speed {} slot {}\n", port, speed, slot));
        let dev_ctx = DmaPage::alloc_zeroed()?;
        let ep0 = Ring::new()?;
        self.dcbaa.w64(slot as usize * 8, dev_ctx.phys);
        self.input.w32(0, 0);
        self.input.w32(4, 0x3);
        self.input.w32(self.csz, ((1u32) << 27) | ((speed as u32) << 20));
        self.input.w32(self.csz + 4, (port as u32) << 16);
        let max_pkt: u32 = if speed >= 3 { 64 } else { 8 };
        let ep0_off = self.csz * 2;
        self.input.w32(ep0_off, 0);
        self.input.w32(
            ep0_off + 4,
            (3 << 1) | (EP_TYPE_CONTROL << 3) | (max_pkt << 16),
        );
        self.input
            .w32(ep0_off + 8, (ep0.mem.phys as u32 & !0xF) | 1);
        self.input.w32(ep0_off + 12, (ep0.mem.phys >> 32) as u32);
        self.input.w32(ep0_off + 16, 8);
        let addr_res = self.send_command(
            self.input.phys,
            (CR_ADDRESS_DEVICE << 10) | ((slot as u32) << 24),
        );
        if let Err(cc) = addr_res {
            crate::serial::_print(format_args!("[xhci] address_device failed: cc={:#x}\n", cc));
            let _ = self.send_command(0, (10 << 10) | ((slot as u32) << 24));
            return None;
        }
        self.slots.push(Slot { id: slot, ep0, dev_ctx });

        // Device descriptor (18 bytes).
        let dev_req = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00];
        match self.control_in(slot, dev_req) {
            Ok(n) if n >= 18 => {}
            other => {
                crate::serial::_print(format_args!("[xhci] device descriptor failed: {:?}\n", other));
                let _ = self.send_command(0, (10 << 10) | ((slot as u32) << 24));
                return None;
            }
        };
        let mut d = [0u8; 18];
        d.copy_from_slice(self.scratch.bytes(0, 18));
        let vendor_id = u16::from_le_bytes([d[8], d[9]]);
        let product_id = u16::from_le_bytes([d[10], d[11]]);
        let bcd_device = u16::from_le_bytes([d[12], d[13]]);
        let mut info = UsbDevice {
            slot,
            port,
            speed,
            vendor_id,
            product_id,
            bcd_device,
            dev_class: d[4],
            dev_subclass: d[5],
            dev_protocol: d[6],
            num_configs: d[17],
            config_value: 0,
            if_class: 0,
            if_subclass: 0,
            if_protocol: 0,
            is_hid_keyboard: false,
            ep_in: 0,
            ep_max_packet: 0,
            ep_interval: 0,
        };

        // Configuration descriptor: read the 9-byte header, then the whole thing.
        let cfg_hdr_req = [0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 9, 0x00];
        if let Ok(cn) = self.control_in(slot, cfg_hdr_req)
            && cn >= 9
        {
            let mut hdr = [0u8; 9];
            hdr.copy_from_slice(self.scratch.bytes(0, 9));
            let total = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let cfg_len = total.clamp(9, 512);
            let cfg_req = [
                0x80,
                0x06,
                0x00,
                0x02,
                0x00,
                0x00,
                cfg_len as u8,
                (cfg_len >> 8) as u8,
            ];
            let got = self.control_in(slot, cfg_req).unwrap_or(0);
            let cfg = self.scratch.bytes(0, got);
            if got >= 9 {
                info.config_value = cfg[5];
                let mut off = cfg[0] as usize;
                let mut in_kbd_iface = false;
                while off + 2 <= got {
                    let dlen = cfg[off] as usize;
                    let dtype = cfg[off + 1];
                    if dlen == 0 || off + dlen > got {
                        break;
                    }
                    if dtype == 4 && dlen >= 8 {
                        info.if_class = cfg[off + 5];
                        info.if_subclass = cfg[off + 6];
                        info.if_protocol = cfg[off + 7];
                        in_kbd_iface =
                            cfg[off + 5] == 3 && cfg[off + 6] == 1 && cfg[off + 7] == 1;
                        if in_kbd_iface {
                            info.is_hid_keyboard = true;
                        }
                    } else if dtype == 5 && dlen >= 7 && in_kbd_iface {
                        let addr = cfg[off + 2];
                        if addr & 0x80 != 0 {
                            info.ep_in = addr;
                            info.ep_max_packet =
                                u16::from_le_bytes([cfg[off + 4], cfg[off + 5]]) & 0x7FF;
                            info.ep_interval = cfg[off + 6];
                        }
                    }
                    off += dlen;
                }
            }
        }

        let driver_name = if info.is_hid_keyboard && info.ep_in != 0 {
            "usb-hid-kbd"
        } else {
            "usb-device"
        };
        let kind = if info.is_hid_keyboard {
            DriverKind::Input
        } else {
            DriverKind::Bus
        };
        driver::register(driver_name, kind, pci_bus, pci_slot, true);

        if info.is_hid_keyboard && info.ep_in != 0 {
            // Put the HID interface in boot protocol, configure its IN endpoint.
            let set_cfg = [0x00, 0x09, info.config_value, 0x00, 0x00, 0x00, 0, 0];
            let _ = self.control_out_nodata(slot, set_cfg);
            if self.configure_keyboard_endpoint(slot, &info).is_ok() {
                let set_proto = [0x21, 0x0B, 0x00, 0x00, 0x00, 0x00, 0, 0];
                let _ = self.control_out_nodata(slot, set_proto);
                let set_idle = [0x21, 0x0A, 0x00, 0x00, 0x00, 0x00, 0, 0];
                let _ = self.control_out_nodata(slot, set_idle);
            }
        }

        self.devices.push(info);
        Some(info)
    }

    fn poll_keyboard(&mut self) {
        if self.keyboard.is_none() {
            return;
        }
        let mut completed = false;
        while let Some(ev) = self.pop_event() {
            if ev.kind() == ER_TRANSFER {
                if let Some(kbd) = self.keyboard.as_ref()
                    && ev.slot_id() == kbd.slot
                    && ev.endpoint_id() == kbd.ep_id
                {
                    completed = true;
                }
            }
        }
        if completed {
            if let Some(kbd) = self.keyboard.as_mut() {
                kbd.pending = false;
                let mut report = [0u8; 8];
                report.copy_from_slice(kbd.report.bytes(0, 8));
                let prev = kbd.last_report;
                kbd.last_report = report;
                decode_hid_keyboard(&prev, &report);
            }
        }
        let submit = match self.keyboard.as_ref() {
            Some(k) if !k.pending => true,
            _ => false,
        };
        if submit {
            let (slot, ep_id) = {
                let kbd = self.keyboard.as_mut().unwrap();
                kbd.ring.ensure_space(1);
                kbd.ring.push(
                    kbd.report.phys,
                    8,
                    (TRB_NORMAL << 10) | TRB_IOC,
                );
                kbd.pending = true;
                (kbd.slot, kbd.ep_id)
            };
            self.ring_doorbell(slot, ep_id as u32);
        }
    }
}

fn hid_key_char(usage: u8, shift: bool) -> Option<char> {
    let c = match usage {
        0x04..=0x1D => (b'a' + (usage - 0x04)) as char,
        0x1E..=0x27 => {
            let d = usage - 0x1D; // 1..9, 0
            if d == 10 { '0' } else { (b'0' + d) as char }
        }
        0x2D => if shift { '_' } else { '-' },
        0x2E => if shift { '+' } else { '=' },
        0x2F => if shift { '{' } else { '[' },
        0x30 => if shift { '}' } else { ']' },
        0x31 => if shift { '|' } else { '\\' },
        0x33 => if shift { ':' } else { ';' },
        0x34 => if shift { '"' } else { '\'' },
        0x35 => if shift { '~' } else { '`' },
        0x36 => if shift { '<' } else { ',' },
        0x37 => if shift { '>' } else { '.' },
        0x38 => if shift { '?' } else { '/' },
        0x2C => ' ',
        _ => return None,
    };
    Some(if c.is_ascii_lowercase() && shift {
        c.to_ascii_uppercase()
    } else {
        c
    })
}

fn decode_hid_keyboard(prev: &[u8; 8], report: &[u8; 8]) {
    let modifiers = report[0];
    let shift = modifiers & 0x22 != 0;
    let ctrl = modifiers & 0x11 != 0;
    let mut events: Vec<keyboard::KeyEvent> = Vec::new();
    for i in 2..8 {
        let usage = report[i];
        if usage == 0 || prev[2..8].contains(&usage) {
            continue;
        }
        let letter = match usage {
            0x04..=0x1D => Some(((b'a' + (usage - 0x04)) as char).to_ascii_uppercase()),
            _ => None,
        };
        if ctrl {
            if let Some(ch) = letter {
                match ch {
                    'A' => events.push(keyboard::KeyEvent::CtrlA),
                    'C' => events.push(keyboard::KeyEvent::CtrlC),
                    'L' => events.push(keyboard::KeyEvent::CtrlL),
                    'S' => events.push(keyboard::KeyEvent::CtrlS),
                    'V' => events.push(keyboard::KeyEvent::CtrlV),
                    'X' => events.push(keyboard::KeyEvent::CtrlX),
                    _ => {}
                }
                continue;
            }
        }
        match usage {
            0x28 => events.push(keyboard::KeyEvent::Enter),
            0x29 => events.push(keyboard::KeyEvent::Esc),
            0x2A => events.push(keyboard::KeyEvent::Backspace),
            0x2B => events.push(keyboard::KeyEvent::Tab),
            0x4C | 0x46 => events.push(keyboard::KeyEvent::Delete),
            0x4A => events.push(if shift {
                keyboard::KeyEvent::ShiftHome
            } else {
                keyboard::KeyEvent::Home
            }),
            0x4D => events.push(if shift {
                keyboard::KeyEvent::ShiftEnd
            } else {
                keyboard::KeyEvent::End
            }),
            0x4F => events.push(if shift {
                keyboard::KeyEvent::ShiftRight
            } else {
                keyboard::KeyEvent::Right
            }),
            0x50 => events.push(if shift {
                keyboard::KeyEvent::ShiftLeft
            } else {
                keyboard::KeyEvent::Left
            }),
            0x51 => events.push(keyboard::KeyEvent::Down),
            0x52 => events.push(keyboard::KeyEvent::Up),
            usage => {
                if let Some(c) = hid_key_char(usage, shift) {
                    events.push(keyboard::KeyEvent::Char(c));
                }
            }
        }
    }
    for ev in events {
        keyboard::push_external_event(ev);
    }
}

/// Initializes the first xHCI controller found on PCI and enumerates its devices.
/// Returns the number of USB devices found (0 when no controller is present).
pub fn init(hhdm_offset: u64) -> usize {
    let dev = match pci::list_devices_by_class(XHCI_CLASS)
        .into_iter()
        .find(|d| d.subclass == XHCI_SUBCLASS && pci::read_prog_if(*d) == XHCI_PROG_IF)
    {
        Some(d) => d,
        None => return 0,
    };
    let Some(bar0) = pci::read_bar_mmio(dev, 0) else {
        return 0;
    };
    pci::enable_bus_master(dev);
    let Some(mmio) = memory::map_mmio(bar0, MMIO_SIZE, hhdm_offset) else {
        return 0;
    };

    let cap0 = mmio_r32(mmio + CAP_CAPLENGTH);
    let caplength = (cap0 & 0xFF) as usize;
    let version_major = ((cap0 >> 16) & 0xFF) as u8;
    let version_minor = ((cap0 >> 24) & 0xFF) as u8;
    let hcsparams1 = mmio_r32(mmio + CAP_HCSPARAMS1);
    let max_slots = (hcsparams1 & 0xFF) as u8;
    let max_ports = ((hcsparams1 >> 24) & 0xFF) as u8;
    let hccparams1 = mmio_r32(mmio + CAP_HCCPARAMS1);
    let csz = if hccparams1 & (1 << 2) != 0 { 64 } else { 32 };
    let dboff = (mmio_r32(mmio + CAP_DBOFF) & !0x3) as usize;
    let rtsoff = (mmio_r32(mmio + CAP_RTSOFF) & !0x1F) as usize;

    let op = mmio + caplength;
    let mut ctrl = Controller {
        mmio,
        op,
        rt: mmio + rtsoff,
        db: mmio + dboff,
        max_slots,
        max_ports,
        csz,
        cmd_ring: match Ring::new() {
            Some(r) => r,
            None => return 0,
        },
        ev_ring: match DmaPage::alloc_zeroed() {
            Some(p) => p,
            None => return 0,
        },
        erst: match DmaPage::alloc_zeroed() {
            Some(p) => p,
            None => return 0,
        },
        ev_idx: 0,
        ev_cycle: true,
        dcbaa: match DmaPage::alloc_zeroed() {
            Some(p) => p,
            None => return 0,
        },
        input: match DmaPage::alloc_zeroed() {
            Some(p) => p,
            None => return 0,
        },
        scratch: match DmaPage::alloc_zeroed() {
            Some(p) => p,
            None => return 0,
        },
        slots: Vec::new(),
        devices: Vec::new(),
        keyboard: None,
        summary: XhciSummary {
            bus: dev.bus,
            pci_slot: dev.slot,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bar0_phys: bar0,
            version_major,
            version_minor,
            max_slots,
            max_ports,
            connected_ports: 0,
            devices: 0,
            hid_keyboards: 0,
        },
    };

    // Halt and reset, then bring the controller up.
    ctrl.halt();
    if !ctrl.reset() {
        ctrl.halt();
        return 0;
    }

    // Command ring, DCBAA, event ring + ERST, then run.
    mmio_w64(ctrl.op + OP_CRCR, ctrl.cmd_ring.mem.phys | 1);
    mmio_w64(ctrl.op + OP_DCBAAP, ctrl.dcbaa.phys);
    mmio_w32(ctrl.op + OP_CONFIG, ctrl.max_slots as u32);

    // ERST entry: base address (u64), size (u32), reserved (u32).
    let e = &ctrl.erst;
    e.w64(0, ctrl.ev_ring.phys);
    e.w32(8, EV_RING_ENTRIES as u32);
    e.w32(12, 0);

    let intr = ctrl.rt + RT_INTR0;
    mmio_w32(intr + INTR_ERSTSZ, 1);
    mmio_w32(intr + INTR_ERSTBA, (ctrl.erst.phys & !0x3F) as u32);
    mmio_w32(intr + INTR_ERSTBA + 4, (ctrl.erst.phys >> 32) as u32);
    mmio_w32(intr + INTR_ERDP + 4, (ctrl.ev_ring.phys >> 32) as u32);
    mmio_w32(intr + INTR_ERDP, ctrl.ev_ring.phys as u32);

    ctrl.usbcmd(USBCMD_RS);
    let mut running = false;
    for _ in 0..WAIT_LIMIT {
        let sts = ctrl.usbsts();
        if sts & USBSTS_HCH == 0 && sts & USBSTS_CNR == 0 {
            running = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !running {
        ctrl.halt();
        return 0;
    }

    // Root-hub port scan.
    let mut connected = 0u8;
    for port in 1..=ctrl.max_ports {
        let off = ctrl.op + OP_PORTSC + (port as usize - 1) * 0x10;
        let portsc = mmio_r32(off);
        if portsc & PORTSC_CCS == 0 {
            continue;
        }
        connected += 1;
        // Reset the port (USB2: PORTSC.PR; USB3 resets are handled the same way here).
        mmio_w32(off, (portsc & PORTSC_PP) | PORTSC_PR);
        let mut linked = false;
        for _ in 0..WAIT_LIMIT {
            let ps = mmio_r32(off);
            if (ps & PORTSC_PR) == 0 && (ps & PORTSC_PED) != 0 {
                linked = true;
                break;
            }
            core::hint::spin_loop();
        }
        let ps = mmio_r32(off);
        // Acknowledge port change bits (W1C).
        mmio_w32(off, PORTSC_CHANGE_BITS | (ps & PORTSC_PP));
        if !linked {
            continue;
        }
        let speed = ((ps >> PORTSC_SPEED_SHIFT) & PORTSC_SPEED_MASK) as u8;
        let _ = ctrl.enumerate_device(port, speed, dev.bus, dev.slot);
    }

    ctrl.summary.connected_ports = connected;
    ctrl.summary.devices = ctrl.devices.len();
    ctrl.summary.hid_keyboards = ctrl
        .devices
        .iter()
        .filter(|d| d.is_hid_keyboard)
        .count();

    driver::register("xhci", DriverKind::Bus, dev.bus, dev.slot, true);
    let count = ctrl.devices.len();
    *CONTROLLER.lock() = Some(ctrl);
    count
}

/// Summary of the initialised controller, or `None` when no xHCI was found.
pub fn summary() -> Option<XhciSummary> {
    CONTROLLER.lock().as_ref().map(|c| c.summary)
}

pub fn devices() -> Vec<UsbDevice> {
    CONTROLLER
        .lock()
        .as_ref()
        .map(|c| c.devices.clone())
        .unwrap_or_default()
}

/// Polls the USB HID keyboard interrupt endpoint and feeds key events into the
/// shared keyboard queue. Cheap no-op when no keyboard is attached.
pub fn poll_keyboard() {
    if let Some(ctrl) = CONTROLLER.lock().as_mut() {
        ctrl.poll_keyboard();
    }
}
