//! 64-bit Global Descriptor Table (GDT) and Task State Segment (TSS).
//!
//! Sets up flat kernel code/data segments and a dedicated IST stack for double faults
//! so a kernel stack overflow produces a clean diagnostic instead of a triple fault.

use core::arch::asm;
use core::mem::size_of;

pub const KERNEL_CODE_SELECTOR: u16 = 0x08;
pub const KERNEL_DATA_SELECTOR: u16 = 0x10;
pub const TSS_SELECTOR: u16 = 0x18;
pub const DOUBLE_FAULT_IST_INDEX: u8 = 0;

const IST_STACK_SIZE: usize = 16 * 1024;

#[repr(C, align(16))]
struct AlignedStack([u8; IST_STACK_SIZE]);

static mut DOUBLE_FAULT_STACK: AlignedStack = AlignedStack([0; IST_STACK_SIZE]);

#[repr(C, packed)]
struct Tss {
    _reserved0: u32,
    rsp: [u64; 3],
    _reserved1: u64,
    ist: [u64; 7],
    _reserved2: u64,
    _reserved3: u16,
    iopb_offset: u16,
}

impl Tss {
    const fn new() -> Self {
        Self {
            _reserved0: 0,
            rsp: [0; 3],
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iopb_offset: size_of::<Self>() as u16,
        }
    }
}

#[repr(C, packed)]
struct GdtPointer {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct Gdt {
    null: u64,
    kernel_code: u64,
    kernel_data: u64,
    tss_low: u64,
    tss_high: u64,
}

static mut TSS: Tss = Tss::new();
static mut GDT: Gdt = Gdt {
    null: 0,
    // 64-bit code segment: Present, DPL=0, Code/Data=1, Executable=1, Readable=1, Long mode (L=1)
    kernel_code: 0x00AF_9A00_0000_FFFF,
    // 64-bit data segment: Present, DPL=0, Code/Data=1, Writable=1
    kernel_data: 0x00CF_9200_0000_FFFF,
    tss_low: 0,
    tss_high: 0,
};

fn encode_tss_descriptor(base: u64, limit: u32) -> (u64, u64) {
    let mut low: u64 = 0;
    low |= (limit as u64) & 0xFFFF;
    low |= (base & 0x00FF_FFFF) << 16;
    // Type = 0x9 (64-bit available TSS), Present = 1 (0x89)
    low |= 0x89u64 << 40;
    low |= (((limit as u64) >> 16) & 0xF) << 48;
    low |= ((base >> 24) & 0xFF) << 56;
    let high = base >> 32;
    (low, high)
}

pub fn init() {
    unsafe {
        let stack_top = (&raw const DOUBLE_FAULT_STACK as *const u8 as u64) + IST_STACK_SIZE as u64;
        TSS.ist[DOUBLE_FAULT_IST_INDEX as usize] = stack_top;

        let tss_addr = &raw const TSS as *const Tss as u64;
        let tss_limit = (size_of::<Tss>() - 1) as u32;
        let (tss_low, tss_high) = encode_tss_descriptor(tss_addr, tss_limit);
        GDT.tss_low = tss_low;
        GDT.tss_high = tss_high;

        let gdtr = GdtPointer {
            limit: (size_of::<Gdt>() - 1) as u16,
            base: &raw const GDT as *const Gdt as u64,
        };

        asm!(
            "lgdt [{gdtr}]",
            // Reload CS using a far return
            "push {cs}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            // Reload data segment registers
            "mov ds, {ds:x}",
            "mov es, {ds:x}",
            "mov ss, {ds:x}",
            "mov fs, {zero:x}",
            "mov gs, {zero:x}",
            // Load Task State Segment
            "ltr {tss:x}",
            gdtr = in(reg) &gdtr,
            cs = const KERNEL_CODE_SELECTOR as u64,
            ds = in(reg) KERNEL_DATA_SELECTOR as u64,
            zero = in(reg) 0u64,
            tss = in(reg) TSS_SELECTOR as u64,
            out("rax") _,
        );
    }
}
