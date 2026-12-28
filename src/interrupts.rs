//! 64-bit Interrupt Descriptor Table (IDT), stable-Rust ISR trampolines, and IRQ handlers.

use core::arch::{asm, global_asm};
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::gdt::{DOUBLE_FAULT_IST_INDEX, KERNEL_CODE_SELECTOR};
use crate::pic::{self, IRQ_KEYBOARD, IRQ_MOUSE, IRQ_TIMER, send_eoi};
use crate::{console, keyboard, log_err_emergency, mouse, task};

pub const TIMER_HZ: u64 = 100;
/// Pseudo-vector used for the `syscall` instruction frame (never delivered by the IDT).
pub const SYSCALL_VECTOR: u8 = 0x80;

static TICKS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn set_handler(&mut self, addr: u64, ist_index: u8) {
        self.offset_low = addr as u16;
        self.selector = KERNEL_CODE_SELECTOR;
        self.ist = ist_index;
        // Present=1, DPL=0, Gate Type=0xE (64-bit Interrupt Gate)
        self.type_attr = 0x8E;
        self.offset_mid = (addr >> 16) as u16;
        self.offset_high = (addr >> 32) as u32;
        self.reserved = 0;
    }
}

#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

#[repr(C)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl InterruptFrame {
    /// All-zero frame; callers fill in `rip`, `cs`, `rsp`, `ss`, `rflags` (and
    /// `vector`) before letting `iretq` consume it.
    pub const fn zeroed() -> Self {
        Self {
            r15: 0, r14: 0, r13: 0, r12: 0, r11: 0, r10: 0, r9: 0, r8: 0,
            rdi: 0, rsi: 0, rbp: 0, rbx: 0, rdx: 0, rcx: 0, rax: 0,
            vector: 0, error_code: 0, rip: 0, cs: 0, rflags: 0, rsp: 0, ss: 0,
        }
    }
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::missing(); 256];

macro_rules! isr_no_err {
    ($name:ident, $num:expr) => {
        concat!(
            ".global ", stringify!($name), "\n",
            stringify!($name), ":\n",
            "    push 0\n",
            "    push ", stringify!($num), "\n",
            "    jmp isr_common_stub\n"
        )
    };
}

macro_rules! isr_err {
    ($name:ident, $num:expr) => {
        concat!(
            ".global ", stringify!($name), "\n",
            stringify!($name), ":\n",
            "    push ", stringify!($num), "\n",
            "    jmp isr_common_stub\n"
        )
    };
}

global_asm!(
    ".text",
    "isr_common_stub:",
    "    push rax",
    "    push rcx",
    "    push rdx",
    "    push rbx",
    "    push rbp",
    "    push rsi",
    "    push rdi",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rdi, rsp",
    "    and rsp, -16",           // SysV ABI: 16-byte alignment before calling Rust
    "    call interrupt_dispatch",
    "    mov rsp, rax",           // resume the frame chosen by the dispatcher (may be another task)
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rdi",
    "    pop rsi",
    "    pop rbp",
    "    pop rbx",
    "    pop rdx",
    "    pop rcx",
    "    pop rax",
    "    add rsp, 16",
    "    iretq",
isr_no_err!(isr_stub_0, 0),
    isr_no_err!(isr_stub_1, 1),
    isr_no_err!(isr_stub_2, 2),
    isr_no_err!(isr_stub_3, 3),
    isr_no_err!(isr_stub_4, 4),
    isr_no_err!(isr_stub_5, 5),
    isr_no_err!(isr_stub_6, 6),
    isr_no_err!(isr_stub_7, 7),
    isr_err!(isr_stub_8, 8),
    isr_no_err!(isr_stub_9, 9),
    isr_err!(isr_stub_10, 10),
    isr_err!(isr_stub_11, 11),
    isr_err!(isr_stub_12, 12),
    isr_err!(isr_stub_13, 13),
    isr_err!(isr_stub_14, 14),
    isr_no_err!(isr_stub_15, 15),
    isr_no_err!(isr_stub_16, 16),
    isr_err!(isr_stub_17, 17),
    isr_no_err!(isr_stub_18, 18),
    isr_no_err!(isr_stub_19, 19),
    isr_no_err!(isr_stub_20, 20),
    isr_err!(isr_stub_21, 21),
    isr_no_err!(isr_stub_22, 22),
    isr_no_err!(isr_stub_23, 23),
    isr_no_err!(isr_stub_24, 24),
    isr_no_err!(isr_stub_25, 25),
    isr_no_err!(isr_stub_26, 26),
    isr_no_err!(isr_stub_27, 27),
    isr_no_err!(isr_stub_28, 28),
    isr_no_err!(isr_stub_29, 29),
    isr_no_err!(isr_stub_30, 30),
    isr_no_err!(isr_stub_31, 31),
    isr_no_err!(isr_stub_32, 32),
    isr_no_err!(isr_stub_33, 33),
    isr_no_err!(isr_stub_34, 34),
    isr_no_err!(isr_stub_35, 35),
    isr_no_err!(isr_stub_36, 36),
    isr_no_err!(isr_stub_37, 37),
    isr_no_err!(isr_stub_38, 38),
    isr_no_err!(isr_stub_39, 39),
    isr_no_err!(isr_stub_40, 40),
    isr_no_err!(isr_stub_41, 41),
    isr_no_err!(isr_stub_42, 42),
    isr_no_err!(isr_stub_43, 43),
    isr_no_err!(isr_stub_44, 44),
    isr_no_err!(isr_stub_45, 45),
    isr_no_err!(isr_stub_46, 46),
    isr_no_err!(isr_stub_47, 47),
);

unsafe extern "C" {
    fn isr_stub_0();
    fn isr_stub_1();
    fn isr_stub_2();
    fn isr_stub_3();
    fn isr_stub_4();
    fn isr_stub_5();
    fn isr_stub_6();
    fn isr_stub_7();
    fn isr_stub_8();
    fn isr_stub_9();
    fn isr_stub_10();
    fn isr_stub_11();
    fn isr_stub_12();
    fn isr_stub_13();
    fn isr_stub_14();
    fn isr_stub_15();
    fn isr_stub_16();
    fn isr_stub_17();
    fn isr_stub_18();
    fn isr_stub_19();
    fn isr_stub_20();
    fn isr_stub_21();
    fn isr_stub_22();
    fn isr_stub_23();
    fn isr_stub_24();
    fn isr_stub_25();
    fn isr_stub_26();
    fn isr_stub_27();
    fn isr_stub_28();
    fn isr_stub_29();
    fn isr_stub_30();
    fn isr_stub_31();
    fn isr_stub_32();
    fn isr_stub_33();
    fn isr_stub_34();
    fn isr_stub_35();
    fn isr_stub_36();
    fn isr_stub_37();
    fn isr_stub_38();
    fn isr_stub_39();
    fn isr_stub_40();
    fn isr_stub_41();
    fn isr_stub_42();
    fn isr_stub_43();
    fn isr_stub_44();
    fn isr_stub_45();
    fn isr_stub_46();
    fn isr_stub_47();
}

pub(crate) fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "Divide Error (#DE)",
        1 => "Debug (#DB)",
        2 => "Non-Maskable Interrupt (NMI)",
        3 => "Breakpoint (#BP)",
        4 => "Overflow (#OF)",
        5 => "Bound Range Exceeded (#BR)",
        6 => "Invalid Opcode (#UD)",
        7 => "Device Not Available (#NM)",
        8 => "Double Fault (#DF)",
        9 => "Coprocessor Segment Overrun",
        10 => "Invalid TSS (#TS)",
        11 => "Segment Not Present (#NP)",
        12 => "Stack-Segment Fault (#SS)",
        13 => "General Protection Fault (#GP)",
        14 => "Page Fault (#PF)",
        16 => "x87 Floating-Point (#MF)",
        17 => "Alignment Check (#AC)",
        18 => "Machine Check (#MC)",
        19 => "SIMD Floating-Point (#XM)",
        20 => "Virtualization Exception (#VE)",
        21 => "Control Protection (#CP)",
        _ => "Unknown Exception",
    }
}

/// Handles one interrupt/exception/syscall frame and returns the frame to resume.
///
/// Returning a different pointer is how the scheduler switches tasks: the assembly
/// stub loads `rsp` from the return value, pops the frame and `iretq`s into it.
#[unsafe(no_mangle)]
extern "C" fn interrupt_dispatch(frame: &mut InterruptFrame) -> *mut InterruptFrame {
    let vector = frame.vector as u8;
    let mut resume: *mut InterruptFrame = frame;

    match vector {
        IRQ_TIMER => {
            TICKS.fetch_add(1, Ordering::Relaxed);
            send_eoi(IRQ_TIMER);
            // Drain COM1 input into the lock-free ring buffer (interactive shell stdin).
            crate::serial::poll_rx();
            resume = task::on_timer_tick(frame);
        }
        SYSCALL_VECTOR => {
            resume = crate::syscall::handle(frame);
        }
        IRQ_KEYBOARD => {
            keyboard::handle_irq();
            send_eoi(IRQ_KEYBOARD);
        }
        IRQ_MOUSE => {
            mouse::handle_irq();
            send_eoi(IRQ_MOUSE);
        }
        3 if frame.cs & 3 == 3 => {
            // A user-mode breakpoint (#BP is commonly used as a user trap): kill the
            // task like any other user exception instead of stopping the machine.
            resume = task::on_user_exception(frame, 3);
        }
        3 => {
            // Breakpoint is non-fatal. Use the emergency console path: a breakpoint can
            // fire while the normal console lock is held, and that must not deadlock.
            console::emergency_blank_line();
            console::emergency_print_colored(
                console::AMBER,
                format_args!("[TRAP] Breakpoint (#BP) at RIP={:#018x}\n", frame.rip),
            );
        }
        0..=31 if frame.cs & 3 == 3 => {
            // Fault in ring 3: the task is killed, the kernel keeps running.
            resume = task::on_user_exception(frame, vector as u64);
        }
        0..=31 => {
            console::emergency_blank_line();
            log_err_emergency!("CPU EXCEPTION: {}", exception_name(frame.vector));
            console::emergency_print_colored(
                console::ROSE,
                format_args!(
                    "  vector={}  error_code={:#x}\n  RIP={:#018x}  CS={:#x}  RFLAGS={:#018x}\n  RSP={:#018x}  SS={:#x}\n",
                    frame.vector, frame.error_code, frame.rip, frame.cs, frame.rflags, frame.rsp, frame.ss
                ),
            );
            if vector == 14 {
                let cr2: u64;
                unsafe {
                    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
                }
                console::emergency_print_colored(
                    console::ROSE,
                    format_args!("  CR2 (fault address)={:#018x}\n", cr2),
                );
            }
            console::emergency_print_colored(
                console::MUTED,
                format_args!("System halted. Reboot VM to continue.\n"),
            );
            loop {
                unsafe {
                    asm!("cli; hlt", options(nomem, nostack));
                }
            }
        }
        _ => {
            if vector >= 32 && vector < 48 {
                // IRQ7/IRQ15 may be spurious 8259 interrupts: they must not get a
                // normal EOI and are silently ignored.
                if !pic::handle_spurious_irq(vector - 32) {
                    send_eoi(vector);
                }
            }
        }
    }

    resume
}

/// Sets up the `syscall` / `sysret` MSRs so the `syscall` instruction jumps to
/// `syscall_entry` and enters with interrupts and direction flag cleared.
///
/// Must be called after `gdt::init()` (the selectors come from the GDT layout).
pub fn init_syscall() {
    // IA32_EFER (0xC0000080): bit 0 = SCE (syscall extensions enable)
    const MSR_EFER: u32 = 0xC000_0080;
    const MSR_STAR: u32 = 0xC000_0081;
    const MSR_LSTAR: u32 = 0xC000_0082;
    const MSR_SFMASK: u32 = 0xC000_0084;

    unsafe extern "C" {
        fn syscall_entry();
    }

    let efer = rdmsr(MSR_EFER);
    wrmsr(MSR_EFER, efer | 1);
    // STAR[47:32] = kernel CS (SS = +8); STAR[63:48] = user base (SYSRET: SS = +8, CS = +16).
    wrmsr(MSR_STAR, (0x0010u64 << 48) | (0x0008u64 << 32));
    wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);
    // Clear IF, TF and DF on entry (syscall handlers start with interrupts disabled).
    wrmsr(MSR_SFMASK, 0x700);
}

#[inline]
fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | lo as u64
}

#[inline]
fn wrmsr(msr: u32, value: u64) {
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nomem, nostack, preserves_flags));
    }
}

pub fn init() {
    unsafe {
        IDT[0].set_handler(isr_stub_0 as *const () as usize as u64, 0);
        IDT[1].set_handler(isr_stub_1 as *const () as usize as u64, 0);
        IDT[2].set_handler(isr_stub_2 as *const () as usize as u64, 0);
        IDT[3].set_handler(isr_stub_3 as *const () as usize as u64, 0);
        IDT[4].set_handler(isr_stub_4 as *const () as usize as u64, 0);
        IDT[5].set_handler(isr_stub_5 as *const () as usize as u64, 0);
        IDT[6].set_handler(isr_stub_6 as *const () as usize as u64, 0);
        IDT[7].set_handler(isr_stub_7 as *const () as usize as u64, 0);
        // Double fault uses dedicated IST stack (1-based index in IDT).
        IDT[8].set_handler(
            isr_stub_8 as *const () as usize as u64,
            DOUBLE_FAULT_IST_INDEX + 1,
        );
        IDT[9].set_handler(isr_stub_9 as *const () as usize as u64, 0);
        IDT[10].set_handler(isr_stub_10 as *const () as usize as u64, 0);
        IDT[11].set_handler(isr_stub_11 as *const () as usize as u64, 0);
        IDT[12].set_handler(isr_stub_12 as *const () as usize as u64, 0);
        IDT[13].set_handler(isr_stub_13 as *const () as usize as u64, 0);
        IDT[14].set_handler(isr_stub_14 as *const () as usize as u64, 0);
        IDT[15].set_handler(isr_stub_15 as *const () as usize as u64, 0);
        IDT[16].set_handler(isr_stub_16 as *const () as usize as u64, 0);
        IDT[17].set_handler(isr_stub_17 as *const () as usize as u64, 0);
        IDT[18].set_handler(isr_stub_18 as *const () as usize as u64, 0);
        IDT[19].set_handler(isr_stub_19 as *const () as usize as u64, 0);
        IDT[20].set_handler(isr_stub_20 as *const () as usize as u64, 0);
        IDT[21].set_handler(isr_stub_21 as *const () as usize as u64, 0);
        IDT[22].set_handler(isr_stub_22 as *const () as usize as u64, 0);
        IDT[23].set_handler(isr_stub_23 as *const () as usize as u64, 0);
        IDT[24].set_handler(isr_stub_24 as *const () as usize as u64, 0);
        IDT[25].set_handler(isr_stub_25 as *const () as usize as u64, 0);
        IDT[26].set_handler(isr_stub_26 as *const () as usize as u64, 0);
        IDT[27].set_handler(isr_stub_27 as *const () as usize as u64, 0);
        IDT[28].set_handler(isr_stub_28 as *const () as usize as u64, 0);
        IDT[29].set_handler(isr_stub_29 as *const () as usize as u64, 0);
        IDT[30].set_handler(isr_stub_30 as *const () as usize as u64, 0);
        IDT[31].set_handler(isr_stub_31 as *const () as usize as u64, 0);
        IDT[32].set_handler(isr_stub_32 as *const () as usize as u64, 0);
        IDT[33].set_handler(isr_stub_33 as *const () as usize as u64, 0);
        IDT[34].set_handler(isr_stub_34 as *const () as usize as u64, 0);
        IDT[35].set_handler(isr_stub_35 as *const () as usize as u64, 0);
        IDT[36].set_handler(isr_stub_36 as *const () as usize as u64, 0);
        IDT[37].set_handler(isr_stub_37 as *const () as usize as u64, 0);
        IDT[38].set_handler(isr_stub_38 as *const () as usize as u64, 0);
        IDT[39].set_handler(isr_stub_39 as *const () as usize as u64, 0);
        IDT[40].set_handler(isr_stub_40 as *const () as usize as u64, 0);
        IDT[41].set_handler(isr_stub_41 as *const () as usize as u64, 0);
        IDT[42].set_handler(isr_stub_42 as *const () as usize as u64, 0);
        IDT[43].set_handler(isr_stub_43 as *const () as usize as u64, 0);
        IDT[44].set_handler(isr_stub_44 as *const () as usize as u64, 0);
        IDT[45].set_handler(isr_stub_45 as *const () as usize as u64, 0);
        IDT[46].set_handler(isr_stub_46 as *const () as usize as u64, 0);
        IDT[47].set_handler(isr_stub_47 as *const () as usize as u64, 0);

        let idtr = IdtPointer {
            limit: (size_of::<[IdtEntry; 256]>() - 1) as u16,
            base: &raw const IDT as *const IdtEntry as u64,
        };
        asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}

#[inline]
pub fn enable() {
    unsafe {
        asm!("sti", options(nomem, nostack));
    }
}
