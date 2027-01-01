//! Smoke checks for the ELF64 loader, ring-3 tasks, ASLR, W^X and CPU features.

use super::*;

// ---------------------------------------------------------------------------
// Step 3 checks: ELF64 loader, ring-3 tasks, `syscall` instruction + scheduler
// ---------------------------------------------------------------------------

const USER_CODE_BASE: u64 = 0x40_0000;
/// Iterations of the busy loop in each user task; long enough to be preempted.
const USER_SPIN: u64 = 4_000_000;

/// Minimal x86_64 assembler for the ring-3 test programs.
struct UserAsm {
    code: Vec<u8>,
}

impl UserAsm {
    fn new() -> Self {
        Self { code: Vec::new() }
    }

    fn mov_rax(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xB8]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn mov_rdi(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xBF]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    /// Emits `mov rsi, imm64` and returns the file offset of the immediate (for patching).
    fn mov_rsi(&mut self, v: u64) -> usize {
        self.code.extend_from_slice(&[0x48, 0xBE]);
        let pos = self.code.len();
        self.code.extend_from_slice(&v.to_le_bytes());
        pos
    }

    fn mov_rdx(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xBA]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn mov_rcx(&mut self, v: u64) {
        self.code.extend_from_slice(&[0x48, 0xB9]);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn syscall(&mut self) {
        self.code.extend_from_slice(&[0x0F, 0x05]);
    }

    fn dec_rcx(&mut self) {
        self.code.extend_from_slice(&[0x48, 0xFF, 0xC9]);
    }

    fn jnz_back(&mut self, rel: i8) {
        self.code.extend_from_slice(&[0x75, rel as u8]);
    }

    fn jmp_self(&mut self) {
        self.code.extend_from_slice(&[0xEB, 0xFE]);
    }

    fn patch_imm64(&mut self, pos: usize, v: u64) {
        self.code[pos..pos + 8].copy_from_slice(&v.to_le_bytes());
    }
}

/// Wraps raw machine code in a minimal static ELF64 image: one RX `PT_LOAD` segment
/// whose virtual address is `USER_CODE_BASE` and whose file offset is `0x1000`.
fn wrap_user_elf(code: &[u8]) -> Vec<u8> {
    wrap_user_elf_flags(code, 5)
}

/// Like `wrap_user_elf` but with explicit `p_flags` (used to craft a W+X image).
fn wrap_user_elf_flags(code: &[u8], p_flags: u32) -> Vec<u8> {
    const SEG_OFF: usize = 0x1000;
    let mut image = Vec::new();
    image.resize(SEG_OFF, 0u8);
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2; // ELFCLASS64
    image[5] = 1; // ELFDATA2LSB
    image[6] = 1; // EV_CURRENT
    image[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    image[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    image[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    image[24..32].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // e_entry
    image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    image[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    image[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    image[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header (ELF64_Phdr) at offset 64.
    let ph = 64;
    image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    image[ph + 4..ph + 8].copy_from_slice(&p_flags.to_le_bytes()); // segment permissions
    image[ph + 8..ph + 16].copy_from_slice(&(SEG_OFF as u64).to_le_bytes()); // p_offset
    image[ph + 16..ph + 24].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // p_vaddr
    image[ph + 24..ph + 32].copy_from_slice(&USER_CODE_BASE.to_le_bytes()); // p_paddr
    image[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_filesz
    image[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes()); // p_memsz
    image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    image.extend_from_slice(code);
    image
}

/// Builds a ring-3 program that writes `start` to fd 1, spins (so the timer can
/// preempt it), writes `end`, and exits with `exit_code`.
fn build_user_elf(start: &[u8], end: &[u8], spin: u64, exit_code: u64) -> Vec<u8> {
    let mut a = UserAsm::new();
    // write(1, start, start.len())
    a.mov_rax(1);
    a.mov_rdi(1);
    let start_patch = a.mov_rsi(0);
    a.mov_rdx(start.len() as u64);
    a.syscall();
    // spin: mov rcx, spin; loop: dec rcx; jnz loop
    a.mov_rcx(spin);
    a.dec_rcx();
    a.jnz_back(-5);
    // write(1, end, end.len())
    a.mov_rax(1);
    a.mov_rdi(1);
    let end_patch = a.mov_rsi(0);
    a.mov_rdx(end.len() as u64);
    a.syscall();
    // exit(exit_code)
    a.mov_rax(2);
    a.mov_rdi(exit_code);
    a.syscall();
    a.jmp_self();

    let start_off = a.code.len();
    a.code.extend_from_slice(start);
    let end_off = a.code.len();
    a.code.extend_from_slice(end);
    a.patch_imm64(start_patch, USER_CODE_BASE + start_off as u64);
    a.patch_imm64(end_patch, USER_CODE_BASE + end_off as u64);
    wrap_user_elf(&a.code)
}

fn task_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    task::clear_output();

    // --- ELF loader validation (on fresh address spaces) ---
    let elf_a = build_user_elf(b"USER:a:start\n", b"USER:a:end\n", USER_SPIN, 42);
    let elf_b = build_user_elf(b"USER:b:start\n", b"USER:b:end\n", USER_SPIN, 7);

    let space_a = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    if elf::load(&[0u8; 64], &space_a).err() != Some(ElfError::BadMagic) {
        return Err(String::from("reason=elf-bad-magic-accepted"));
    }
    let mut kva_elf = elf_a.clone();
    // Point the segment at a kernel address: the loader must refuse it.
    kva_elf[64 + 16..64 + 24].copy_from_slice(&0xffff_8000_0000_0000u64.to_le_bytes());
    if elf::load(&kva_elf, &space_a).err() != Some(ElfError::AddressOutOfRange) {
        return Err(String::from("reason=elf-kernel-segment-accepted"));
    }
    if space_a.translate(USER_CODE_BASE).is_some() {
        return Err(String::from("reason=elf-failed-load-left-mapping"));
    }

    let info_a = elf::load(&elf_a, &space_a).map_err(|e| format!("reason=elf-load-a error={}", e.as_str()))?;
    if info_a.entry != USER_CODE_BASE || info_a.segments != 1 || info_a.pages != 1 {
        return Err(format!(
            "reason=elf-info entry={:#x} segments={} pages={}",
            info_a.entry, info_a.segments, info_a.pages
        ));
    }
    let tr = space_a.translate(info_a.entry).ok_or_else(|| String::from("reason=elf-entry-unmapped"))?;
    if !tr.is_user() || !tr.is_executable() || tr.is_writable() {
        return Err(format!("reason=elf-entry-flags flags={:#x}", tr.flags));
    }
    // The stack must not exist before spawn (spawn maps it).
    if space_a.translate(task::USER_STACK_TOP - 8).is_some() {
        return Err(String::from("reason=task-stack-pre-mapped"));
    }

    let id_a = task::spawn_user("task-a", info_a.entry, space_a).map_err(|e| format!("reason=spawn-a error={}", e))?;
    let space_b = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_b = elf::load(&elf_b, &space_b).map_err(|e| format!("reason=elf-load-b error={}", e.as_str()))?;
    let id_b = task::spawn_user("task-b", info_b.entry, space_b).map_err(|e| format!("reason=spawn-b error={}", e))?;

    // Task that reads a kernel address: must die with #PF (vector 14).
    let mut pf = UserAsm::new();
    pf.code.extend_from_slice(&[0x48, 0xA1]);
    pf.code.extend_from_slice(&0xffff_ffff_8000_0000u64.to_le_bytes());
    pf.jmp_self();
    let space_pf = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_pf = elf::load(&wrap_user_elf(&pf.code), &space_pf)
        .map_err(|e| format!("reason=elf-load-pf error={}", e.as_str()))?;
    let id_pf = task::spawn_user("task-pagefault", info_pf.entry, space_pf)
        .map_err(|e| format!("reason=spawn-pf error={}", e))?;

    // Task that runs a privileged instruction (`cli`): must die with #GP (vector 13).
    let mut gp = UserAsm::new();
    gp.code.push(0xFA); // cli
    gp.jmp_self();
    let space_gp = AddressSpace::new().ok_or_else(|| String::from("reason=task-space-alloc"))?;
    let info_gp = elf::load(&wrap_user_elf(&gp.code), &space_gp)
        .map_err(|e| format!("reason=elf-load-gp error={}", e.as_str()))?;
    let id_gp = task::spawn_user("task-privileged", info_gp.entry, space_gp)
        .map_err(|e| format!("reason=spawn-gp error={}", e))?;

    let alive = task::alive();
    if alive > 4 {
        return Err(format!("reason=task-alive-count count={}", alive));
    }

    // Let the timer preempt the kernel and run the tasks; every tick round-robins.
    let deadline = ticks() + TIMER_HZ * 20;
    let mut timed_out = false;
    while task::alive() > 0 {
        if ticks() >= deadline {
            task::kill_all();
            timed_out = true;
            break;
        }
        wait_tick();
    }

    let summaries = task::reap_finished();
    if timed_out {
        return Err(format!("reason=task-timeout reaped={}", summaries.len()));
    }
    if summaries.len() != 4 {
        return Err(format!("reason=task-reap-count count={}", summaries.len()));
    }
    let (mut saw_a, mut saw_b, mut saw_pf, mut saw_gp) = (false, false, false, false);
    for s in &summaries {
        match s.name {
            "task-a" => {
                if s.id != id_a || s.exit_code != 42 || s.fault.is_some() {
                    return Err(format!("reason=task-a-result id={} exit={} fault={:?}", s.id, s.exit_code, s.fault));
                }
                saw_a = true;
            }
            "task-b" => {
                if s.id != id_b || s.exit_code != 7 || s.fault.is_some() {
                    return Err(format!("reason=task-b-result id={} exit={} fault={:?}", s.id, s.exit_code, s.fault));
                }
                saw_b = true;
            }
            "task-pagefault" => {
                if s.id != id_pf || s.fault != Some(14) {
                    return Err(format!("reason=task-pagefault-not-killed id={} fault={:?}", s.id, s.fault));
                }
                saw_pf = true;
            }
            "task-privileged" => {
                if s.id != id_gp || s.fault != Some(13) {
                    return Err(format!("reason=task-privileged-not-killed id={} fault={:?}", s.id, s.fault));
                }
                saw_gp = true;
            }
            other => return Err(format!("reason=task-unexpected name={}", other)),
        }
    }
    if !(saw_a && saw_b && saw_pf && saw_gp) {
        return Err(String::from("reason=task-missing-summary"));
    }

    // Syscall `write` output captured on the kernel side must contain all four lines.
    let out = task::output_copy();
    let text = core::str::from_utf8(&out).map_err(|_| String::from("reason=task-output-not-utf8"))?;
    for needle in ["USER:a:start\n", "USER:a:end\n", "USER:b:start\n", "USER:b:end\n"] {
        if !text.contains(needle) {
            return Err(format!(
                "reason=task-output-missing needle={} output={}",
                one_line(needle),
                one_line(text)
            ));
        }
    }

    // All user frames, page tables and kernel stacks must be back with the PMM.
    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=task-leak used={} expected={}",
            used_after, used_before
        ));
    }

    Ok(format!(
        "elf=ok ring3=ok syscall=ok tasks=4 exit_a=42 exit_b=7 faults=14,13 switches={} leak=0",
        task::switches()
    ))
}

// ---------------------------------------------------------------------------
// Memory-hardening checks: ASLR, W^X, SMEP/SMAP
// ---------------------------------------------------------------------------

/// Minimal ET_DYN (PIE) image: RX code at vaddr 0, RW data at vaddr 0x1000 with a
/// PT_DYNAMIC table and one R_X86_64_RELATIVE relocation at vaddr 0x1300 (addend 0x42).
fn build_pie_elf() -> Vec<u8> {
    const SEG1_OFF: usize = 0x1000;
    const SEG2_OFF: usize = 0x2000;
    let mut image = Vec::new();
    image.resize(SEG2_OFF + 0x1000, 0u8);
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    image[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[24..32].copy_from_slice(&0u64.to_le_bytes()); // e_entry offset 0
    image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[54..56].copy_from_slice(&56u16.to_le_bytes());
    image[56..58].copy_from_slice(&3u16.to_le_bytes());

    let mut ph = |idx: usize, p_type: u32, flags: u32, off: u64, vaddr: u64, size: u64| {
        let b = 64 + idx * 56;
        image[b..b + 4].copy_from_slice(&p_type.to_le_bytes());
        image[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        image[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        image[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
        image[b + 24..b + 32].copy_from_slice(&vaddr.to_le_bytes());
        image[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        image[b + 40..b + 48].copy_from_slice(&size.to_le_bytes());
        image[b + 48..b + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    ph(0, 1, 5, SEG1_OFF as u64, 0, 0x1000);
    ph(1, 1, 6, SEG2_OFF as u64, 0x1000, 0x1000);
    ph(2, 2, 6, (SEG2_OFF + 0x100) as u64, 0x1100, 64);

    image[SEG1_OFF] = 0xEB; // jmp $
    image[SEG1_OFF + 1] = 0xFE;
    let dyn_off = SEG2_OFF + 0x100;
    for (i, (tag, val)) in [(7u64, 0x1200u64), (8, 24), (9, 24), (0, 0)]
        .into_iter()
        .enumerate()
    {
        image[dyn_off + i * 16..dyn_off + i * 16 + 8].copy_from_slice(&tag.to_le_bytes());
        image[dyn_off + i * 16 + 8..dyn_off + i * 16 + 16].copy_from_slice(&val.to_le_bytes());
    }
    let rela_off = SEG2_OFF + 0x200;
    image[rela_off..rela_off + 8].copy_from_slice(&0x1300u64.to_le_bytes());
    image[rela_off + 8..rela_off + 16].copy_from_slice(&8u64.to_le_bytes());
    image[rela_off + 16..rela_off + 24].copy_from_slice(&0x42u64.to_le_bytes());
    image
}

fn aslr_checks() -> Result<String, String> {
    let mut pids = [0u32; 2];
    for (i, name) in ["aslr-a", "aslr-b"].into_iter().enumerate() {
        pids[i] = program::spawn_path_named(name, "/bin/hello", &["hello"], None)
            .map_err(|e| format!("reason=spawn-{} error={}", name, e))?;
    }
    let la = task::layout_of(pids[0]).ok_or_else(|| String::from("reason=layout-a-missing"))?;
    let lb = task::layout_of(pids[1]).ok_or_else(|| String::from("reason=layout-b-missing"))?;

    let min_top = task::USER_STACK_TOP - task::ASLR_STACK_SPAN_PAGES * vmm::PAGE;
    for (which, l, pid) in [("a", la, pids[0]), ("b", lb, pids[1])] {
        if l.stack_top & (vmm::PAGE - 1) != 0 {
            return Err(format!("reason=stack-unaligned which={} top={:#x}", which, l.stack_top));
        }
        if l.stack_top < min_top || l.stack_top >= task::USER_STACK_TOP {
            return Err(format!("reason=stack-out-of-range which={} top={:#x}", which, l.stack_top));
        }
        if l.mmap_base < task::MMAP_BASE
            || l.mmap_base >= task::MMAP_BASE + task::ASLR_MMAP_SPAN_PAGES * vmm::PAGE
            || l.mmap_base & (vmm::PAGE - 1) != 0
        {
            return Err(format!("reason=mmap-base-invalid which={} base={:#x}", which, l.mmap_base));
        }
        let tr = task::translate_of(pid, l.stack_top - 8)
            .ok_or_else(|| format!("reason=stack-unmapped which={}", which))?;
        if !tr.is_user() || !tr.is_writable() || tr.is_executable() {
            return Err(format!("reason=stack-flags which={} flags={:#x}", which, tr.flags));
        }
        match task::write_exec_pages_of(pid) {
            Some(0) => {}
            Some(n) => return Err(format!("reason=loaded-wx-pages which={} count={}", which, n)),
            None => return Err(format!("reason=wx-audit-missing which={}", which)),
        }
    }
    if la.stack_top == lb.stack_top {
        return Err(format!("reason=stack-bases-equal top={:#x}", la.stack_top));
    }
    if la.mmap_base == lb.mmap_base {
        return Err(format!("reason=mmap-bases-equal base={:#x}", la.mmap_base));
    }

    // PIE path: ET_DYN image gets a random load bias and relative relocations applied.
    let pie = build_pie_elf();
    let s1 = AddressSpace::new().ok_or_else(|| String::from("reason=pie-space-alloc"))?;
    let i1 = elf::load(&pie, &s1).map_err(|e| format!("reason=pie-load-1 error={}", e.as_str()))?;
    let s2 = AddressSpace::new().ok_or_else(|| String::from("reason=pie-space-alloc"))?;
    let i2 = elf::load(&pie, &s2).map_err(|e| format!("reason=pie-load-2 error={}", e.as_str()))?;
    if i1.load_bias == i2.load_bias {
        return Err(format!("reason=pie-bias-equal bias={:#x}", i1.load_bias));
    }
    if i1.load_bias & (vmm::PAGE - 1) != 0 || i1.entry != i1.load_bias {
        return Err(format!("reason=pie-bias-invalid bias={:#x} entry={:#x}", i1.load_bias, i1.entry));
    }
    if i1.relocs_applied != 1 {
        return Err(format!("reason=pie-relocs count={}", i1.relocs_applied));
    }
    let tr = s1
        .translate(i1.load_bias + 0x1300)
        .ok_or_else(|| String::from("reason=pie-reloc-unmapped"))?;
    let hhdm = memory::hhdm_offset();
    let relocated = unsafe { ptr::read_unaligned((hhdm + tr.phys) as *const u64) };
    let expected = i1.load_bias.wrapping_add(0x42);
    if relocated != expected {
        return Err(format!(
            "reason=pie-reloc-mismatch value={:#x} expected={:#x}",
            relocated, expected
        ));
    }
    s1.unmap_all();
    drop(s1);
    s2.unmap_all();
    drop(s2);

    let summaries = wait_all_tasks(TIMER_HZ * 10)?;
    for pid in pids {
        let s = summaries
            .iter()
            .find(|s| s.id == pid)
            .ok_or_else(|| format!("reason=summary-missing pid={}", pid))?;
        if s.exit_code != 0 || s.fault.is_some() {
            return Err(format!(
                "reason=aslr-child-exit pid={} exit={} fault={:?}",
                pid, s.exit_code, s.fault
            ));
        }
    }

    Ok(format!(
        "stack_a={:#x} stack_b={:#x} mmap_a={:#x} mmap_b={:#x} pie_bias={:#x} relocs={}",
        la.stack_top, lb.stack_top, la.mmap_base, lb.mmap_base, i1.load_bias, i1.relocs_applied
    ))
}

pub(super) fn run_aslr(t: &mut Tally) {
    match aslr_checks() {
        Ok(detail) => t.pass("aslr", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("aslr", &one_line(&detail));
        }
    }
}

fn wx_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;
    let space = AddressSpace::new().ok_or_else(|| String::from("reason=wx-space-alloc"))?;

    // A W+X ELF segment must be refused before anything is mapped.
    let wx_elf = wrap_user_elf_flags(&[0xEB, 0xFE], 7);
    if elf::load(&wx_elf, &space).err() != Some(ElfError::WriteExecSegment) {
        return Err(String::from("reason=wx-elf-accepted"));
    }
    if space.translate(USER_CODE_BASE).is_some() {
        return Err(String::from("reason=wx-elf-left-mapping"));
    }

    // VMM must refuse W+X mappings and protections outright.
    let frame = memory::alloc_frame().ok_or_else(|| String::from("reason=wx-out-of-frames"))?;
    let base = 0x4000_0000u64;
    if space.map(base, frame, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-map-accepted"));
    }
    if space.map(base, frame, vmm::WRITABLE | vmm::NO_EXECUTE).is_err() {
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-rw-rejected"));
    }
    if space.protect(base, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-protect-accepted"));
    }
    if space.map_huge_2m(0x8000_0000, 0, vmm::WRITABLE) != Err(VmmError::WriteExec) {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(String::from("reason=wx-vmm-huge-accepted"));
    }
    let tr = space
        .translate(base)
        .ok_or_else(|| String::from("reason=wx-rw-page-missing"))?;
    if tr.is_executable() || !tr.is_writable() {
        let _ = space.unmap(base);
        memory::free_frame(frame);
        return Err(format!("reason=wx-rw-page-flags flags={:#x}", tr.flags));
    }
    let mapped_wx = space.write_exec_pages();
    let freed = space.unmap(base);
    memory::free_frame(frame);
    drop(space);
    if freed != Ok(frame) || mapped_wx != 0 {
        return Err(format!("reason=wx-audit mapped_wx={}", mapped_wx));
    }
    if memory::stats().used_frames != used_before {
        return Err(format!(
            "reason=wx-leak used={} expected={}",
            memory::stats().used_frames,
            used_before
        ));
    }
    Ok(String::from("elf_wx=rejected vmm_wx=rejected rw_page=nx loaded_process_wx=0"))
}

pub(super) fn run_wx(t: &mut Tally) {
    match wx_checks() {
        Ok(detail) => t.pass("wx", &detail),
        Err(detail) => t.fail("wx", &one_line(&detail)),
    }
}

fn cpu_checks() -> Result<String, String> {
    let (smep_sup, smap_sup, smep_on, smap_on) = crate::cpu::state();
    let cr4 = crate::cpu::read_cr4();
    if (cr4 & crate::cpu::CR4_SMEP != 0) != smep_on || (cr4 & crate::cpu::CR4_SMAP != 0) != smap_on {
        return Err(format!(
            "reason=cr4-state-mismatch smep={} smap={} cr4={:#x}",
            smep_on, smap_on, cr4
        ));
    }
    if smep_sup && !smep_on {
        return Err(String::from("reason=smep-supported-but-off"));
    }
    if smap_sup && !smap_on {
        return Err(String::from("reason=smap-supported-but-off"));
    }
    Ok(format!(
        "smep={} smap={} cpuid_support={},{} cr4={:#x}",
        if smep_on { "on" } else { "off" },
        if smap_on { "on" } else { "off" },
        smep_sup,
        smap_sup,
        cr4
    ))
}

pub(super) fn run_cpu(t: &mut Tally) {
    match cpu_checks() {
        Ok(detail) => t.pass("cpu", &detail),
        Err(detail) => t.fail("cpu", &one_line(&detail)),
    }
}

pub(super) fn run_task(t: &mut Tally) {
    match task_checks() {
        Ok(detail) => t.pass("task", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("task", &one_line(&detail));
        }
    }
}
