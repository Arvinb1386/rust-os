//! x64 unwind: `RUNTIME_FUNCTION` lookup (PE `.pdata` and `RtlAddFunctionTable`
//! tables), `UNWIND_INFO` / `UNWIND_CODE` decoding and `RtlVirtualUnwind`.
//!
//! Everything works against the calling task's address space through the
//! `win32::api` user-memory helpers, so the same code serves the `Rtl*` stubs
//! (which take user pointers) and the in-kernel exception dispatcher.

use crate::win32::api;

/// Size of an AMD64 `CONTEXT` (`CONTEXT_FULL`).
pub const CTX_SIZE: usize = 0x4D0;

pub const CTX_CONTEXT_FLAGS: usize = 0x30;
pub const CTX_SEG_CS: usize = 0x38;
pub const CTX_SEG_SS: usize = 0x42;
pub const CTX_EFLAGS: usize = 0x44;
pub const CTX_RAX: usize = 0x78;
/// `Rax`..`R15` are consecutive 8-byte slots; register `n` lives at `0x78 + n*8`.
pub const CTX_RIP: usize = 0xF8;
pub const CTX_XMM0: usize = 0x1A0;

/// Register numbers used by `UNWIND_CODE.OpInfo`: RAX=0 .. R15=15.
pub const REG_RSP: usize = 4;

/// Kernel-side copy of a user `CONTEXT` (register file only, no XSTATE tail).
#[derive(Clone, Copy)]
pub struct Ctx {
    pub b: [u8; CTX_SIZE],
}

impl Ctx {
    pub const fn zero() -> Self {
        Self { b: [0u8; CTX_SIZE] }
    }

    pub fn get64(&self, off: usize) -> u64 {
        let mut v = [0u8; 8];
        v.copy_from_slice(&self.b[off..off + 8]);
        u64::from_le_bytes(v)
    }

    pub fn set64(&mut self, off: usize, v: u64) {
        self.b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    pub fn get32(&self, off: usize) -> u32 {
        let mut v = [0u8; 4];
        v.copy_from_slice(&self.b[off..off + 4]);
        u32::from_le_bytes(v)
    }

    pub fn set32(&mut self, off: usize, v: u32) {
        self.b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn set16(&mut self, off: usize, v: u16) {
        self.b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub fn reg(&self, index: usize) -> u64 {
        self.get64(CTX_RAX + index * 8)
    }

    pub fn set_reg(&mut self, index: usize, v: u64) {
        self.set64(CTX_RAX + index * 8, v);
    }

    pub fn rsp(&self) -> u64 {
        self.reg(REG_RSP)
    }

    pub fn set_rsp(&mut self, v: u64) {
        self.set_reg(REG_RSP, v);
    }

    pub fn rip(&self) -> u64 {
        self.get64(CTX_RIP)
    }

    pub fn set_rip(&mut self, v: u64) {
        self.set64(CTX_RIP, v);
    }

    pub fn set_xmm(&mut self, index: usize, src: &[u8; 16]) {
        let off = CTX_XMM0 + index * 16;
        self.b[off..off + 16].copy_from_slice(src);
    }

    pub fn read(va: u64) -> Option<Self> {
        let mut c = Self::zero();
        if api::rd_bytes(va, &mut c.b) {
            Some(c)
        } else {
            None
        }
    }

    pub fn write(&self, va: u64) -> bool {
        api::wr_bytes(va, &self.b)
    }
}

/// One `RUNTIME_FUNCTION` record plus the user VA it was read from.
#[derive(Clone, Copy)]
pub struct FnEntry {
    pub begin: u32,
    pub end: u32,
    pub unwind: u32,
    pub va: u64,
}

pub fn rd_u16(va: u64) -> Option<u16> {
    let mut b = [0u8; 2];
    if api::rd_bytes(va, &mut b) {
        Some(u16::from_le_bytes(b))
    } else {
        None
    }
}

pub fn rd_u32(va: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    if api::rd_bytes(va, &mut b) {
        Some(u32::from_le_bytes(b))
    } else {
        None
    }
}

pub fn rd_u64(va: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    if api::rd_bytes(va, &mut b) {
        Some(u64::from_le_bytes(b))
    } else {
        None
    }
}

pub fn read_fn_entry(va: u64) -> Option<FnEntry> {
    let mut b = [0u8; 12];
    if !api::rd_bytes(va, &mut b) {
        return None;
    }
    Some(FnEntry {
        begin: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        end: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        unwind: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        va,
    })
}

/// Binary search over a sorted `RUNTIME_FUNCTION` array for the entry covering
/// `rva` (RVAs are relative to the table's base address).
fn search_sorted(table_va: u64, count: u32, rva: u32) -> Option<FnEntry> {
    let mut lo = 0usize;
    let mut hi = count as usize;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let entry = read_fn_entry(table_va + (mid as u64) * 12)?;
        if rva < entry.begin {
            hi = mid;
        } else if rva >= entry.end {
            lo = mid + 1;
        } else {
            return Some(entry);
        }
    }
    None
}

/// The main image's exception directory (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`):
/// `.pdata` VA, entry count and the image span.
pub struct PdataInfo {
    pub va: u64,
    pub count: u32,
    pub image_end: u64,
}

pub fn image_pdata(image_base: u64) -> Option<PdataInfo> {
    if image_base == 0 {
        return None;
    }
    // PE32+ optional header: SizeOfImage at +0x38, data directories at +0x70.
    let opt = image_base.wrapping_add(rd_u32(image_base.wrapping_add(0x3C))? as u64).wrapping_add(24);
    let magic = rd_u16(opt)?;
    if magic != 0x20B {
        return None;
    }
    let size_of_image = rd_u32(opt.wrapping_add(0x38))? as u64;
    if size_of_image == 0 {
        return None;
    }
    let dir_rva = rd_u32(opt.wrapping_add(0x88)).unwrap_or(0);
    let dir_size = rd_u32(opt.wrapping_add(0x8C)).unwrap_or(0);
    let (va, count) = if dir_rva == 0 || dir_size < 12 {
        (0, 0)
    } else {
        (image_base.wrapping_add(dir_rva as u64), dir_size / 12)
    };
    Some(PdataInfo {
        va,
        count,
        image_end: image_base.wrapping_add(size_of_image),
    })
}

/// Looks `pc` up in the process' `RtlAddFunctionTable` tables and then in the
/// main image's `.pdata`. Returns the entry and the base its RVAs are relative to.
pub fn lookup_function_entry(pc: u64, image_base: u64) -> Option<(FnEntry, u64)> {
    let mut found: Option<(FnEntry, u64)> = None;
    crate::win32::seh::for_each_function_table(|table_va, count, base| {
        if found.is_some() {
            return;
        }
        if pc >= base {
            let rva = pc - base;
            if rva <= u32::MAX as u64 {
                if let Some(e) = search_sorted(table_va, count, rva as u32) {
                    found = Some((e, base));
                }
            }
        }
    });
    if found.is_some() {
        return found;
    }
    let info = image_pdata(image_base)?;
    if info.count == 0 || pc < image_base || pc >= info.image_end {
        return None;
    }
    search_sorted(info.va, info.count, (pc - image_base) as u32).map(|e| (e, image_base))
}

/// Result of one `RtlVirtualUnwind` step: the language handler (absolute VA, or
/// 0), its data pointer, and the establisher frame of the function unwound.
#[derive(Clone, Copy)]
pub struct UnwindOut {
    pub handler: u64,
    pub handler_data: u64,
    pub establisher: u64,
}

/// Decodes `entry`'s `UNWIND_INFO` (following `UNW_FLAG_CHAININFO` records) and
/// rewrites `ctx` to the state of the caller: `RSP`/`RIP` from the return
/// address, nonvolatile registers restored from the frame.
pub fn virtual_unwind(image_base: u64, control_pc: u64, entry: FnEntry, want: u32, ctx: &mut Ctx) -> UnwindOut {
    let mut handler = 0u64;
    let mut handler_data = 0u64;
    // The establisher frame is the frame base of the function being unwound:
    // the RSP its body sees, i.e. the value before the prolog is undone.
    let establisher = ctx.rsp();
    let mut fe = entry;
    let mut first = true;
    let mut machframe = false;

    for _ in 0..8 {
        let info_va = image_base.wrapping_add(fe.unwind as u64);
        let Some(hdr) = rd_u32(info_va) else { break };
        let flags = (hdr >> 3) & 0x1F;
        let prolog = ((hdr >> 8) & 0xFF) as u64;
        let count = ((hdr >> 16) & 0xFF) as usize;
        let frame_reg = ((hdr >> 24) & 0xF) as usize;
        let frame_off = ((hdr >> 28) & 0xF) as u64;
        let codes_va = info_va.wrapping_add(4);

        // Control PC inside the prolog: only the operations that already ran are
        // undone (the code array is sorted by descending code offset).
        let fn_start = image_base.wrapping_add(fe.begin as u64);
        let limit = if first && control_pc >= fn_start && control_pc < fn_start.wrapping_add(prolog) {
            Some(prolog - (control_pc - fn_start))
        } else {
            None
        };

        let mut i = 0usize;
        while i < count {
            let Some(code) = rd_u16(codes_va.wrapping_add((i * 2) as u64)) else { break };
            // UNWIND_CODE: byte 0 = CodeOffset, byte 1 = UnwindOp:4 | OpInfo:4.
            let code_off = (code & 0xFF) as u64;
            let op = ((code >> 8) & 0xF) as u32;
            let info = ((code >> 12) & 0xF) as usize;
            i += 1;
            if let Some(rem) = limit {
                if code_off > rem {
                    break;
                }
            }
            match op {
                // UWOP_PUSH_NONVOL: the register was pushed; pop it back off.
                0 => {
                    let v = rd_u64(ctx.rsp()).unwrap_or(0);
                    ctx.set_reg(info, v);
                    ctx.set_rsp(ctx.rsp().wrapping_add(8));
                }
                // UWOP_ALLOC_LARGE: undo the stack allocation.
                1 => {
                    let size = if info == 0 {
                        let s = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64;
                        i += 1;
                        s.wrapping_mul(8)
                    } else {
                        let lo = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64;
                        let hi = rd_u16(codes_va.wrapping_add(((i + 1) * 2) as u64)).unwrap_or(0) as u64;
                        i += 2;
                        lo | (hi << 16)
                    };
                    ctx.set_rsp(ctx.rsp().wrapping_add(size));
                }
                // UWOP_ALLOC_SMALL.
                2 => {
                    ctx.set_rsp(ctx.rsp().wrapping_add((info as u64) * 8 + 8));
                }
                // UWOP_SET_FPREG: reconstruct RSP from the frame register.
                3 => {
                    let v = ctx.reg(frame_reg).wrapping_sub(frame_off.wrapping_mul(16));
                    ctx.set_rsp(v);
                }
                // UWOP_SAVE_NONVOL.
                4 => {
                    let off = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64 * 8;
                    i += 1;
                    let v = rd_u64(ctx.rsp().wrapping_add(off)).unwrap_or(0);
                    ctx.set_reg(info, v);
                }
                // UWOP_SAVE_NONVOL_FAR.
                5 => {
                    let lo = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64;
                    let hi = rd_u16(codes_va.wrapping_add(((i + 1) * 2) as u64)).unwrap_or(0) as u64;
                    i += 2;
                    let v = rd_u64(ctx.rsp().wrapping_add(lo | (hi << 16))).unwrap_or(0);
                    ctx.set_reg(info, v);
                }
                // UWOP_SAVE_XMM128.
                8 => {
                    let off = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64 * 16;
                    i += 1;
                    let mut x = [0u8; 16];
                    if api::rd_bytes(ctx.rsp().wrapping_add(off), &mut x) {
                        ctx.set_xmm(info, &x);
                    }
                }
                // UWOP_SAVE_XMM128_FAR.
                9 => {
                    let lo = rd_u16(codes_va.wrapping_add((i * 2) as u64)).unwrap_or(0) as u64;
                    let hi = rd_u16(codes_va.wrapping_add(((i + 1) * 2) as u64)).unwrap_or(0) as u64;
                    i += 2;
                    let mut x = [0u8; 16];
                    if api::rd_bytes(ctx.rsp().wrapping_add(lo | (hi << 16)), &mut x) {
                        ctx.set_xmm(info, &x);
                    }
                }
                // UWOP_PUSH_MACHFRAME: the frame holds a full machine frame.
                10 => {
                    let base = ctx.rsp().wrapping_add(if info == 1 { 8 } else { 0 });
                    let rip = rd_u64(base).unwrap_or(0);
                    let cs = rd_u16(base.wrapping_add(8)).unwrap_or(0);
                    let eflags = rd_u16(base.wrapping_add(16)).unwrap_or(0) as u32;
                    let rsp = rd_u64(base.wrapping_add(24)).unwrap_or(0);
                    let ss = rd_u16(base.wrapping_add(32)).unwrap_or(0);
                    ctx.set_rip(rip);
                    ctx.set16(CTX_SEG_CS, cs);
                    ctx.set32(CTX_EFLAGS, eflags);
                    ctx.set_rsp(rsp);
                    ctx.set16(CTX_SEG_SS, ss);
                    machframe = true;
                }
                // UWOP_EPILOG / UWOP_SPARE_CODE carry no context restore.
                _ => {}
            }
        }
        if machframe {
            break;
        }
        // UNW_FLAG_CHAININFO: the rest of the prolog lives in the chained entry.
        if flags & 0x4 != 0 {
            let chain_va = codes_va.wrapping_add(((count + 1) & !1) as u64 * 2);
            match read_fn_entry(chain_va) {
                Some(e) => {
                    fe = e;
                    first = false;
                    continue;
                }
                None => break,
            }
        }
        if flags & want & 0x3 != 0 {
            let h_va = codes_va.wrapping_add(((count + 1) & !1) as u64 * 2);
            if let Some(rva) = rd_u32(h_va) {
                handler = image_base.wrapping_add(rva as u64);
                handler_data = h_va.wrapping_add(4);
            }
        }
        break;
    }

    if !machframe {
        let ret = rd_u64(ctx.rsp()).unwrap_or(0);
        ctx.set_rip(ret);
        ctx.set_rsp(ctx.rsp().wrapping_add(8));
    }
    UnwindOut { handler, handler_data, establisher }
}

/// Leaf-frame step (`RtlVirtualUnwind` with a null function entry, or a frame
/// with no `RUNTIME_FUNCTION`): pop the return address.
pub fn virtual_unwind_leaf(ctx: &mut Ctx) {
    let ret = rd_u64(ctx.rsp()).unwrap_or(0);
    ctx.set_rip(ret);
    ctx.set_rsp(ctx.rsp().wrapping_add(8));
}
