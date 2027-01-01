//! User program loading from the boot FAT32 volume and process creation helpers.
//!
//! The kernel keeps a clone of the mounted boot `Fat32Volume` here. `spawn` and
//! `exec` read the ELF image from that volume, build a fresh address space with the
//! ELF loader, map a user stack and place the argument strings/pointer array on it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::elf;
use crate::fat32::Fat32Volume;
use crate::interrupts::InterruptFrame;
use crate::memory;
use crate::pe;
use crate::task::{self, IrqLock, UserImage};

static BOOT_VOLUME: IrqLock<Option<Fat32Volume>> = IrqLock::new(None);

/// Registers the FAT32 volume programs are loaded from (cloned from the mounted disk).
pub fn set_boot_volume(volume: Fat32Volume) {
    BOOT_VOLUME.with(|v| {
        *v = Some(volume);
    });
}

pub fn has_boot_volume() -> bool {
    BOOT_VOLUME.with(|v| v.is_some())
}

/// Reads a file from the boot volume.
pub fn read_file(path: &str) -> Result<Vec<u8>, &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.read_file(path),
        None => Err("no-boot-volume"),
    })
}

/// Writes (creates or replaces) a file on the boot FAT32 volume.
pub fn write_file(path: &str, data: &[u8]) -> Result<(), &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.write_file(path, data),
        None => Err("no-boot-volume"),
    })
}

/// Deletes a file from the boot FAT32 volume.
pub fn delete_file(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.delete_file(path),
        None => Err("no-boot-volume"),
    })
}

/// Creates a directory on the boot volume (parent must exist).
pub fn mkdir(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.create_dir(path),
        None => Err("no-boot-volume"),
    })
}

/// Removes an empty directory from the boot volume.
pub fn rmdir(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.remove_dir(path),
        None => Err("no-boot-volume"),
    })
}

/// Renames or moves a file/directory on the boot volume.
pub fn rename(from: &str, to: &str) -> Result<(), &'static str> {
    let ok = |p: &str| p.starts_with('/') && p.len() <= 255 && !p.contains('\0');
    if !ok(from) || !ok(to) {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.rename_path(from, to),
        None => Err("no-boot-volume"),
    })
}

/// Returns metadata for one file or directory on the boot volume.
pub fn metadata(path: &str) -> Result<crate::fat32::FatEntry, &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.entry_info(path),
        None => Err("no-boot-volume"),
    })
}

/// Lists a directory of the boot volume as raw FAT entries.
pub fn list_dir(path: &str) -> Result<Vec<crate::fat32::FatEntry>, &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.list_dir(path),
        None => Err("no-boot-volume"),
    })
}

/// Describes a path as `dir <name>` or `file <size> <name>` (ring-3 `stat`).
pub fn item_text(path: &str) -> Result<String, &'static str> {
    let e = metadata(path)?;
    if e.is_dir {
        Ok(format!("dir {}", e.name))
    } else {
        Ok(format!("file {} {}", e.size, e.name))
    }
}

/// Lists a directory of the boot volume as newline-separated entries (directories get
/// a trailing `/`).
pub fn list_dir_text(path: &str) -> Result<String, &'static str> {
    if !path.starts_with('/') || path.len() > 255 || path.contains('\0') {
        return Err("bad-path");
    }
    let entries = BOOT_VOLUME.with(|v| match v {
        Some(vol) => vol.list_dir(path),
        None => Err("no-boot-volume"),
    })?;
    let mut out = String::new();
    for e in entries {
        out.push_str(&e.name);
        if e.is_dir {
            out.push('/');
        }
        out.push('\n');
    }
    Ok(out)
}

/// Copies bytes into a fresh user address space through the HHDM.
fn write_to_space(space: &crate::vmm::AddressSpace, virt: u64, data: &[u8]) -> bool {
    let hhdm = memory::hhdm_offset();
    let Some(end) = virt.checked_add(data.len() as u64) else {
        return false;
    };
    if end > crate::vmm::USER_LIMIT {
        return false;
    }
    let mut done = 0usize;
    let mut addr = virt;
    while done < data.len() {
        let Some(tr) = space.translate(addr) else {
            return false;
        };
        if !tr.is_user() || !tr.is_writable() {
            return false;
        }
        let page_off = (addr & (crate::vmm::PAGE - 1)) as usize;
        let chunk = (crate::vmm::PAGE as usize - page_off).min(data.len() - done);
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(done),
                (hhdm + tr.phys) as *mut u8,
                chunk,
            );
        }
        done += chunk;
        addr += chunk as u64;
    }
    true
}

/// Places argv strings and the NULL-terminated pointer array at the top of the user
/// stack. Returns `(rsp, argv_ptr, argc)`.
fn setup_args(space: &crate::vmm::AddressSpace, argv: &[&str], stack_top: u64) -> Result<(u64, u64, u64), &'static str> {
    if argv.len() > task::MAX_ARGS {
        return Err("too-many-args");
    }
    let mut total = 0usize;
    for a in argv {
        if a.len() > task::MAX_ARG_LEN {
            return Err("arg-too-long");
        }
        total += a.len() + 1;
    }
    if total > 4096 {
        return Err("args-too-long");
    }

    let mut cursor = stack_top;
    let mut ptrs = [0u64; task::MAX_ARGS];
    for (i, a) in argv.iter().enumerate().rev() {
        let bytes = a.as_bytes();
        let size = (bytes.len() + 1) as u64;
        cursor -= size;
        if !write_to_space(space, cursor, bytes) || !write_to_space(space, cursor + bytes.len() as u64, &[0]) {
            return Err("stack-write-failed");
        }
        ptrs[i] = cursor;
    }

    // argv array: argc pointers followed by a NULL terminator.
    let table_bytes = ((argv.len() + 1) * 8) as u64;
    cursor = (cursor - table_bytes) & !0xF;
    let argv_ptr = cursor;
    let mut table = [0u8; (task::MAX_ARGS + 1) * 8];
    for (i, p) in ptrs[..argv.len()].iter().enumerate() {
        table[i * 8..i * 8 + 8].copy_from_slice(&p.to_le_bytes());
    }
    if !write_to_space(space, argv_ptr, &table[..table_bytes as usize]) {
        return Err("stack-write-failed");
    }
    let rsp = cursor & !0xF;
    Ok((rsp, argv_ptr, argv.len() as u64))
}

/// Joins the program path and arguments into a Windows-style command line.
fn build_cmdline(path: &str, argv: &[&str]) -> String {
    let mut out = String::new();
    if argv.is_empty() {
        out.push_str(path);
        return out;
    }
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if i == 0 {
            out.push_str(path);
        } else {
            out.push_str(a);
        }
    }
    out
}

/// Loads `image` (ELF64 or PE32+) into a fresh address space, maps its user stack and writes argv.
fn prepare(image: &[u8], argv: &[&str], path: &str) -> Result<UserImage, &'static str> {
    let Some(space) = crate::vmm::AddressSpace::new() else {
        return Err("out-of-memory");
    };
    let (entry, pe_base, pe_tls) = if pe::is_pe(image) {
        match pe::load(image, &space) {
            Ok(info) => {
                if let Err(e) = crate::win32::bind_imports(
                    &space,
                    info.image_base,
                    info.import_rva,
                    info.import_size,
                ) {
                    task::cleanup_space(space);
                    return Err(e);
                }
                (info.entry, Some(info.image_base), Some((info.tls_rva, info.tls_size)))
            }
            Err(e) => {
                task::cleanup_space(space);
                return Err(e.as_str());
            }
        }
    } else {
        match elf::load(image, &space) {
            Ok(info) => (info.entry, None, None),
            Err(e) => {
                task::cleanup_space(space);
                return Err(e.as_str());
            }
        }
    };
    let (stack_bottom, stack_top) = task::random_stack_bounds();
    if task::map_user_stack(&space, stack_bottom, stack_top).is_err() {
        task::cleanup_space(space);
        return Err("stack-map-failed");
    }
    let teb_addr = if let Some(image_base) = pe_base {
        let addr = match crate::win_abi::setup_teb_peb(
            &space,
            image_base,
            0,
            stack_bottom,
            stack_top,
        ) {
            Ok(addr) => addr,
            Err(e) => {
                task::cleanup_space(space);
                return Err(e);
            }
        };
        match crate::win_abi::write_peb_strings(
            &space,
            &build_cmdline(path, argv),
            path,
        ) {
            Ok(()) => {
                if let Some((tls_rva, tls_size)) = pe_tls {
                    crate::win_abi::setup_pe_tls(&space, image_base, tls_rva, tls_size);
                }
                addr
            }
            Err(e) => {
                task::cleanup_space(space);
                return Err(e);
            }
        }
    } else {
        0
    };
    let (user_rsp, argv_ptr, argc) = match setup_args(&space, argv, stack_top) {
        Ok(v) => v,
        Err(e) => {
            task::cleanup_space(space);
            return Err(e);
        }
    };
    // PE entry points follow the Windows x64 ABI: a function is entered with
    // rsp % 16 == 8 (as if a return address had been pushed). MSVC relies on
    // this for its aligned SSE stack slots (`movaps`).
    let user_rsp = if pe_base.is_some() { user_rsp.wrapping_sub(8) } else { user_rsp };
    Ok(UserImage {
        space,
        entry,
        user_rsp,
        argc,
        argv: argv_ptr,
        teb_addr,
        stack_top,
    })
}

/// Spawns `path` from the boot FAT32 volume as a child of `parent`. Returns the new
/// task id, or a short error string.
pub fn spawn_path(path: &str, argv: &[&str], parent: Option<u32>) -> Result<u32, &'static str> {
    spawn_path_named("program", path, argv, parent)
}

/// Like `spawn_path`, but records `name` for the new task (used by the smoke test so
/// the root shell's summary can be told apart from its children).
fn is_supported_exec(image: &[u8]) -> bool {
    (image.len() >= 64 && &image[0..4] == b"\x7fELF") || pe::is_pe(image)
}

pub fn spawn_path_named(
    name: &'static str,
    path: &str,
    argv: &[&str],
    parent: Option<u32>,
) -> Result<u32, &'static str> {
    spawn_path_caps(name, path, argv, parent, crate::sandbox::CAP_ALL)
}

/// Like [`spawn_path_named`], but the child's capability mask is `requested`
/// intersected with the parent's mask (see `task::spawn_image_caps`).
pub fn spawn_path_caps(
    name: &'static str,
    path: &str,
    argv: &[&str],
    parent: Option<u32>,
    requested: u32,
) -> Result<u32, &'static str> {
    let image = read_file(path)?;
    verify_signature(&image)?;
    if !is_supported_exec(&image) {
        return Err("not-elf-or-pe");
    }
    let prepared = prepare(&image, argv, path)?;
    task::spawn_image_caps(name, prepared, parent, requested)
}

/// Verified boot: every spawned/exec'd userland image must carry a valid
/// Ed25519 trailer from the baked kernel key (`docs/verified-boot.md`).
fn verify_signature(image: &[u8]) -> Result<(), &'static str> {
    crate::verify::verify_image(image).map_err(|e| e.as_str())
}

/// Replaces the current task with `path` from the boot FAT32 volume (`exec` syscall).
/// On error the calling task is left untouched.
pub fn exec_path(path: &str, argv: &[&str], frame: &mut InterruptFrame) -> Result<*mut InterruptFrame, &'static str> {
    exec_path_caps(path, argv, frame, None)
}

/// Like [`exec_path`]; `requested` (when given) can only drop capability bits.
pub fn exec_path_caps(
    path: &str,
    argv: &[&str],
    frame: &mut InterruptFrame,
    requested: Option<u32>,
) -> Result<*mut InterruptFrame, &'static str> {
    let image = read_file(path)?;
    verify_signature(&image)?;
    if !is_supported_exec(&image) {
        return Err("not-elf-or-pe");
    }
    let prepared = prepare(&image, argv, path)?;
    Ok(task::exec_current_caps(prepared, frame, requested))
}

/// Convenience for tests/diagnostics: uses `format!` to keep the import alive in builds
/// where only `spawn_path` is referenced.
#[allow(dead_code)]
pub fn describe_boot_volume() -> String {
    if has_boot_volume() {
        format!("boot-volume:ready")
    } else {
        format!("boot-volume:missing")
    }
}
