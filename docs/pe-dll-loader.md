# PE32+ DLL loader

Rust OS loads Windows x64 (PE32+) shared libraries on demand through the
`kernel32` `LoadLibraryA`, `LoadLibraryW`, `LoadLibraryExA`, `GetProcAddress`
and `FreeLibrary` stubs. The loader lives in `src/win32/dll.rs` on top of
`src/pe.rs`.

## Search path

DLL images are read from the FAT32 boot volume (case-insensitive, 8.3 names):

1. the exact path when the caller passes one (`C:\dir\name.dll` and backslashes
   are normalized to `/dir/name.dll`),
2. `/system32/<name>.dll`,
3. `/bin/<name>.dll`.

A missing `.dll` suffix is appended. Images must carry the verified-boot
Ed25519 trailer (`src/verify.rs`), the same requirement as executables.
Known built-in names (`kernel32.dll`, `advapi32.dll`, `user32.dll`,
`gdi32.dll`) always return their static-stub pseudo handle and never touch the
disk, so existing executables that import or load those DLLs keep working.

## Loading

- **Base selection** (`pe::load_dll`): the DLL is mapped at its preferred
  `ImageBase` when that page-rounded `SizeOfImage` range is free in the calling
  task. Otherwise the loader scans 1 MiB-aligned slots from `0x1000_0000` for a
  free range and applies `.reloc` (`IMAGE_REL_BASED_DIR64`) fixups with the
  resulting delta. A relocated DLL without a `.reloc` directory fails with
  `ERROR_BAD_EXE_FORMAT`.
- **Sections**: mapped with exact `R/W/X` permissions (W^X enforced), zero-filled
  tails. Headers are not mapped.
- **Exports**: the export directory (data directory 0) is parsed into
  name/ordinal → RVA entries, including ordinal-only exports. Entries whose RVA
  falls inside the export directory range are treated as forwarder strings
  (`OTHER.Func` / `OTHER.#123`); forwarders are resolved lazily with a recursion
  depth limit of 8 and load their target DLL on demand.
- **Imports**: descriptors are collected in one pass, each slot is resolved
  against the static stub table first and then against other loaded DLLs
  (recursively loading dependencies), and the IAT is patched in a second pass so
  the scheduler lock is never held across a nested load. Cyclic imports work
  because the DLL is registered with its exports before its own imports are
  bound. `kernel32` stub pages are mapped into the address space if needed.
- **Registry**: a process-scoped DLL list (`pid`, name, path, base, mapped
  span, refcount, exports) with a 16 DLLs/process and 64 DLLs total cap.
  `LoadLibrary*` bumps the refcount of an already loaded name; `FreeLibrary`
  decrements it and unmaps the image pages (and drops the record) at zero.
  `GetModuleHandleA/W` can find loaded DLLs by name, and the static IAT binder
  (`win32::bind_imports_for`) can resolve slots from already loaded DLLs before
  reporting them unresolved.
- **Failure**: `LoadLibrary*` returns `NULL` with `ERROR_MOD_NOT_FOUND` (126),
  `ERROR_BAD_EXE_FORMAT` (193), `ERROR_PROC_NOT_FOUND` (127) or
  `ERROR_NOT_ENOUGH_MEMORY` (8) for over-capacity; `GetProcAddress` returns
  `NULL` with `ERROR_PROC_NOT_FOUND`; `FreeLibrary` returns 0 with
  `ERROR_INVALID_HANDLE` for unknown handles.

## Limits

- PE32+ (x86_64) only; no 32-bit images, no TLS callbacks, no resource/image
  directories, and `DllMain` is not invoked.
- `LoadLibraryExA` ignores flags (no `LOAD_LIBRARY_AS_DATAFILE` mapping).
- Forwarders rely on the target DLL being reachable via the search path.
- DLLs are loaded per task; there is no sharing of mapped pages across
  processes and no loader-level locking between concurrent tasks (the DLL
  table is a kernel spinlock, but two tasks each map their own copy).
