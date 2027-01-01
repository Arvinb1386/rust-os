# Changelog

All notable changes to **Rust OS** follow Semantic Versioning (`MAJOR.MINOR.PATCH`).
The version in `Cargo.toml` is the single source of truth for both the kernel and the ISO filename (`build/rust-os-vX.Y.Z.iso`).

## [0.43.0] - 2027-01-01
### Added
- **Win32 file APIs, handle table and FAT32 directories (`src/win32/fs.rs`, `src/fat32.rs`, `src/task/fd.rs`, `src/task/mod.rs`, `src/syscall.rs`, `src/program.rs`, `src/win32/mod.rs`, `src/win32/stubs.rs`, `src/selftest/win32.rs`, `userland/src/lib.rs`, `scripts/make_file_exe.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - kernel32 `CreateFileA/W`, `ReadFile`, `WriteFile`, `SetFilePointer`, `GetFileSize`, `SetEndOfFile`, `DeleteFile`, `CreateDirectoryA/W`, `RemoveDirectoryA/W`, `MoveFileA/W`, `GetFileAttributesA/W`, `FindFirstFileA/W`/`FindNextFileA/W`/`FindClose`, `GetCurrentDirectoryA/W`/`SetCurrentDirectoryA/W` over a per-task 16-slot Win32 handle table.
  - FAT32 volume gains `mkdir`, `rmdir`, `rename` and timestamped metadata; `fd` seek plus syscalls 57..61 (`lseek`, `mkdir`, `rmdir`, `rename`, `stat`) with userland wrappers.
  - `scripts/make_file_exe.py` builds `/bin/pefile.exe`; verified by `SMOKE: win32_fs`.
- **Win32 GUI: user32/gdi32 controls, message loop and PE GUI executables (`src/win32/gui.rs`, `src/window.rs`, `src/win32/mod.rs`, `src/win32/stubs.rs`, `src/task/mod.rs`, `src/syscall.rs`, `src/selftest/win32.rs`, `scripts/make_gui_exe.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - user32 registers window classes, creates top-level windows on the kernel window manager, runs `GetMessage`/`PeekMessage`/`TranslateMessage`/`DispatchMessage`/`SendMessage`/`PostQuitMessage`, paints with `BeginPaint`/`EndPaint`/`GetClientRect`/`SetWindowTextA`/`GetSystemMetrics`; gdi32 provides DCs, brushes, `FillRect`, `TextOut`, `DrawText` and `BitBlt`.
  - Kernel `WinEvent`s are mapped to `WM_*` messages; `/bin/pegui.exe` (`scripts/make_gui_exe.py`) is checked by `SMOKE: win32_gui`.
- **Real PE32+ DLL loader (`src/win32/dll.rs`, `src/pe.rs`, `src/win32/mod.rs`, `src/win32/api.rs`, `src/win32/stubs.rs`, `src/task/mod.rs`, `src/selftest/win32.rs`, `scripts/make_dll_exe.py`, `docs/pe-dll-loader.md`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - `LoadLibraryA/W/ExA`, `GetProcAddress` (names and ordinals), `FreeLibrary`, `GetModuleHandle`; per-task DLL list with refcounts, `/system32` then `/bin` search path, signature check, preferred-base or `.reloc` mapping, export directories, forwarders, recursive import binding and unmap on last release.
  - `hello.dll` + `dlltest.exe` from `scripts/make_dll_exe.py`; verified by `SMOKE: win32_dll`; `docs/pe-dll-loader.md` documents the loader.
- **Win32 threads, TLS/FLS and sync primitives (`src/task/mod.rs`, `src/task/win_sync.rs`, `src/win32/thread.rs`, `src/win32/seh.rs`, `src/win32/stubs.rs`, `src/win32/api.rs`, `src/win32/fs.rs`, `src/win_abi.rs`, `src/program.rs`, `src/pe.rs`, `src/syscall.rs`, `src/selftest/win32.rs`, `scripts/make_thread_exe.py`):**
  - Address spaces are shared through `Arc`, so Win32 threads run in their process with per-thread kernel/user stacks and two-page TEBs with their own GS base; process leader exit or fault tears down its threads.
  - `CreateThread` (`CREATE_SUSPENDED`, stack size, parameter), `ResumeThread`, `SuspendThread`, `ExitThread`, `TerminateThread`, `GetExitCodeThread`, `WaitForSingleObject`, `WaitForMultipleObjects`, `SwitchToThread`, `GetThreadContext`, `CloseHandle` on thread handles.
  - Blocking `CRITICAL_SECTION` (incl. `TryEnter`/`InitializeCriticalSectionEx`), condition variables, events, atomic `Interlocked*`, `Tls*`/`Fls*` slots in the TEB with PEB bitmaps and PE TLS directory support, plus non-unwinding SEH import shims (`RtlCaptureContext`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `RtlAddFunctionTable`, `RtlUnwindEx`, `RtlPcToFileHeader`, `AddVectoredExceptionHandler`).
  - `/bin/pethreads.exe` (`scripts/make_thread_exe.py`); verified by `SMOKE: win32_threads`.
- **msvcrt.dll C runtime (`src/win32/crt.rs`, `src/win32/dll.rs`, `src/win32/api.rs`, `src/win32/stubs.rs`, `src/win32/fs.rs`, `src/task/mod.rs`, `src/selftest/win32.rs`, `scripts/make_crt_exe.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - 100+ msvcrt stubs: `printf`/`sprintf`/`snprintf`/`vsnprintf` with format flags, stdio files and console over Win32 handles, `malloc`/`calloc`/`realloc`/`free`, string and memory functions, `atoi`/`strtol`/`_itoa`, `qsort`/`bsearch` through a callback trampoline, `rand`, ctype, `exit`, `getenv` and time helpers.
  - msvcrt is registered as a built-in DLL; `/bin/pecrt.exe` and `SMOKE: win32_crt`.
- **ws2_32.dll WinSock 2 (`src/win32/winsock.rs`, `src/net.rs`, `src/syscall.rs`, `src/task/mod.rs`, `src/win32/dll.rs`, `src/win32/fs.rs`, `src/win32/api.rs`, `src/win32/stubs.rs`, `src/selftest/win32.rs`, `src/selftest/fuzz.rs`, `userland/src/bin/sysfuzz.rs`, `scripts/make_winsock_exe.py`):**
  - `WSAStartup`/`WSACleanup`, error state, `socket`/`bind`/`connect`/`listen`/`accept`/`closesocket`/`send`/`recv`/`sendto`/`recvfrom`/`shutdown`, `setsockopt`/`getsockopt` (`SO_REUSEADDR`, `SO_RCVTIMEO`, `TCP_NODELAY`), `ioctlsocket(FIONBIO)`, `select`, byte order helpers, `inet_addr`/`inet_ntoa`/`InetPtonA`/`InetNtopA`, `gethostbyname`/`getaddrinfo` (numeric IPv4 + kernel DNS); `SOCKET` handles wrap the socket syscall fds and enforce `CAP_NET`.
  - `/bin/pehttp.exe` fetches `/net.txt` from the smoke server; verified by `SMOKE: win32_winsock`. The syscall fuzz tables now list every `SYS_*` constant, removing the seed-dependent unknown-syscall flake.
- **COM/OLE and shell shims (`src/win32/com.rs`, `src/win32/api.rs`, `src/win32/dll.rs`, `src/win32/stubs.rs`, `src/win32/mod.rs`, `src/selftest/win32.rs`, `scripts/make_com_exe.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - `ole32.dll`: `CoInitializeEx`/`CoUninitialize`, `CoCreateInstance` with a built-in class object (IMalloc vtable, `REGDB_E_CLASSNOTREG`/`E_NOINTERFACE`), task memory, `CoGetMalloc`, GUID/CLSID string conversion, `CoFileTimeNow`.
  - `oleaut32.dll`: real BSTRs and Variant deep copy; `comctl32.dll`: `InitCommonControlsEx`; `shell32.dll`: `ShellExecuteA/W/Ex`, known-folder paths, `CommandLineToArgvW` from the PEB command line, `IsUserAnAdmin`, `SHFileOperationA/W`; plus `LocalFree`.
  - All four DLLs are registered as built-in stub modules; `/bin/pecom.exe` and `SMOKE: win32_com`.
- **bcrypt/crypt32/winhttp and ring-3 TLS (`src/win32/crypto.rs`, `src/win32/winhttp.rs`, `src/win32/rustos_root.der`, `src/tls.rs`, `src/task/mod.rs`, `src/win32/dll.rs`, `src/win32/api.rs`, `src/win32/stubs.rs`, `src/selftest/win32.rs`, `src/selftest/mod.rs`, `scripts/make_crypto_exe.py`, `scripts/smoke_test.py`, `Cargo.toml`, `Cargo.lock`):**
  - `bcrypt.dll`/`bcryptprimitives.dll`: SHA-256/SHA-1/MD5, HMAC, AES-128/192/256 CBC with PKCS#7, `BCryptGenRandom`, incremental hashes and property get/set.
  - `crypt32.dll`: base64/hex conversion, certificate stores backed by a built-in Rust OS Root Authority DER, `CryptProtectData`/`CryptUnprotectData` (ChaCha20-Poly1305 with a registry key).
  - `winhttp.dll` over the ring-3 sockets with HTTPS through the new bidirectional `crate::tls::TlsChannel` (rustls/webpki); kernel stacks grow to 64 KiB for the TLS path, and the `--crypto-url` smoke option exercises HTTPS manually. `/bin/pecrypto.exe` and `SMOKE: win32_crypto`.
- **Win32 child controls, menus, dialogs and Unicode W surface (`src/win32/gui.rs`, `src/win32/api.rs`, `src/win32/stubs.rs`, `src/selftest/win32.rs`, `scripts/make_ui_exe.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - STATIC/BUTTON/EDIT/LISTBOX child controls (`CreateWindowExA/W` with `WS_CHILD`) painted by the kernel, with mouse hit-testing, keyboard focus, `WM_CHAR` editing, `WM_COMMAND` notifications and `BM_*`/`EM_*`/`LB_*` messages.
  - Menus (`CreateMenu`, `AppendMenuA/W`, `SetMenu`, `TrackPopupMenu`, `EnableMenuItem`, `CheckMenuItem`, `GetSubMenu`, item counts) with a drawn menu bar and drop-down, and dialogs from in-memory `RT_DIALOG` templates (`DialogBoxParamA/W`, `EndDialog`, `GetDlgItem`, `SetDlgItemTextA/W`, `CheckDlgButton`) plus `MessageBoxA/W` with real buttons.
  - Unicode W variants for classes, window text, drawing, `MessageBox`, menus, message dispatch and `lstrlenW`/`lstrcpyW`/`lstrcmpW`/`lstrcatW`.
  - `/bin/peuictl.exe` driven by synthetic mouse/keyboard events; `SMOKE: win32_uictl`.
- **Real x64 SEH unwinding (`src/win32/unwind.rs`, `src/win32/seh.rs`, `src/win32/mod.rs`, `src/win32/stubs.rs`, `src/win32/api.rs`, `src/win32/registry.rs`, `src/pe.rs`, `src/task/mod.rs`, `src/selftest/win32.rs`, `scripts/make_seh_exe.py`, `scripts/smoke_test.py`, `Makefile`, `src/installer.rs`):**
  - `RUNTIME_FUNCTION` lookup, `UNWIND_INFO` decoding and `RtlVirtualUnwind`; `RaiseException` and CPU faults are dispatched to frame handlers, vectored handlers and `__C_specific_handler` scope tables with `RtlUnwindEx`; PE headers stay mapped at the image base so `.pdata` is readable.
  - `/bin/peseh.exe` (`scripts/make_seh_exe.py`); verified by `SMOKE: win32_seh`.
- **Notepad++ compatibility push (`src/win32/extras.rs`, `src/win32/gui.rs`, `src/win32/fs.rs`, `src/win32/stubs.rs`, `src/win32/dll.rs`, `src/win32/thread.rs`, `src/win_abi.rs`, `src/cpu.rs`, `src/window.rs`, `src/program.rs`, `src/main.rs`, `src/selftest/win32.rs`, `scripts/pe_imports.py`, `scripts/fetch_notepadpp.py`, `docs/notepadpp.md`, `docs/notepadpp-imports.md`):**
  - 471 additional DLL APIs across the Win32 surface plus 11 new built-in DLLs (`comdlg32`, `shlwapi`, `uxtheme`, `version`, `dwmapi`, `imm32`, `dbghelp`, `msimg32`, `sensapi`, `wininet`, `wintrust`) so all 633 imports of Notepad++ 8.9.9.1 x64 portable resolve.
  - Custom `WS_CHILD` classes, ABI fixes (`CR4.OSFXSR`/`OSXMMEXCPT`, PE entry stack alignment, TLS zero-fill, PEB module and command-line paths, thread argument slots, 256-entry scope tables), config load; `docs/notepadpp.md` and `scripts/pe_imports.py` document the compatibility work.
- **Scintilla control and modern common controls (`src/win32/sci.rs`, `src/win32/gui.rs`, `src/win32/seh.rs`, `src/win32/stubs.rs`, `src/win32/extras/{user32,misc}.rs`, `src/window.rs`, `src/selftest/win32.rs`, `scripts/screenshot_notepadpp.py`, `scripts/desktop_notepadpp.py`, `docs/notepadpp.md`):**
  - Kernel-side `Scintilla` child control with document, caret, an `SCI_*` subset, direct-call stubs, compositor painting and `WM_CHAR` typing; `WKind::Blank` paint kinds for tab/tooltip/toolbar/rebar/status/list common controls, `LoadIconWithScaleDown` icons and modeless `CreateDialogParamW`.
  - `CreateWindowEx` sends `WM_NCCREATE`/`WM_CREATE` synchronously, fixing the null `_pEditView` access violation; the `SMOKE: notepadpp` check now requires the Notepad++ window to stay up for 3 seconds, with screenshot scripts `scripts/screenshot_notepadpp.py` and `scripts/desktop_notepadpp.py`.
### Changed
- **Fast local loop (`Cargo.toml`, `userland/Cargo.toml`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `src/selftest/mod.rs`, `README.md`, `README.fa.md`):**
  - New `release-fast` profile (thin LTO, 16 codegen units) used by `build_iso.py --fast`; the `release` profile is unchanged.
  - `smoke_test.py` enables WHPX on Windows with automatic TCG fallback (`--accel`), runs UEFI and BIOS in parallel (`--mode both`) with per-mode logs, and adds `--fast`/`--quick` (`smoke_quick=1` skips the fuzz and JS checks); measured timings are in the README "Fast local loop" sections.
- **Refactor: `net`, `win32 extras` and `selftest` split into submodules (`src/net/{mod,http,ping,dhcp}.rs`, `src/win32/extras/{mod,user32,gdi32,shlwapi,kernel32,misc}.rs`, `src/selftest/{mod,userland}.rs`):**
  - Pure moves with `pub use` re-exports and no behaviour change.

## [0.42.0] - 2026-12-31
### Added
- **Memory hardening (`src/cpu.rs`, `src/elf.rs`, `src/memory.rs`, `src/vmm.rs`, `src/pe.rs`, `src/program.rs`, `src/task/mmap.rs`, `src/task/mod.rs`, `src/selftest/mod.rs`, `scripts/make_pe_exe.py`, `scripts/make_reg_exe.py`):**
  - ASLR for the user stack, `mmap` base and PIE load bias; the kernel heap base and PMM start are randomized at boot. Verified by `SMOKE: aslr`.
  - W^X enforcement in the ELF loader, PE loader, VMM and `mmap`: write+exec segments and mappings are rejected (`ElfError::WriteExecSegment`), verified by `SMOKE: wx`.
  - SMEP and SMAP enabled in `CR4` when supported by CPUID, verified by `SMOKE: cpu`.
- **Verified boot (`src/verify.rs`, `src/main.rs`, `src/program.rs`, `src/selftest/signing.rs`, `scripts/sign_binary.py`, `scripts/build_iso.py`, `scripts/smoke_test.py`, `keys/dev.ed25519`, `keys/dev.ed25519.pub`, `docs/verified-boot.md`, `Makefile`, `Cargo.toml`):**
  - Ed25519 (ed25519-dalek) signatures for the kernel image and userland/PE binaries; boot verifies the kernel and loads only signed binaries, verified by `SMOKE: signing`.
  - `scripts/sign_binary.py` signs the kernel, userland ELFs and PE test binaries; `docs/verified-boot.md` documents key management, signature format and the verification flow.
- **Per-task sandbox (`src/sandbox.rs`, `src/task/mod.rs`, `src/program.rs`, `src/syscall.rs`, `src/selftest/mod.rs`, `userland/src/lib.rs`, `userland/src/bin/sandbox.rs`):**
  - A per-task 10-bit capability mask filters syscalls; new syscalls `spawn_caps`, `exec_caps`, `caps_get`, `caps_drop` and `tasks`.
  - `/bin/sandbox` spawns a child under a capability set (`-c fs-read,fs-write,...`) and reports allowed/denied operations, capability drops and the audit counter; verified by `SMOKE: sandbox`.
- **Disk encryption (`src/disk_crypto.rs`, `src/syscall.rs`, `src/selftest/vault.rs`, `src/sandbox.rs`, `src/main.rs`, `userland/src/lib.rs`, `userland/src/bin/vault.rs`, `Cargo.toml`):**
  - ChaCha20-Poly1305 AEAD with PBKDF2 key derivation for an encrypted `/vault.dat` on the boot volume; syscalls 44..50 (`vault_create`, `vault_unlock`, `vault_read`, `vault_write`, `vault_list`, `vault_lock`, `vault_delete`) and the `/bin/vault` tool, gated by `CAP_VAULT`.
  - `SMOKE: vault` verifies create/unlock/read/write, tamper rejection and the capability check.
- **Syscall fuzzing (`src/selftest/fuzz.rs`, `userland/src/bin/sysfuzz.rs`, `src/rng.rs`, `src/task/mmap.rs`, `scripts/smoke_test.py`, `.github/workflows/ci.yml`):**
  - Deterministic PCG32 generator and a kernel-side fuzz self-test that drives the syscall dispatcher over random syscall numbers and boundary arguments, asserting capability denials, `ENOSYS` for unknown numbers, sane return codes and no frame leaks; prints `SMOKE: fuzz PASS iterations=N seed=...`.
  - Ring-3 `/bin/sysfuzz [seed] [iterations]` tool for raw syscall fuzzing from a child task, wired into the Setup ISO, installer payload and smoke disk.
  - `scripts/smoke_test.py --fuzz-seed` passes a fresh random seed via `smoke_seed=` on every run; CI picks a new seed per push.
- **Ring-3 window/surface API (`src/window.rs`, `src/gui/mod.rs`, `src/syscall.rs`, `src/task/mmap.rs`, `src/task/mod.rs`, `src/ui/canvas.rs`, `src/selftest/gui_app.rs`, `userland/src/lib.rs`, `userland/src/bin/guihello.rs`):**
  - Syscalls 51..56 (`win_create`, `win_surface`, `win_present`, `win_close`, `win_title`, `win_poll`) let a ring-3 task own a surface-backed window, gated by `CAP_GUI`; the compositor draws task windows with focus, dragging and z-order.
  - Window resize and maximize/restore delivered via `EV_RESIZE`, double-buffered present, `/bin/guihello` demo app and new "Ring-3 GUI Apps" sections in `README.md` and `README.fa.md`; verified by `SMOKE: gui_app`.
### Security
- `munmap` rejects ranges larger than 1024 pages (matching `mmap`), fixing a ring-3 hang/DoS found by the syscall fuzzer.
- Added `SECURITY.md`, `docs/security-process.md` and `.github/ISSUE_TEMPLATE/security-fix.md` for private vulnerability reporting, triage, fix, backport and disclosure.

## [0.41.0] - 2026-12-31
### Added
- **smoltcp TCP/IP stack and ring-3 socket API (`src/net.rs`, `src/syscall.rs`, `src/task/fd.rs`, `src/task/mod.rs`, `Cargo.toml`, `userland/src/lib.rs`, `userland/src/bin/wget.rs`, `scripts/update_server.py`):**
  - The hand-written Ethernet/ARP/IPv4/ICMP/UDP/TCP/DHCP/DNS stack is replaced by smoltcp 0.14 (`no_std` + `alloc`) behind a `phy::Device` over `src/nic.rs`; PIT ticks drive its clock and the interface is polled from the GUI and job/syscall paths.
  - DHCP lease, ICMP ping, DNS resolution and TCP/HTTP now run on smoltcp sockets; new socket syscalls 23..32 (`socket`, `bind`, `connect`, `listen`, `accept`, `send`, `recv`, `sendto`, `recvfrom`, `shutdown`) with per-task socket fds, plus userland wrappers and the `/bin/wget` tool.
  - Ring-3 `SMOKE: socket` check fetches `/net.txt` from the local test server.
- **Power management (`src/power.rs`, `src/acpi_info.rs`, `src/sysinfo.rs`, `src/io.rs`, `src/gui/mod.rs`):**
  - Reads the ACPI FADT (PM1a/PM1b control and event blocks, reset register) and DSDT `\_S5` package: S5 soft-off, FADT reset-register reboot with 8042/PCI/triple-fault fallbacks.
  - Idle runs `HLT` (or `PAUSE` with IRQs off); the fixed-feature power button is armed at boot and triggers a controlled S5 shutdown. Power states S0..S5 show in the System app.
  - `SMOKE: power` self-test verifies the FADT-derived S5 wiring.
- **Intel AC'97 audio driver (`src/ac97.rs`, `src/audio.rs`, `src/driver.rs`, `src/syscall.rs`, `userland/src/bin/beep.rs`, `scripts/smoke_test.py`):**
  - Probes PCI 0401 (Intel 8086:2415), maps NAM/NABM BARs, resets the codec, unmutes the Master/PCM mixer, enables 48 kHz 16-bit stereo VRA and runs the PCM Out channel with a page-backed Buffer Descriptor List.
  - Syscalls 33 `audio_tone` / 34 `audio_pcm`, userland `play_tone` / `play_pcm`, and the `/bin/beep [freq] [ms]` tool; the smoke run adds `-device AC97`.
  - `SMOKE: audio` verifies codec readiness and completed playback.
- **xHCI host controller driver with USB HID boot keyboard (`src/xhci.rs`, `src/keyboard.rs`, `src/main.rs`, `scripts/smoke_test.py`):**
  - `SMOKE: xhci` self-test covers controller bring-up and HID boot keyboard input.
- **Win32 API expansion (`src/win32/api.rs`, `src/win32/stubs.rs`, `src/win_abi.rs`, `src/program.rs`, `src/task/mmap.rs`, `src/syscall.rs`, `scripts/make_pe_exe.py`):**
  - 50 kernel32 stubs dispatched through the `SYS_WIN32` syscall range (`0x1000 + id`): stdio/console, process, heap, virtual memory, time, strings/errors, system info and module queries.
  - `scripts/make_pe_exe.py` emits a real PE32+ console program importing 16 kernel32 functions, shipped as `/bin/pehello.exe`; `SMOKE: exe` checks its console output, exit code 42 and task reaping.
- **Windows-style registry (`src/registry.rs`, `src/win32/registry.rs`, `src/win32/api.rs`, `src/syscall.rs`, `userland/src/bin/reg.rs`, `scripts/make_reg_exe.py`, `src/selftest/registry.rs`):**
  - In-memory registry tree with HKLM/HKCU/HKCR hives, `REG_SZ`/`REG_DWORD`/`REG_BINARY` values, seeded defaults, text export/import and persistence to `/registry.dat` on the boot FAT32 volume.
  - 19 advapi32 `Reg*` stubs (A/W open/create/query/set/delete/enum/close/query-info) on a second stub page returning Win32 `ERROR_*` codes; syscalls 35..38 `reg_get`/`reg_set`/`reg_list`/`reg_delete`; the `/bin/reg` tool and a `regtest.exe` PE32+ program.
  - `SMOKE: registry` checks tree operations, export/import, a disk round-trip, the Win32 PE round-trip and `/bin/reg`.

## [0.40.0] - 2026-12-31
### Added
- **Userland system library and new tools (`userland/src/lib.rs`, `userland/src/bin/{rm,cp,touch,sh}.rs`, `userland/Cargo.toml`, `src/installer.rs`):**
  - `userland/src/lib.rs` grows a system library (syscall wrappers, mmap-backed allocator heap, file and directory helpers) shared by every userland binary.
  - New `/bin/rm`, `/bin/cp` and `/bin/touch` tools, bundled in the Setup ISO and installed onto the FAT32 volume.
  - `sh` supports single/double quoting, `>` / `>>` redirection and `<` input redirection.
- **Local Windows ISO/smoke tooling (`scripts/build_iso.py`, `scripts/smoke_test.py`, `README.md`):**
  - `build_iso.py` assembles the Limine hybrid ISO on Windows without make.
  - `smoke_test.py` boots it in QEMU under UEFI or BIOS, builds the FAT32 smoke disk and checks the `SMOKE:` serial markers, with `--skip-build` to reuse an existing `build/iso_root`.
- **Ring-3 init process and service manager (`userland/src/bin/{init,svc,idle}.rs`, `src/service.rs`, `src/syscall.rs`, `src/task/mod.rs`, `src/selftest/mod.rs`, `src/main.rs`, `src/installer.rs`):**
  - `/bin/init` runs as the first user process, reads `/etc/services` (`name path [args...]`, `#` comments, built-in `idle /bin/idle` default), spawns services as children and restarts exited or faulting ones with exponential backoff (20/40/80 ticks, capped at 3 restarts).
  - New kernel service registry with syscalls `svc_register`, `svc_update`, `svc_list`, `svc_control`, `svc_poll`, `kill` and `try_wait`.
  - `/bin/svc` lists services and sends start/stop/restart requests; `/bin/idle` is the default keep-alive service.
- **Persian/Arabic shaped glyphs and RTL BiDi GUI rendering (`src/font.rs`, `src/text_bidi.rs`, `src/gui/widgets.rs`, `src/gui/mod.rs`, `scripts/gen_arabic_font.py`, `src/selftest/text_render.rs`):**
  - Arabic/Persian Presentation Forms-B glyphs generated into the bitmap font by `scripts/gen_arabic_font.py`.
  - RTL shaping and visual-order BiDi reordering now render in the GUI text paths, verified by the `SMOKE: text_render PASS` self-test.
- **Public documented UI library (`src/ui/`):**
  - The GUI toolkit moved from `src/gui/` into a documented library: `ui::canvas::Canvas`, `ui::theme` palette tokens, `ui::widgets` (button, toggle, list row, text field, glass panel, window chrome), `ui::geometry`, `ui::TextField`, `ui::motion` and `ui::selection`.
  - The GUI and Settings app now build on the shared widgets and chrome geometry; verified by the `SMOKE: ui_widgets PASS` self-test.

## [0.39.0] - 2026-12-29
### Added
- **Unified Driver Registry (`src/driver.rs`):** `DriverKind`, `DriverEntry`, `register`, `list`, `count` backed by `spin::Mutex`.
- **PCIe full-bus enumeration (`src/pci.rs`):** added `list_all_devices()` and `read_prog_if()`.
- **VirtIO PCI bus scanner (`src/virtio_bus.rs`):** discovers legacy & modern VirtIO devices (`virtio-net`, `virtio-blk`, `virtio-console`, `virtio-balloon`, `virtio-gpu`, `virtio-input`) and registers them in `DriverRegistry`.
- **NVMe controller probe (`src/nvme.rs`):** discovers PCI class `0x01/0x08/0x02` controllers, maps BAR0 MMIO uncacheable, reads `CAP`, `VS`, `CSTS`, queue depth, and doorbell stride.

## [0.38.0] - 2026-12-29
### Added
- **Local APIC, IOAPIC & APIC Timer driver (`src/apic.rs`, `src/acpi_info.rs`, `src/main.rs`):**
  - Uncacheable MMIO mapping via `memory::map_mmio`, LAPIC software enable (`SVR`, `TPR`), IOAPIC version/redirection entry probing, and PIT-calibrated APIC timer (`ticks / 10ms`).
  - Added `apic::send_ipi` via ICR (`0x300`/`0x310`) and `ap_lapic_ids` extraction from ACPI MADT.
- **Memory stress self-test (`src/selftest/mem_stress.rs`, `src/selftest/mod.rs`):**
  - 256-frame PMM aliasing & leak test, 80-round `Vec`/`Box` heap fragmentation/coalescing & leak test, and 4 MiB contiguous page-stride verification.
- **Priority preemptive scheduler & thread fields (`src/task/mod.rs`):**
  - Added `priority` (`0..=3`), `tgid`, `is_thread`, `set_priority`, `priority`, and priority-aware round-robin `Sched::pick_next`.
- **Synchronization primitives (`src/sync.rs`):**
  - Added IRQ-safe `Mutex<T>` (with `MutexGuard`, `try_lock`, `lock`, `waiters`) and counting `Semaphore` (`new`, `try_acquire`, `acquire`, `release`, `available`).
- **SMP foundation (`src/smp.rs`, `src/selftest/sync_smp.rs`):**
  - Added BSP/AP topology discovery and Intel `INIT`/`SIPI` IPI helpers, verified by `SMOKE: sync_smp PASS`.

## [0.37.0] - 2026-12-29
### Added
- **Phase 3 Unicode BiDi & Persian shaping foundation (`Cargo.toml`, `src/text_bidi.rs`, `src/main.rs`):**
  - Integrated `unicode-bidi = "0.3"` (`default-features = false`, `hardcoded-data`, stable `no_std`).
  - Added `src/text_bidi.rs`: RTL script detection, full Persian/Arabic Presentation Forms-B contextual shaping (`پ`, `چ`, `ژ`, `گ`, `ک`, `ی`, ...), and visual-order BiDi reordering for mixed Persian/English strings.
  - Added deterministic boot self-check logged via `log::info!`.

## [0.36.0] - 2026-12-29
### Added
- **Phase 2 hardware & ACPI foundation (`Cargo.toml`, `src/limine.rs`, `src/acpi_info.rs`, `src/main.rs`):**
  - Integrated `acpi = "5"` (`default-features = false`) for `no_std` ACPI table parsing.
  - Added Limine `RsdpRequest` to `src/limine.rs`.
  - Added `src/acpi_info.rs`: HHDM-backed `AcpiHandler` that parses RSDP/MADT/platform info and records ACPI revision, CPU count, and APIC availability via `spin::Once` (foundation for future SMP & ACPI power management).

## [0.35.0] - 2026-12-29
### Added
- **Phase 1 open-source core infrastructure (`Cargo.toml`, `src/logger.rs`, `src/main.rs`):**
  - Integrated `no_std` crates: `log 0.4`, `spin 0.9` (`mutex`, `once`), and `x86_64 0.15` (`instructions`).
  - Added `src/logger.rs`: idempotent `log::Log` backend backed by `spin::Once` and Allin OS's VirtualBox-safe COM1 serial driver.
  - Emitted structured boot logs (`log::info!`) and CPU interrupt state check via `x86_64::instructions::interrupts::are_enabled()`.

## [0.34.0] - 2026-12-29
### Added
- **Browser DOM engine and JavaScript interpreter (`src/browser/dom.rs`, `src/browser/js.rs`, `src/browser/mod.rs`, `src/gui/mod.rs`):**
  - New DOM tree with HTML parsing, serializer, selectors (`getElementById`, `querySelector`/`querySelectorAll` with tag/class/id/attribute/descendant/comma), `classList`, `innerHTML`/`textContent`, script extraction and a DOM-to-block renderer that keeps CSS styling.
  - New safe-Rust ES-like interpreter: lexer/parser/evaluator with closures, prototypes, `this`, `new`, `instanceof`, exceptions, regex engine, JSON, `Math`/`Date`/`Number`/`String`/`Array`/`Object` built-ins, plus `libm` for `f64` math in `no_std`.
  - DOM bindings: `document` (title, write, createElement, getElementById/querySelector, cookie, location), element properties (`className`, `style`, `innerHTML`, `textContent`, `value`, `href`, …), event listeners with bubbling and `preventDefault`/`return false`, `setTimeout`/`setInterval`, `history`, `localStorage`/`sessionStorage` placeholders, `Image`.
  - Browser now parses each HTML page into a DOM, runs inline and external `<script>`s in order, re-renders after script mutations and timers, and routes link/button clicks through page handlers before following `href`.
- **Self-test & CI:** always-on CPU-side check `SMOKE: js PASS checks=8` and networked `SMOKE: js_net PASS` (`smoke_js=<url>`, `smoke_test.py --js-test`) against `/js-test.html` + `/js-lib.js` on the local update server; the JavaScript smoke step in CI is now required.
  - Verified in CI: `SMOKE: js PASS checks=8 console=7B`, `SMOKE: js_net PASS status=200 bytes=1212 blocks=4 scripts=2 title="JS Smoke OK" url=http://10.0.2.2:.../js-test.html`.
### Known limitations
- ES `class` syntax is not parsed yet (such scripts are skipped with a SyntaxError); some real-site helpers are missing (`google`, `uic_prov_pre`, `MyLearning`), `localStorage` is a no-op stub and `Date` only reports the current epoch time.
## [0.33.0] - 2026-12-29
### Added
- **google.com-ready browser engine (`src/net.rs`, `src/tls.rs`, `src/browser/html.rs`, `src/browser/mod.rs`, `src/selftest/mod.rs`, `scripts/smoke_test.py`, `.github/workflows/ci.yml`):**
  - HTTP: up to 8 redirects with absolute, protocol-relative, root-relative, query-only and relative `Location` resolution; a persistent cookie jar (`Set-Cookie` stored across redirects and sent back via `Cookie:`); the final post-redirect URL in `HttpResponse.url`; chunked decoding that tolerates a missing terminator; browser-like `User-Agent`, `Accept` and `Accept-Language` headers; URL parsing that strips fragments, trims input and accepts query-only URLs.
  - TLS: incoming record buffer raised from 256 KiB to 1 MiB and 16 state-machine steps per call, so large TLS 1.3 responses (like Google's homepage) arrive intact.
  - HTML: `<noscript>` fallback content is rendered, `<input>`/`<textarea>` placeholders and submit buttons become visible blocks, `aria-label`/`title` text labels links and images, numeric and more named entities are decoded (including inside `href`, stylesheet URLs and meta refresh targets), `<meta http-equiv="refresh">` is honored, attribute matching no longer confuses `data-href` with `href`, and more block-level tags are recognized.
  - Browser: follows meta refresh with a 2-hop loop budget, fetches up to 4 external stylesheets sequentially and re-renders with the merged CSS, keeps up to 1 MiB of HTML, uses longer fetch timeouts (30 s page, 20 s CSS), and adds a Google (HTTPS) link to the home page.
  - Self-test & CI: new optional `smoke_browser=<url>` cmdline check (`SMOKE: browser PASS status=.. bytes=.. blocks=.. title=.. url=..`), `smoke_test.py --browser-url`, and an advisory CI step that loads `https://www.google.com/` in QEMU's UEFI smoke test.
  - Verified in CI: `SMOKE: browser PASS status=200 bytes=232493 blocks=21 title="Google" url=https://www.google.com/`.
## [0.32.0] - 2026-12-29
### Added
- **Full-site loading upgrades for Allin OS Browser (`src/net.rs`, `src/browser/html.rs`, `src/browser/mod.rs`, `src/gui/mod.rs`):**
  - Sends `Accept-Encoding: identity` & HTML `Accept` header so servers return uncompressed HTML/CSS instead of gzip/brotli.
  - Handles protocol-relative (`//host/path`) HTTP redirects in `src/net.rs`.
  - Automatically fetches external `<link rel="stylesheet" href="...">` stylesheets non-blockingly and re-renders the page with full merged CSS styles.
  - Adds `resolve_url()` for relative `<a href="...">` links and smart search query detection (plain text searches route to `html.duckduckgo.com/html/?q=...`).
  - Expands HTML tag support (`main`, `nav`, `aside`, `blockquote`, `table`, `td`, `th`, `button`, `h5`/`h6`, `[IMG: alt]`) and doubles document block limit from `200` to `400`.

## [0.31.0] - 2026-12-29
### Added
- **Pure safe-Rust CSS engine for Allin OS Browser (`src/browser/css.rs`, `src/browser/html.rs`, `src/browser/mod.rs`, `src/gui/mod.rs`):**
  - Parses `<style>` blocks and inline `style="..."` declarations with CSS specificity cascade (`inline` > `#id` > `.class` > `tag` > `*`).
  - Supports `color`, `background`/`background-color`, `border`/`border-color`, `border-radius`, `padding`, `margin`, `text-align` (`left`/`center`/`right`), `text-decoration` (`underline`/`none`), and `display: none`.
  - Resolves `#rgb`, `#rrggbb`, `rgb(r,g,b)`, and common CSS named colors, plus `html`/`body` page-level background/foreground colors.
  - Added built-in **`about:css`** demo page linked from `about:home`.

## [0.30.0] - 2026-12-29
### Changed
- **Rebranded to Allin OS (`src/version.rs`, `src/boot_splash.rs`, `src/browser/mod.rs`, `src/terminal/mod.rs`, `src/ramfs.rs`, `src/installer.rs`, `src/updater.rs`, `src/gui/mod.rs`):** updated boot splash title (`ALLIN OS`), desktop top bar, window titles, Limine menu entries, browser/terminal banners, and setup/updater text (while keeping the GitHub OTA URL & repo compatibility intact).
- **Non-selectable OS chrome (`src/gui/widgets.rs`, `src/gui/mod.rs`):** disabled global text selection recording on the top status bar, window titlebars, floating dock, centered button labels (`draw_text_centered`), and Settings UI labels so only real app content is selectable and copyable.

## [0.29.0] - 2026-12-29
### Added
- **Modern Consolas typography (`src/font.rs`):** regenerated the OS bitmap font from **Consolas** (`9×18`, 4× supersampled anti-aliasing with gamma boost) for sharper, cleaner, more modern text across all apps while preserving exact monospace alignment for Terminal, Editor, and text selection.
- **Smooth UI motions & transitions (`src/gui/motion.rs`, `src/gui/mod.rs`):**
  - Pure-integer cubic ease-out `RectAnim` & `progress()` primitives with zero floating point.
  - Smooth window open glide-in (`+18px` + subtle scale) and maximize/restore morph transitions (`~180ms` at adaptive `60 Hz`).
  - Smooth slide/fade pop-in animations for the **Apps** popover menu and **Right-click** context menu.
  - Dock pill hover lift (`-4px` smooth bounce with brighter specular rim).

## [0.28.0] - 2026-12-29
### Added
- **Global screen-space text selection (`src/gui/selection.rs`, `src/gui/widgets.rs`, `src/gui/mod.rs`):**
  - `Compositor::draw_text` records visible `TextSpan`s across every app (System, Files, Editor, Calculator, Updater, Installer, Terminal, Browser, Settings).
  - Dragging over any text selects characters in reading order with live highlight rectangles (`SEL_BG`); `Ctrl+C` and `Ctrl+A` now work globally on non-input windows too.
- **Smart context menu enable/disable states (`src/gui/mod.rs`):**
  - Right-click `Cut`, `Copy`, `Paste`, and `Select All` items are now dynamically enabled/disabled based on whether there is an active selection, editable target, clipboard content, or selectable text. Disabled items are dimmed and ignore clicks.

## [0.27.0] - 2026-12-29
### Added
- **8-direction window resizing (`src/gui/theme.rs`, `src/gui/widgets.rs`, `src/gui/mod.rs`):** grab any edge (`Left`, `Right`, `Top`, `Bottom`) or corner (`TL`, `TR`, `BL`, `BR`) of a non-maximized window to resize smoothly with matching cursor shapes (`ResizeEw`, `ResizeNs`, `ResizeNwSe`, `ResizeNeSw`).
- **Right-click context menu (`src/gui/mod.rs`):** right-clicking opens a frosted glass context menu with `Cut` (`^X`), `Copy` (`^C`), `Paste` (`^V`), and `Select All` (`^A`) wired to the OS clipboard across Browser URL bar, File Manager filter, Editor, and Terminal.
- **Settings app (`src/gui/settings.rs`, `WIN_SETTINGS` in `src/gui/mod.rs`, `src/mouse.rs`):** accessible from the `Apps` menu; configure clock format (`24-hour`/`12-hour`), clock seconds visibility, wallpaper theme (`Obsidian`/`Slate`/`Graph`), glass opacity (`Light`/`Normal`/`Solid`), and mouse speed (`Slow`/`Normal`/`Fast`), plus quick buttons for Updates, Restart, and Shutdown.

## [0.26.0] - 2026-12-29
### Added
- **Context-sensitive cursor shapes (`src/gui/theme.rs`, `src/gui/widgets.rs`, `src/gui/mod.rs`):** diagonal `ResizeNwSe` arrow when hovering/dragging a non-maximized window's bottom-right `18×18` resize corner, and `IBeam` over text inputs (Browser URL bar, Editor, Files filter, Terminal).
- **Keyboard editing events (`src/keyboard.rs`):** added `Delete`, `Home`, `End`, `ShiftLeft`, `ShiftRight`, `ShiftHome`, `ShiftEnd`, `CtrlA`, `CtrlV`, `CtrlX`.
- **Reusable `TextInput` widget & OS-wide clipboard (`src/gui/text_input.rs`, `src/gui/mod.rs`, `src/terminal/mod.rs`):**
  - Caret navigation (`Left`/`Right`/`Home`/`End`, click to place caret), selection (`Shift+Arrow`/`Shift+Home`/`Shift+End`, `Ctrl+A`, mouse drag in Browser URL bar), selection highlight, and `Ctrl+C`/`Ctrl+X`/`Ctrl+V`/`Backspace`/`Delete` across Browser URL bar, File Manager filter, and Editor.
  - Added `Ctrl+V` paste support in Terminal (`Terminal::paste_str`).

## [0.25.0] - 2026-12-29
### Added
- **Corner-drag window resizing (`src/gui/mod.rs`):** drag the bottom-right 18×18 corner of any non-maximized window to resize smoothly (min `300×220`, clamped inside screen & dock bounds).
- **Terminal keyboard shortcuts (`src/terminal/mod.rs`):** added `Ctrl+C` (cancel line / send `0x03`) and `Ctrl+L` (clear screen).
### Changed
- **Modularized `src/gui/`:** split monochrome theme & constants into `src/gui/theme.rs` (124 lines) and compositor/clay/SDF widgets into `src/gui/widgets.rs` (458 lines), keeping desktop event loop in `src/gui/mod.rs`.

## [0.24.0] - 2026-12-29
### Added
- **Southstar-inspired native Web Browser (`src/browser/`, Dock `Web` app in `src/gui.rs`):**
  - `src/browser/html.rs`: pure safe-Rust HTML tokenizer & block parser (`Heading`, `Paragraph`, `Link`, `ListItem`, `Code`, `Rule`), entity decoding, skipping `<script>`/`<style>`/`<noscript>`/`<svg>`/comments.
  - `src/browser/mod.rs`: non-blocking HTTP/TLS navigation via `crate::net::HttpJob`, history (`Back`), `Home` (`about:home`), `about:help`, plain-text fallback, and Up/Down scrolling.
  - Added the `Web` window with address bar, clickable links, loading progress bar, and status footer to the floating glass dock.

## [0.23.0] - 2026-12-29
### Added
- **Arke-inspired File Manager (`src/file_manager.rs`, `WIN_FILES` in `src/gui.rs`):**
  - Quick Access sidebar (`Root`, `Apps`, `Boot`, `EFI`).
  - Real FAT32 directory navigation (`Up`, click/re-click folder to enter) with RamFS fallback.
  - `List` (details) and `Grid` (icon cards) view toggle.
  - Color-coded file-type badges (folder, text/config, Windows PE32+, ELF/binary, generic).
  - Path breadcrumb bar with live keyboard search filter and right-hand quick preview pane.

## [0.22.0] - 2026-12-29
### Added
- **WezTerm-inspired native Terminal (`src/terminal/` + Dock `Term` app in `src/gui.rs`):**
  - `src/terminal/vt.rs` (`vtparse`-style state machine): incremental VT100/CSI byte-stream parser.
  - `src/terminal/grid.rs` (`termwiz`-style `Surface`/`Cell`): 80×24 cell grid, 128-row scrollback ring, cursor/erase/SGR support, and calm 16-color obsidian/platinum palette matching Rust OS.
  - `src/terminal/mod.rs` (`wezterm-term`-style session): `advance_bytes`, live output draining from `serial::read_output`, keyboard encoding to `serial::push_input`, and built-in interactive commands (`help`, `clear`, `uname`, `mem`, `echo`, `ls`, `cat`) when `/bin/sh` is not attached.
  - Added the `Term` window with tab strip, dark obsidian pane, and blinking block cursor to the floating glass dock.

## [0.21.0] - 2026-12-29
### Added
- **Phase 3 Win32 `kernel32.dll` compatibility shim (`src/win32/`):** maps a user RX trampoline page at `0x6E00_0000` with 12 Microsoft-x64 -> Rust-OS-syscall stubs (`ExitProcess`, `GetStdHandle`, `GetLastError`, `SetLastError`, `GetCurrentProcessId`, `GetModuleHandleA`, `GetTickCount64`, `WriteFile`, `VirtualAlloc`, `VirtualFree`, `CloseHandle`, `Sleep`) and patches PE32+ Import Address Table (`IAT`) slots automatically during load.
- **Win32 IAT smoke check (`src/selftest/win32.rs`):** builds a 2-section PE32+ image importing `GetStdHandle`, `WriteFile`, and `ExitProcess`, binds its IAT, verifies every patched stub address and RX flags, and asserts `leak=0`.

## [0.20.0] - 2026-12-29
### Added
- **Phase 2 Windows x64 ABI foundation (`src/win_abi.rs`, `src/task/mod.rs`, `src/program.rs`, `src/selftest/win_abi.rs`):** `IA32_GS_BASE` MSR helpers, minimal `TEB`/`PEB` mapping (`0x6F00_0000` / `0x6F00_1000`) with `StackBase`, `StackLimit`, `Self`, `UniqueProcess`, `PEB` pointer, `LastErrorValue`, and `ImageBaseAddress`, automatic `GS_BASE` switching per task, and `SMOKE: win_abi PASS` check.
### Changed
- **Modularized `src/task/` and `src/selftest/`:** split file descriptors (`src/task/fd.rs`), anonymous memory mapping (`src/task/mmap.rs`), PE32+ checks (`src/selftest/pe.rs`), and Win64 ABI checks (`src/selftest/win_abi.rs`) into dedicated submodules.

## [0.19.0] - 2026-12-29
### Added
- **PE32+ (Windows x86_64 `.exe`) loader foundation (`src/pe.rs`, `src/program.rs`, `src/selftest.rs`):** validates DOS (`MZ`), PE (`PE\0\0`), COFF (`AMD64`), and Optional (`0x20B`) headers, maps sections with `R/W/X` permissions and zero-filled BSS tails, applies `IMAGE_REL_BASED_DIR64` base relocations, parses imported DLL names from the Import Directory, and adds a `SMOKE: pe PASS` check verifying bad-magic/wrong-arch rejection and zero leaked frames.
- **Dynamic memory syscalls (`src/task.rs`, `src/syscall.rs`):** added `14 mmap(addr_hint, len, prot)` and `15 munmap(addr, len)` backed by per-task `mmap_cursor` in `[0x5000_0000, 0x6800_0000)`.

## [0.18.0] - 2026-12-29
### Added
- **Non-blocking stepped OTA installer (`src/updater.rs`, `src/gui.rs`):** split SHA-256 verification, staging to `/boot/kernel.new`, read-back verification, `/boot/kernel.bak` backup, kernel installation, and `limine.conf` update across separate frames (`UpdateJob::Install`) so the UI stays responsive with a live percentage progress bar instead of freezing after download.
### Changed
- **GitHub Releases API as default OTA source (`src/updater.rs`):** switched `DEFAULT_MANIFEST_URL` to `https://api.github.com/repos/Arvinb1386/rust-os/releases/latest` (1-minute cache instead of 5 minutes on `raw.githubusercontent.com`).
- **Cleaner Updater UI (`src/gui.rs`):** removed the raw URL input box and replaced it with a sleek progress bar showing check/download/install progress.
- **Clean desktop on boot (`src/gui.rs`):** `System` and `Files` windows no longer auto-open at startup.
- **Top bar RTC clock (`src/gui.rs`):** display real system time (`HH:MM:SS` from `rtc::read_datetime()`) instead of uptime.

## [0.17.0] - 2026-12-29
### Added
- **Dark Clay + Glass boot splash screen (`src/boot_splash.rs`, `src/console.rs`, `src/main.rs`):** zero-allocation, integer-only boot screen featuring a radial obsidian glow, sculpted clay emblem tile, 2× tracked `RUST OS` wordmark, version subtitle, recessed pill progress bar, and live boot stage labels before `gui::run()` starts.

## [0.16.5] - 2026-12-29
### Added
- **Writable file & unlink syscalls (`src/task.rs`, `src/program.rs`, `src/syscall.rs`):** `open` now honours `OPEN_WRITE` (1), `OPEN_CREATE` (2), and `OPEN_TRUNC` (4); `write` works on writable file fds (>= 3, flushed to FAT32 on `close`); added `13 unlink(path, len)`.
- **Internal console stdin/stdout rings (`src/serial.rs`, `src/syscall.rs`):** added `push_input` / `push_output` / `read_output` so a GUI Terminal can attach directly to `sh` without requiring COM1.
- **No-COM1 CI check (`.github/workflows/ci.yml`):** added a `-serial none` QEMU boot/shutdown verification step to catch serial-port hangs automatically.
### Fixed
- **Selftest task timing flake (`src/selftest.rs`):** tolerate a faulting task exiting on a timer tick before `task::alive()` is read, and always clean up leftover tasks on failure so frames never leak into `shell`.
- **Safer error handling (`src/fat32.rs`, `src/syscall.rs`):** replaced remaining `.unwrap()` calls in directory/path and argv parsing with structured `Result` errors.

## [0.16.0] - 2026-12-29
### Added
- **Atomic OTA updates with rollback (`src/updater.rs`):** stage new kernel to `/boot/kernel.new`, verify size + `SHA-256` on read-back, preserve the existing kernel as `/boot/kernel.bak`, replace and re-verify `/boot/kernel` (restoring from backup on failure), and add a `Rust OS (Previous)` entry to `limine.conf`.
- **Visible early-boot stage logging (`src/main.rs`):** report key boot milestones through `console::log_status` before `gui::run()` starts so any pre-GUI hang is visible without a serial port.
- **PCI reset fallback (`src/sysinfo.rs`):** fall back to `outb(0xCF9, 0x06)` after the 8042 reset pulse for UEFI/modern chipsets.
- **Automated release workflow (`.github/workflows/release.yml`):** pushing a `v*` tag builds, smoke-tests, and publishes the kernel ELF, ISO, and `latest.json` as a GitHub Release.
### Changed
- **FAT32 cluster allocation speed (`src/fat32.rs`):** added `alloc_cluster_from(hint)` and tracked a local `alloc_hint` in `write_file` to avoid rescanning the FAT from cluster 2 on every cluster.
- **More resilient network timeouts (`src/net.rs`):** increased ARP timeout (`2s` → `4s`) and DNS timeout (`4s` → `8s`) for slower NAT links.

## [0.15.1] - 2026-12-29
### Fixed
- **VirtualBox / headless boot hang (black screen) when COM1 is absent (`src/serial.rs`):**
  - Probe COM1 during `serial::init()` (bail if `LSR == 0xFF` and verify a real 16550 UART via loopback test `0x1E` / `0xAE`) and record `COM1_PRESENT`.
  - Guard `poll_rx()` and `write_byte()` on `COM1_PRESENT`, stop immediately when `LSR == 0xFF`, and bound both loops (`MAX_POLL_BYTES = 64` per IRQ, `100_000` spins on TX) so a missing or disabled serial port can never hang the first timer interrupt with `IF = 0`.

## [0.15.0] - 2026-12-28
### Added
- **exec/wait, FAT32 program loading and a Ring-3 shell (Step 4) — `src/task.rs`, `src/program.rs`, `src/syscall.rs`, `src/serial.rs`, `src/installer.rs`, `userland/`, `src/selftest.rs`:**
  - **Process lifecycle (`src/task.rs`):** every task records its parent. `wait(pid)` blocks the caller until one of its children exits or faults (`pid = 0` waits for any child); the exit status — or `1 << 63 | vector` for a fault — is written into the parent's saved syscall frame and the parent is made ready. A finished child whose status was delivered is marked `collected` and freed by `reap_collected()` on the next safe point (timer tick, syscall, spawn), so long scripts never fill the 8-slot task table; uncollected zombies remain until their parent waits or exits (they then become orphans reaped by the kernel).
  - **Syscalls (`src/syscall.rs`):** the fourth argument arrives in `r10`. New calls: `6 exec(path_ptr, path_len, argv_ptr, argc)` (loads an ELF from the boot volume into a fresh address space, switches CR3, frees the old space and closes file descriptors; on error the task is left untouched), `7 spawn(...) -> pid`, `8 wait(pid) -> status` (`u64::MAX` on error), `9 open(path, len, flags) -> fd` (fds 3..=6 per task), `10 read(fd, buf, len)` (fd 0 drains COM1 input, files read from `open`), `11 close(fd)` and `12 readdir(path, len, buf, cap)` (newline-separated text with a trailing `/` for directories). `argv` is an array of `{ ptr: u64, len: u64 }` entries in user memory (up to 16 arguments of 256 bytes; paths up to 255 bytes and must start with `/`).
  - **Program loader (`src/program.rs`):** `BOOT_VOLUME` holds the boot FAT32 volume; `prepare` builds the argv block and user stack with `rdi = argc`, `rsi = argv`, `spawn_path`/`exec_path` load static ELFs for `spawn`/`exec`, and `list_dir_text` backs `readdir`. FAT32 short names now honour the NT lowercase flags byte (bit 3 base name, bit 4 extension).
  - **Serial input (`src/serial.rs`, `src/interrupts.rs`):** COM1 RX is buffered in a ring drained from the timer IRQ, so `read(0, ...)` feeds the interactive shell.
  - **Userland (`userland/`):** a separate `no_std` Rust crate with its own linker script (static ELFs at `0x400000`) providing a tiny runtime (syscall wrappers, `print`/`eprint`, `_start` calling `user_main(argc, argv)`) and six programs: `sh`, `hello`, `echo`, `cat`, `ls` and `crash`. `sh` runs `-c "<script>"` (commands split on `;` and newlines) or an interactive `rust-os> ` prompt on COM1, with builtins `echo`, `help`, `pid`, `exit [code]` and `exec <program> [args...]`; any other command is resolved to `/bin/<cmd>` (or an absolute path) and run with `spawn` + `wait`, reporting faults (`FAULT vector=N`), non-zero exits and load failures while continuing the script. The Makefile's `userland` target builds them (link flags passed through `RUSTFLAGS` so the kernel's `.cargo/config.toml` does not leak in) into `boot/bin`; `make iso` bundles them as Limine `user:*` modules and the installer copies them to `/bin/*` on the installed FAT32 volume.
  - **Smoke test (`SMOKE: shell PASS ...`):** `scripts/smoke_test.py` now builds a 64 MiB FAT32 smoke disk with an MBR (`/bin/{sh,hello,echo,cat,ls,crash}` plus `/hello.txt`), attaches it as an IDE disk on the q35 machine and forces CD-ROM first in BIOS mode. The kernel's new `shell` check runs three scripts through `/bin/sh` — builtins, spawned programs, `cat /hello.txt`, `ls /`, `ls /bin`, a faulting `/bin/crash` followed by a normal command, a missing-file error after `AFTER:CRASH`, `exec /bin/echo` replacing the shell, and a failed `exec` keeping the shell alive — and checks output order, exit status and zero leaked frames. The smoke test now requires `SMOKE: shell PASS` and raises the minimum pass count to 7 (6 for the live TLS run).

## [0.14.0] - 2026-12-28
### Added
- **Preemptive Multitasking, Ring 3, System Calls and ELF64 Loader (Step 3) — `src/task.rs`, `src/syscall.rs`, `src/elf.rs`, `src/gdt.rs`, `src/interrupts.rs`, `src/vmm.rs`, `src/selftest.rs`:**
  - **GDT/TSS:** user data (`0x18`, selector `0x1B`) and user code (`0x20`, selector `0x23`) descriptors are laid out for the `SYSCALL`/`SYSRET` STAR MSRs; the TSS moved to `0x28` and carries a per-task `rsp0` kernel stack.
  - **Ring 3:** tasks enter user mode through a hand-built `InterruptFrame` (`iretq`), with 16-page user stacks mapped non-executable and user code/data at DPL 3. Faults taken in ring 3 (#PF, #GP, #UD, #BP, ...) kill only the faulting task; kernel faults still halt as before.
  - **Syscalls:** `syscall`/`sysret` MSRs (EFER.SCE, STAR, LSTAR, SFMASK) are configured at boot and a `global_asm!` trampoline builds the same frame layout as the ISR stub and dispatches through `interrupt_dispatch`. ABI: `rax` = number, `rdi`/`rsi`/`rdx` = arguments, result in `rax`: `1 write(fd, buf, len)` (fd 1/2 to COM1 and a 512-byte kernel capture buffer, validated against the caller's page tables), `2 exit(code)`, `3 yield()`, `4 getpid()`, `5 getticks()`; unknown numbers return `u64::MAX`.
  - **Scheduler (`src/task.rs`):** preemptive round-robin over up to 8 tasks with per-task kernel stacks and `AddressSpace`s (private CR3 per task). Context switches return a different frame pointer from `interrupt_dispatch`; the ISR and syscall stubs load `rsp` from it. Every 8 timer ticks the running task hands the CPU back to the parked kernel context so the kernel keeps making progress; when all tasks finish the kernel frame is resumed. `exit`/`yield`/faults switch through the same path, finished tasks are reaped with zero leaked frames (user leaves via `AddressSpace::unmap_all`, page tables via `Drop`, kernel stacks deallocated).
  - **ELF64 loader (`src/elf.rs`):** static `ET_EXEC` x86_64 images; validates the header, maps each page-aligned `PT_LOAD` page by page in the user half (RX/RW/NX from `p_flags`, zero-filled BSS tail, overlap rejected), refuses kernel-half or wrapping segments, and verifies that the entry point is mapped, user-accessible and executable.
  - **Smoke test (`SMOKE: task PASS ...`):** loader rejects bad magic and kernel-half segments; runs `task-a` (exit 42) and `task-b` (exit 7) that print via the `write` syscall while spinning so the timer preempts and interleaves them, plus `task-pagefault` (kernel read → vector 14) and `task-privileged` (`cli` → vector 13); verifies captured output, exit codes, fault vectors, that all frames are returned (`leak=0`) and enforces a 20 s timeout. `scripts/smoke_test.py` now requires the `task` marker and raises the minimum pass count to 6 (5 for the live TLS run).

## [0.13.0] - 2026-12-28
### Added
- **Headless smoke-test mode and CI (`src/selftest.rs`, `scripts/smoke_test.py`, `Makefile`, `.github/workflows/ci.yml`):**
  - The kernel cmdline token `smoke=1` runs DHCP, ping to the gateway, an OTA manifest check and (when a newer version is offered) ELF download with SHA-256 verification before the GUI starts, printing `SMOKE:` markers to COM1 and powering the VM off. Optional `smoke_manifest=<url>` and `smoke_ping=<ip>` tokens override the manifest URL and ping target.
  - `scripts/smoke_test.py` (also exposed as `make test-smoke`, `test-smoke-bios`, `test-smoke-tls`) repacks the ISO with the smoke cmdline, starts the local update server with a synthetic newer release (version 99.0.0), boots QEMU in UEFI or BIOS mode with a selectable NIC and validates the serial markers.
  - GitHub Actions runs the UEFI and BIOS smoke tests on every push/PR to `main`; the live GitHub TLS manifest check runs as an advisory step.
- **Virtual Memory Manager (`src/vmm.rs`, `src/memory.rs`, `src/selftest.rs`):**
  - New `vmm` module with paging flag constants, `read_cr3` / `write_cr3` / `invlpg` helpers and two layers: `Mapper` operates on one page-table tree (`translate` for 4 KiB / 2 MiB / 1 GiB leaves, `map_page` with automatic huge-page splitting, `map_huge_2m`, `unmap_page` with empty-table reclamation, `protect_page`), while `AddressSpace` owns a private PML4 (empty user half, kernel half shared by copying the kernel PML4 entries) and exposes `map`, `map_huge_2m`, `unmap`, `protect`, `translate` and `switch_to`; dropping it returns every user-half page table to the PMM.
  - The page-table helpers (`ensure_table`, `split_1g_page`, `split_2m_page`) moved from `src/memory.rs` into `src/vmm.rs` and are shared with `memory::map_mmio`; `memory::hhdm_offset()` exposes the HHDM base recorded by `memory::init`.
  - Mapping a 4 KiB page inside a 1 GiB / 2 MiB huge page splits the huge page and replaces the inherited sub-page mapping (it is not treated as an `AlreadyMapped` conflict). The smoke test now starts with a `vmm` check (`SMOKE: vmm PASS checks=... leak=0 frames_reclaimed=...`): map / translate / real memory access / protect / unmap through the kernel mapper, a fresh `AddressSpace` with a CR3 switch and back (user mapping works, kernel half stays shared, kernel-half mapping attempts are rejected), a 2 MiB huge page split by a 4 KiB mapping, and zero leaked physical frames. `scripts/smoke_test.py` now requires the `vmm` marker.

## [0.12.0] - 2026-12-28
### Fixed
- **Desktop, Input & Crash Path (`src/gui.rs`, `src/keyboard.rs`, `src/interrupts.rs`, `src/pic.rs`, `src/console.rs`, `src/rng.rs`, `src/main.rs`):**
  - Centered labels, dock pills, file/editor line wrapping, editor cursor and the Update URL well now measure characters instead of bytes, so non-ASCII text can no longer panic or overflow; dock buttons shrink on narrow screens.
  - Only one network job runs at a time: starting DHCP, Ping, Check, or Download cancels a conflicting job or is rejected while another transfer is active, and an explicit DHCP cancel disables the boot-time auto-retry.
  - Every CPU exception vector (15, 22–29, …) now has a stub, ISR trampolines call Rust with a 16-byte-aligned stack, and the panic/exception path prints through a non-blocking emergency console path instead of deadlocking on the console lock.
  - Keyboard, PIC and RNG entropy code hardened (IRQ/key handling edge cases, PIC spurious IRQ handling, entropy mixing).
- **Memory (`src/memory.rs`):**
  - Heap blocks store their real payload size in a 16-byte header, fixing size drift between `alloc`/`dealloc`/`realloc` and making coalescing use the true block address.
  - `map_mmio` splits 1 GiB / 2 MiB huge pages before mapping device registers.
- **Networking (`src/net.rs`):**
  - ICMP, ping replies, DNS replies, and TCP segments validate IPv4 `total_len` and reject fragments; DNS responses must match source IP, source port, and transaction ID, and ping replies must match the expected source/destination addresses.
  - DHCP no longer defaults the subnet mask to `/24`; it keeps the offered subnet, gateway, DNS, and server and falls back to them if the ACK omits them.
  - TCP uses MSS `1360` with `snd_una` tracking and a Go-Back-N retransmission window (up to 8 segments) driven by RTO ticks; HTTP accepts `204`/`304` responses with empty bodies.
- **NIC & PCI Drivers (`src/pci.rs`, `src/e1000.rs`, `src/pcnet.rs`, `src/rtl8139.rs`, `src/virtio_net.rs`):**
  - PCI bus-master enable preserves the upper 16 bits of the command register.
  - e1000 reads the MAC only when the receive-address valid bit is set.
  - PCnet frees low-memory allocations on every error path and detects link state through BCR4.
  - RTL8139 waits for TX completion, drains RX descriptors, recovers from RX overflow, skips corrupt frames, and soft-resets on invalid headers.
  - VirtIO-Net waits for a free TX slot before reusing a descriptor.
- **TLS & OTA Updater (`src/tls.rs`, `src/updater.rs`):**
  - TLS reports receive-buffer overflow explicitly and truncates long error messages on UTF-8 boundaries.
  - The updater parses `assets[]` (GitHub Releases API and the repo's `releases/latest.json`), prefers the kernel `.elf` asset, and reads its SHA-256 from `assets[].sha256`, `digest` (`sha256:...`), or top-level `sha256`; a provided checksum is always verified before flashing `/boot/kernel`.

## [0.11.0] - 2026-12-26
### Added
- **Persistent FAT32 Storage in Files & Editor (`src/gui.rs`, `src/ramfs.rs`, `src/installer.rs`):**
  - When booted from an installed FAT32 hard disk, **Files** and **Editor** now read from and write directly to the disk's root directory (`/`).
  - Creating (`New`), editing/saving (`Save` / `Ctrl+S`), and deleting (`Del`) files immediately persist to FAT32 and flush to disk, surviving across reboots.
  - Added a live **`FAT32 Disk`** / **`RamFS (Live)`** storage indicator in the **Files** toolbar and `(Disk)` / `(RAM)` save status in **Editor**.
  - `Install OS` now seeds both `/readme.txt` and `/notes.txt` onto newly formatted hard disks.

## [0.10.0] - 2026-12-26
### Added
- **Setup-Only ISO & On-Disk OS Installer (`src/installer.rs`, `src/gui.rs`, `Makefile`):**
  - `build/rust-os-v0.10.0.iso` now boots strictly as the **Rust OS Setup** installer (`cmdline: setup=1`) carrying the kernel ELF and Limine UEFI/BIOS payloads via Limine `ModuleRequest`.
  - Added **Rust OS Setup** GUI window (`WIN_INSTALLER`) to select a detected hard disk, format it as MBR + FAT32 (with Limine BIOS + UEFI bootloaders), write `/boot/kernel`, `/boot/limine/limine.conf`, and `/readme.txt`, and reboot into the installed OS.
- **Unified Storage Driver & Pure-Rust FAT32 Filesystem (`src/disk.rs`, `src/fat32.rs`):**
  - Added AHCI SATA and ATA/IDE PIO disk drivers (automatically skipping ATAPI optical drives).
  - Implemented MBR partition formatting and read/write FAT32 with VFAT Long File Names (LFN).
- **Persistent On-Disk Kernel OTA & Reboot (`src/updater.rs`, `src/gui.rs`, `scripts/update_server.py`):**
  - Switched `DEFAULT_MANIFEST_URL` to `https://raw.githubusercontent.com/Arvinb1386/rust-os/main/releases/latest.json` (no API rate limits).
  - Downloading an ELF kernel binary (`\x7FELF`) when booted from an installed FAT32 disk flashes `/boot/kernel` and `/boot/limine/limine.conf` directly on disk and reveals a **`Reboot`** button in the Updater window.

## [0.9.1] - 2026-12-26
### Fixed
- **Concurrent Network RX Demultiplexer (`src/net.rs`):** Added `pump_rx()` and per-protocol bounded RX queues (`dhcp_rx`, `icmp_rx`, `dns_rx`, `tcp_rx`) so running `DHCP`, `Ping`, and `Check`/`Download` concurrently never drops packets across jobs.
- **16 MiB Response Cap & Explicit Overflow Error (`src/net.rs`, `src/tls.rs`):** Raised HTTP/HTTPS body limit from `4 MiB` to `16 MiB` and return an explicit error instead of silently truncating oversized payloads.
- **Real-Hardware Driver & MMIO Safety (`src/memory.rs`, `src/e1000.rs`, `src/pcnet.rs`, `src/rtl8139.rs`):** Split `2 MiB` huge pages in `map_mmio` when mapping uncacheable MMIO BARs; prevent overwriting busy TX descriptors in `e1000`/`pcnet` and active TX buffers in `rtl8139` (`TSD` `OWN` bit).
- **Updater SemVer & JSON Parser (`src/updater.rs`):** Properly order pre-release tags (`1.0.0-rc1 < 1.0.0`) and parse top-level JSON fields (`tag_name`, `name`, `body`) plus nested `assets` download URLs.
- **Minor Fixes:** Dynamic kernel heap sizing up to `64 MiB` (`src/memory.rs`), `115200` baud COM1 serial (`src/serial.rs`), shared `NicInfo` in `src/nic.rs`, and UTF-8 safe string slicing (`utf8_floor`/`utf8_ceil`) in `src/gui.rs`.
- Built versioned ISO: `build/rust-os-v0.9.1.iso`.

## [0.9.0] - 2026-12-26
### Added
- **Native TLS 1.3 / 1.2 HTTPS Stack (`src/tls.rs`):** Integrated pure-Rust, `no_std` unbuffered `rustls` (`0.23`), `rustls-rustcrypto` (`X25519`, `AES-128/256-GCM`, `ChaCha20-Poly1305`, `P-256`/`P-384`, `Ed25519`, `RSA`), and `webpki-roots` root CA bundle directly inside the kernel—zero external proxy required.
- **CMOS Real-Time Clock (`src/rtc.rs`):** Reads UTC date/time from CMOS registers (`0x70`/`0x71`) and converts to Unix timestamps for strict X.509 certificate validity checking.
- **Bare-Metal Entropy Source (`src/rng.rs`):** Custom `getrandom` v0.4 backend (`__getrandom_v03_custom`) mixing `RDRAND` (when supported), `RDTSC`, `PIT` ticks, and `RTC` seed through SplitMix64.
- **Direct GitHub Releases OTA (`src/updater.rs`):** Default updater URL now points directly to `https://api.github.com/repos/Arvinb1386/rust-os/releases/latest`. Parses both GitHub Releases API JSON (`tag_name`, `name`, `body`, `browser_download_url`) and custom `latest.json` manifests, with horizontal URL scrolling inside the input well and ASCII-safe release note rendering.

### Changed
- **Hardened Non-Blocking TCP/HTTP Client (`src/net.rs`):** Added TCP MSS advertisement (`1400` bytes), segmented writes for TLS records, out-of-order segment reassembly, SYN/DNS retransmissions, HTTP/1.1 `Content-Length` and `Transfer-Encoding: chunked` decoding, and automatic `301`/`302`/`303`/`307`/`308` redirect following.
- Built versioned ISO: `build/rust-os-v0.9.0.iso` (`6.1 MiB`, strict `webpki-roots`).

### Verified
- Booted cleanly on UEFI-64 (`AMD PCnet`) with live CMOS RTC (`2026-12-26`) and DHCP (`10.0.2.15`).
- Verified real TLS 1.3 handshake against `api.github.com:443` in QEMU: strict `webpki-roots` rejected the sandbox proxy's MITM CA with `TLS: invalid peer certificate: UnknownIssuer`, and a temporary sandbox-CA test build completed the encrypted TLS 1.3 handshake + HTTP/1.1 GET and decrypted the live GitHub API response (`HTTP 403` rate limit on the shared sandbox IP).

## [0.8.0] - 2026-12-26
### Fixed
- **Eliminated UI Freezes on Network Operations:** Rewrote `src/net.rs` and `src/updater.rs` as non-blocking tick-driven state machines (`DhcpJob`, `PingJob`, `HttpJob`, `UpdateJob`) and removed blocking DHCP from boot (`src/main.rs`). Moving the mouse, dragging windows, switching apps, and clicking `Cancel` stay responsive while waiting on DHCP, DNS, Ping, TCP connect timeouts, or HTTP downloads.

### Added
- **Animated Loading UI (`src/gui.rs`):**
  - 8-dot integer-only rotating spinner (`draw_spinner`) inside busy `DHCP`, `Ping`, `Check`/`Cancel`, and `Download`/`Loading` buttons, next to the NIC status header during DHCP, and in the updater status card.
  - Smoothly gliding indeterminate progress bar (`draw_indeterminate_bar`) inside the recessed clay status card during `Checking` and `Downloading` states with live stage messages.
  - Pulsing top-bar `Net` indicator dot while acquiring DHCP lease.
  - Click-to-cancel support on active `DHCP`, `Ping`, and `Check` operations, plus adaptive `20 FPS` animation refresh cadence when network jobs are active.
- Built versioned ISO: `build/rust-os-v0.8.0.iso`.

## [0.7.0] - 2026-12-26
### Added
- **Unified Auto-Detecting NIC Manager (`src/nic.rs`):** Scans all 256 PCI buses for class `0x02` network controllers and automatically loads the matching driver:
  - **Intel `e1000` / `e1000e` (`src/e1000.rs`)** — expanded device ID list covering VirtualBox, VMware, QEMU, and desktop adapters.
  - **AMD `PCnet-PCI II / PCnet-FAST III` (`src/pcnet.rs`)** — default VirtualBox adapter for `Other/Unknown (64-bit)` VMs!
  - **Realtek `RTL8139` (`src/rtl8139.rs`)** — QEMU, Bochs, and classic Realtek hardware.
  - **VirtIO-Net Legacy PCI (`src/virtio_net.rs`)** — KVM, Proxmox, and QEMU.
- **Diagnostics & Hands-Free DHCP:** Displays exact detected driver name or unsupported PCI `vendor:device` ID in `Network & Update`, auto-retries DHCP in the background, and runs DHCP automatically before clicking `Check`.
- Built versioned ISO: `build/rust-os-v0.7.0.iso`.

## [0.6.0] - 2026-12-26
### Added
- **PCI Bus Scanner (`src/pci.rs`):** Enumerates PCI devices, reads 32/64-bit MMIO `BAR0`, and enables Bus Mastering / DMA.
- **Intel `e1000` NIC Driver (`src/e1000.rs`):** Polling-mode driver for `82540EM` / `82545EM` / `82574L` (default adapter in QEMU and VirtualBox) with `HHDM` MMIO and `PMM`-allocated DMA descriptor rings.
- **Network Stack (`src/net.rs`):** Zero-dependency Ethernet II, ARP (cache + auto-reply), IPv4, ICMP (`ping` + Echo Reply), UDP, real DHCP client (`DISCOVER`/`OFFER`/`REQUEST`/`ACK`), UDP DNS A-record resolver, and TCP HTTP/1.0 GET client.
- **In-OS HTTP OTA Updater (`src/updater.rs`):** SemVer comparison, JSON manifest parser, pure-Rust SHA-256 checksum verification, and RamFS update package staging.
- **`Network & Update` GUI App (`WIN_UPDATER`):** Dark Clay + Glassmorphism window with NIC/MAC/IP/GW/DNS status, `DHCP` & `Ping GW` buttons, editable manifest URL, `Check` / `Download` / `Reset` controls, and top-bar live `Net` status indicator.
- **`scripts/update_server.py`:** Host-side Python HTTP update server for live testing over `http://10.0.2.2:8000/latest.json` in QEMU and VirtualBox.
- Built versioned ISO: `build/rust-os-v0.6.0.iso` (attached `-netdev user,id=net0 -device e1000,netdev=net0` in `Makefile` run targets).

## [0.5.0] - 2026-12-26
### Changed
- **Direct-to-GUI Boot:** Removed interactive text-mode terminal/shell on boot; the OS launches straight into the graphical desktop environment.
- **Dark Claymorphism + Glassmorphism Redesign:** Replaced bright neon/colorful accents with a refined monochrome dark titanium & frosted-silver palette (`#0B0C10` obsidian backdrop, ambient monochrome depth orbs, frosted blurred glass windows with inner specular rim highlights, rounded soft-shadow clay buttons and cards, floating top status bar, and centered floating pill dock).
- Expanded kernel heap from `16 MiB` to `32 MiB` to support cached wallpaper compositing and high-resolution frosted glass rendering.
- Extracted `src/sysinfo.rs` (CPUID + VM reboot/shutdown) and removed `src/shell.rs`.
- Built versioned ISO: `build/rust-os-v0.5.0.iso`.

## [0.4.0] - 2026-12-26
### Added
- Single-source-of-truth versioning (`src/version.rs`, `env!("CARGO_PKG_VERSION")`) synced with `Makefile` and versioned ISO output (`rust-os-v0.4.0.iso`).
- **Text Editor** GUI app with live editing, multiline cursor, `Ctrl+S` / Save button writing straight back to RamFS.
- **Calculator** GUI app with clickable keypad and keyboard input (`0-9`, `+`, `-`, `*`, `/`, `=`, `C`).
- **Start Menu** popup on the `Rust OS` taskbar button with app launchers, `Shell`, `Reboot`, and `Shutdown`.
- **Files (RamFS)** toolbar actions (`New`, `Edit`, `Del`) directly inside the desktop explorer.
- **Maximize / Restore (`□`)** toggle button on every desktop window titlebar.
- `Ctrl+S` shortcut in the PS/2 keyboard driver (`KeyEvent::CtrlS`).
- `version` and `edit <file>` shell commands.

## [0.3.1] - 2026-12-26 *(fixed prior to v0.4.0)*
### Fixed
- Clamped `BackBuffer::fill_rect` / `fill_rect_alpha` bounds to eliminate out-of-bounds slice panics on `1024x768` (VirtualBox BIOS).
- Made desktop window layout and Files list pane width responsive to any framebuffer resolution.

## [0.3.0] - 2026-12-26
### Added
- Bitmap Physical Memory Manager (`PMM`) and 16 MiB coalescing kernel heap (`GlobalAlloc` + `alloc`).
- Heap-backed `RamFS` filesystem (`ls`, `cat`, `touch`, `write`, `append`, `rm`, `heap`).
- Interrupt-driven PS/2 mouse driver (`IRQ12`) with `IRQ2` cascade remapping.
- Double-buffered graphical desktop (`gui`) with System Monitor, Files Explorer, Quick Terminal, draggable windows, and taskbar.

## [0.2.0] - 2026-12-26
### Added
- 64-bit `GDT` and `TSS` with dedicated `IST0` double-fault stack.
- `8259 PIC` remapping and `PIT` timer at `100 Hz`.
- `IDT` with stable-Rust assembly trampolines for CPU exceptions and IRQs.
- Interrupt-driven PS/2 keyboard driver (`IRQ1`) and interactive shell with history and `Tab` completion.

## [0.1.0] - 2026-12-26
### Added
- Higher-half `x86_64` `no_std` kernel booted by **Limine 11** (hybrid UEFI + BIOS ISO).
- Anti-aliased `DejaVu Sans Mono 10x20` framebuffer console and `COM1` serial mirroring.
