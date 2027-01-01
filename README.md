# Rust OS

A modern, direct-to-GUI `x86_64` operating system written from scratch in **Rust** (`no_std` + `alloc`), booted with **Limine 11** as a hybrid **UEFI + BIOS** ISO image.

> **Current Version:** `v0.43.0`  
> **Setup ISO Output:** `build/rust-os-v0.43.0.iso`  
> **Repository:** https://github.com/Arvinb1386/rust-os  
> **Persian Guide:** See [README.fa.md](README.fa.md) for a complete step-by-step guide in Farsi.

---

## Table of Contents
1. [Highlights (v0.15.0)](#highlights-v0150)
2. [Project Structure](#project-structure)
3. [Prerequisites](#prerequisites)
4. [Build & Run (QEMU)](#build--run-qemu)
5. [Running in Oracle VirtualBox](#running-in-oracle-virtualbox)
6. [Using the Desktop & Built-in Apps](#using-the-desktop--built-in-apps)
7. [UI Library (`src/ui/`)](#ui-library-srcui)
8. [Ring-3 GUI Apps](#ring-3-gui-apps)
9. [Direct GitHub HTTPS OTA Updates & Local Test Server](#direct-github-https-ota-updates--local-test-server)
10. [Versioning Rules](#versioning-rules)
11. [Troubleshooting](#troubleshooting)
12. [Known Limitations & Roadmap](#known-limitations--roadmap)

---

## Highlights (v0.15.0)

- **exec/wait, FAT32 Program Loading & Ring-3 Shell (v0.15.0):**
  - **Processes & waiting (`src/task.rs`):** tasks track their parent; `wait(pid)` blocks the parent until a child exits or faults (`pid = 0` waits for any child) and writes the status — exit code or `1 << 63 | vector` — into the parent's saved syscall frame. Collected children are freed on the next safe point (timer tick, syscall, spawn), so long scripts never fill the task table; uncollected zombies wait for their parent or become orphans.
  - **Syscalls (`src/syscall.rs`):** fourth argument in `r10`; new calls `exec`, `spawn`, `wait`, `open`, `read` (fd 0 = COM1 input, files from `open`), `close` and `readdir`, alongside `write`, `exit`, `yield`, `getpid` and `getticks`.
  - **Program loader (`src/program.rs`):** loads static ELF64 programs from the boot FAT32 volume, builds the `argc`/`argv` stack (passed in `rdi`/`rsi`), and lists directories as newline-separated text; FAT32 short names honour the NT lowercase flags.
  - **Userland (`userland/`):** a separate `no_std` Rust crate built as six static ELFs at `0x400000` — `sh`, `hello`, `echo`, `cat`, `ls`, `crash` — bundled in the Setup ISO and installed to `/bin/*` on the FAT32 volume. `sh -c "<script>"` (and an interactive `rust-os> ` prompt on COM1) supports builtins `echo`, `help`, `pid`, `exit`, `exec`, runs other commands as `/bin/<cmd>` via `spawn` + `wait`, and reports faults/exit codes/load errors without stopping the script.
  - **Smoke test (`SMOKE: shell PASS ...`):** `scripts/smoke_test.py` builds a 64 MiB FAT32 smoke disk (`/bin/*` + `/hello.txt`), attaches it as an IDE disk (CD-ROM forced first in BIOS mode) and the kernel runs three shell scripts covering builtins, spawned programs, `cat`, `ls`, a faulting child followed by a normal command, a missing file, `exec` replacing the shell and a failed `exec` keeping it alive, with zero leaked frames.
- **Preemptive Multitasking, Ring 3, Syscalls & ELF64 Loader (v0.14.0):**
  - **Scheduler & tasks (`src/task.rs`):** preemptive round-robin scheduler for up to 8 ring-3 tasks, each with its own `AddressSpace` (private CR3), 16 KiB kernel stack and 16-page user stack. Timer ticks, `exit`, `yield` and user faults all switch tasks by returning another `InterruptFrame` from `interrupt_dispatch`; the ISR/syscall stubs just load `rsp` from it. Every 8 ticks the task gives the CPU back to the parked kernel context, and when no task is runnable the kernel resumes. Finished tasks are reaped with zero leaked frames.
  - **Ring 3 & syscalls (`src/syscall.rs`, `src/gdt.rs`, `src/interrupts.rs`):** user code/data GDT segments laid out for the `SYSCALL`/`SYSRET` STAR MSRs, a `syscall` trampoline that builds the same frame as an interrupt, and the syscalls `write` (fd 1/2 → COM1 + kernel capture buffer, validated against the caller's page tables), `exit`, `yield`, `getpid` and `getticks`. Faults raised in ring 3 (#PF, #GP, #UD, #BP, ...) kill only the faulting task.
  - **ELF64 loader (`src/elf.rs`):** loads static `ET_EXEC` x86_64 images into a user address space (page-aligned `PT_LOAD` segments, RX/RW/NX flags, zeroed BSS, kernel-half and overlapping segments rejected, entry must be mapped and executable).
  - **Smoke test (`SMOKE: task PASS ...`):** two tasks exit with codes 42 and 7 after printing through `write` while spinning, one task is killed by a kernel read (`#PF`, vector 14) and one by `cli` (`#GP`, vector 13); the test verifies output, exit codes, fault vectors, context switches and a zero frame leak.
- **Virtual Memory Manager, Smoke Tests & CI (v0.13.0):**
  - **VMM (`src/vmm.rs`):** 4-level paging abstraction — `Mapper` (`translate`, `map_page` with automatic 1 GiB / 2 MiB huge-page splitting, `map_huge_2m`, `unmap_page` with empty-table reclamation, `protect_page`) and a per-process `AddressSpace` (private empty user half, kernel half shared from the kernel PML4, `map`/`unmap`/`protect`/`translate`/`switch_to`; `Drop` returns all user-half page tables to the PMM).
  - **Headless smoke tests:** the kernel cmdline token `smoke=1` runs VMM checks, DHCP, gateway ping and an OTA manifest check/download before the GUI, prints `SMOKE:` markers to COM1 and powers the VM off. `scripts/smoke_test.py` (`make test-smoke`, `test-smoke-bios`, `test-smoke-tls`) boots the ISO in QEMU under UEFI/BIOS and validates every marker; GitHub Actions runs the UEFI and BIOS tests on every push/PR.
- **Stability, Network & OTA Fixes (v0.12.0):**
  - **Desktop & UI:** centered labels, dock pills, file/editor wrapping and the URL well measure characters instead of bytes (no panics or overflow on non-ASCII text). Only one network job runs at a time (DHCP / Ping / Check / Download), and an explicit DHCP cancel is no longer undone by the boot-time auto-retry.
  - **Memory & Interrupts:** heap blocks keep their real payload size in a 16-byte header, MMIO mapping splits 1 GiB / 2 MiB huge pages, every CPU exception vector is present, ISR calls are 16-byte aligned, and crash output uses a non-blocking emergency console path.
  - **Networking:** IPv4 fragments and malformed lengths are rejected for ICMP/ping/DNS/TCP, DHCP keeps and falls back to the offered lease details, and TCP now uses MSS `1360` with a Go-Back-N retransmit window (up to 8 segments); HTTP accepts empty `204`/`304` bodies.
  - **Drivers:** e1000 checks the MAC valid bit before reading it, PCI bus-master enable preserves the upper command bits, PCnet detects link state via BCR4 and frees low-memory allocations on error, RTL8139 drains TX, recovers from RX overflow and soft-resets on bad headers, VirtIO-Net waits for a free TX slot.
  - **TLS & OTA:** TLS receive-buffer overflow is reported cleanly and long errors truncate on UTF-8 boundaries. The updater now parses `assets[]` (GitHub Releases API and the repo's `releases/latest.json`), prefers the kernel `.elf`, and reads its SHA-256 from `assets[].sha256`, `digest` or top-level `sha256`.
- **Persistent FAT32 Storage in Files & Editor (`src/gui.rs`, `src/fat32.rs`):**
  - When booted from an installed hard disk, **Files** (`New`, `Del`) and **Editor** (`Save` / `Ctrl+S`) persist directly to the FAT32 disk and survive reboots.
  - Added a **`FAT32 Disk`** / **`RamFS (Live)`** indicator in **Files** and `(Disk)` / `(RAM)` save confirmation in **Editor**.
- **Setup-Only ISO & Persistent Hard-Disk Installation (`src/disk.rs`, `src/fat32.rs`, `src/installer.rs`):**
  - `build/rust-os-v0.15.0.iso` acts as the **Rust OS Setup** installer (`cmdline: setup=1`).
  - Includes AHCI SATA + ATA/IDE PIO disk drivers and a pure-Rust MBR + FAT32 (with VFAT LFN) formatter & filesystem.
  - Installs **Limine UEFI + BIOS** bootloaders, `/boot/kernel`, and `/boot/limine/limine.conf` onto a virtual hard disk (`>= 64 MiB`).
  - Once installed, eject the ISO and boot directly from the hard disk; **Network & Update** flashes new ELF kernels directly to `/boot/kernel` on disk and provides a **`Reboot`** button to apply updates across restarts.

- **Pure-GUI Dark Claymorphism + Glassmorphism Desktop:**
  - Direct-to-GUI boot (no text-mode terminal screen on startup).
  - Monochrome obsidian/charcoal and brushed-platinum palette with cached ambient wallpaper, 4x-downsampled frosted blur panels, anti-aliased SDF rounded rectangles, floating top status bar, and centered glass dock.
  - Responsive layout that adapts cleanly to both `1280x800` (UEFI) and `1024x768` (VirtualBox BIOS).
- **Native TLS 1.3 / 1.2 HTTPS Stack (No Proxy Required):**
  - Pure-Rust, `no_std` unbuffered `rustls` (`0.23`) + `rustls-rustcrypto` + `webpki-roots`.
  - Hardware-seeded entropy source (`src/rng.rs`: `RDRAND` when available, `RDTSC`, `PIT`, and `RTC` mixed via SplitMix64) providing the custom `getrandom` v0.4 backend.
  - CMOS Real-Time Clock (`src/rtc.rs`) supplying UTC Unix timestamps for X.509 certificate validity checking.
- **Auto-Detecting Non-Blocking Network Stack:**
  - Full 256-bus PCI scanner (`src/pci.rs`) + unified NIC manager (`src/nic.rs`) supporting:
    - **Intel `e1000` / `e1000e`** (`src/e1000.rs` — VirtualBox PRO/1000, VMware, QEMU, desktops)
    - **AMD `PCnet-PCI II / PCnet-FAST III`** (`src/pcnet.rs` — VirtualBox default for `Other/Unknown (64-bit)`)
    - **Realtek `RTL8139`** (`src/rtl8139.rs` — QEMU, Bochs, classic Realtek hardware)
    - **VirtIO-Net Legacy PCI** (`src/virtio_net.rs` — KVM, Proxmox, QEMU)
  - Non-blocking state machines (`DhcpJob`, `PingJob`, `HttpJob`, `UpdateJob`) so moving the mouse, dragging windows, switching apps, and clicking `Cancel` never freeze during network timeouts or downloads.
  - TCP with MSS advertisement (`1360` B), segmented writes, out-of-order reassembly, Go-Back-N retransmission of unacknowledged segments, SYN/DNS retransmissions, HTTP/1.1 `Content-Length` & `chunked` decoding, and automatic `301`/`302`/`303`/`307`/`308` redirects.
  - Animated 8-dot rotating spinners, gliding indeterminate progress bar, pulsing top-bar `Net` indicator, and `20 FPS` animation cadence while busy.
- **Core Kernel:**
  - Higher-half `x86_64` kernel, custom zero-dependency Limine 11 protocol bindings (`src/limine.rs`), `GDT/TSS` (`IST0` double-fault stack), `IDT`, `8259 PIC`, `PIT` (`100 Hz`), bitmap `PMM`, dynamic coalescing heap (`16/32/64 MiB` depending on installed RAM, `GlobalAlloc`), heap-backed `RamFS`, `PS/2` keyboard (`IRQ1`) & mouse (`IRQ12`).
- **Built-in Apps:**
  - **System** — firmware type, CPU vendor/brand, live physical memory & kernel heap meters, keyboard/mouse/allocation counters.
  - **Files** — file explorer (installed FAT32 disk when booted from disk, `RamFS` live otherwise) with preview pane and `New`, `Edit`, `Del` actions.
  - **Editor** — multiline text editor with cursor and `Ctrl+S` / Save button writing straight back to the active storage (FAT32 disk or `RamFS`).
  - **Calc** — claymorphic calculator with clickable keypad and keyboard input.
  - **Network & Update** — NIC diagnostics (`MAC`, `IP`, `GW`, `DNS`, `TX`/`RX`), `DHCP` & `Ping GW` controls, direct GitHub HTTPS OTA checker (repo `latest.json` by default), SHA-256 verification, and flashing of the kernel ELF to `/boot/kernel` on installed disks.

---

## Project Structure

```text
rust-os/
├── Cargo.toml            # Single source of truth for OS version & TLS deps
├── Cargo.lock            # Locked dependency versions
├── Makefile              # Builds release kernel & hybrid UEFI+BIOS ISO
├── linker-x86_64.ld      # Higher-half kernel linker script
├── limine.conf           # Template config (build generates versioned copy)
├── .cargo/config.toml    # x86_64-unknown-none & getrandom_backend="custom"
├── limine/               # Limine v11.x-binary bootloader & host tool
├── scripts/
│   ├── update_server.py  # Optional local HTTP OTA test server
│   └── smoke_test.py     # Headless QEMU smoke test (UEFI/BIOS, local OTA, FAT32 smoke disk)
├── releases/
│   └── latest.json       # OTA manifest + versioned kernel ELFs used by the default updater URL
├── userland/             # Separate no_std Ring-3 userland crate (sh, hello, echo, cat, ls, crash)
├── build/
│   └── rust-os-v0.15.0.iso
├── CHANGELOG.md          # Detailed release history (v0.1.0 – v0.15.0)
├── README.md             # English documentation (this file)
├── README.fa.md          # Complete Persian guide
└── src/
    ├── main.rs           # Kernel entry point (_start) & subsystem boot
    ├── version.rs        # Single-source-of-truth version constants
    ├── limine.rs         # Custom zero-dep Limine 11 protocol structs
    ├── gdt.rs            # 64-bit GDT & TSS (ring-3 segments, IST0 double-fault stack)
    ├── pic.rs            # 8259 PIC remapping & PIT 100 Hz timer
    ├── interrupts.rs     # IDT, stable global_asm! ISR trampolines, SYSCALL MSRs
    ├── syscall.rs        # syscall instruction entry trampoline & syscall handlers
    ├── task.rs           # Scheduler, parent/child tracking, wait, zombies, per-task fds
    ├── program.rs        # Boot-volume ELF loader for spawn/exec and directory listing
    ├── elf.rs            # Static ELF64 executable loader
    ├── vmm.rs            # 4-level paging: Mapper & AddressSpace
    ├── selftest.rs       # Headless smoke tests (vmm, task, shell, dhcp, ping, ota)
    ├── io.rs             # Port I/O helpers (inb/outb/inw/outw/inl/outl)
    ├── serial.rs         # COM1 serial logger (115200 8N1)
    ├── memory.rs         # Bitmap PMM, dynamic 16/32/64 MiB coalescing heap, MMIO mapper
    ├── ramfs.rs          # Heap-backed in-memory filesystem
    ├── rtc.rs            # CMOS Real-Time Clock (UTC Unix timestamp)
    ├── rng.rs            # RDRAND/RDTSC/PIT/RTC entropy + getrandom backend
    ├── keyboard.rs       # PS/2 keyboard driver (IRQ1, Scancode Set 1)
    ├── mouse.rs          # PS/2 mouse driver (IRQ12, 3-byte packets)
    ├── font.rs           # Anti-aliased DejaVu Sans Mono 10x20 ASCII font
    ├── framebuffer.rs    # Linear framebuffer blitting helpers
    ├── console.rs        # Shared screen & serial logging helpers
    ├── sysinfo.rs        # CPUID detection & VM reboot/shutdown
    ├── pci.rs            # 256-bus PCI enumerator (MMIO & I/O BARs)
    ├── nic.rs            # Auto-detecting unified NIC manager
    ├── e1000.rs          # Intel e1000 / e1000e driver
    ├── pcnet.rs          # AMD PCnet-PCI II / PCnet-FAST III driver
    ├── rtl8139.rs        # Realtek RTL8139 driver
    ├── virtio_net.rs     # VirtIO-Net legacy PCI driver
    ├── net.rs            # Non-blocking ETH/ARP/IPv4/ICMP/UDP/DHCP/DNS/TCP/HTTP
    ├── tls.rs            # Non-blocking rustls TLS 1.3 / 1.2 sans-I/O client
    ├── updater.rs        # GitHub Releases / latest.json OTA updater + SHA-256
    ├── ui/               # Public UI library: Canvas, theme tokens, widgets
    └── gui/              # Dark Clay + Glassmorphism desktop, window manager & apps
```

---

## Prerequisites

On Ubuntu / Debian:

```bash
# Rust toolchain (stable; no nightly required)
rustup target add x86_64-unknown-none
rustup component add rust-src llvm-tools

# Build, ISO, and QEMU tools
sudo apt-get update
sudo apt-get install -y build-essential git xorriso mtools qemu-system-x86 ovmf nasm
```

If `./limine/limine` is not already built in your copy:

```bash
git clone https://github.com/limine-bootloader/limine.git --branch=v11.x-binary --depth=1
make -C limine
```

---

## Build & Run (QEMU)

```bash
# Show exact OS version and output ISO path
make version

# Build release kernel and hybrid UEFI + BIOS ISO
make iso

# Boot in QEMU (UEFI + NAT networking)
make run-uefi

# Boot in QEMU (BIOS + NAT networking)
make run-bios
```

To test a specific network card in QEMU, pass `-device`:
- Intel e1000: `-netdev user,id=net0 -device e1000,netdev=net0`
- AMD PCnet (matches VirtualBox default): `-netdev user,id=net0 -device pcnet,netdev=net0`
- Realtek RTL8139: `-netdev user,id=net0 -device rtl8139,netdev=net0`
- VirtIO-Net: `-netdev user,id=net0 -device virtio-net-pci,netdev=net0`

### Automated Smoke Test (Headless QEMU + CI)

The kernel cmdline token `smoke=1` runs a headless self-test (`src/selftest.rs`) before the GUI starts: VMM self-checks (page mapping, address-space switch, huge-page split, leak check), scheduler/ring-3/syscall/ELF-loader checks (`SMOKE: task PASS ...`), Ring-3 shell checks that load and run the userland ELFs from the boot FAT32 volume (`SMOKE: shell PASS ...`), DHCP, ping to the gateway, then an OTA manifest check and - when the manifest offers a newer version - download + SHA-256 verification + ELF staging in `RamFS` (the smoke test never writes to a disk). Results are printed to COM1 as `SMOKE:` markers and the VM powers off.

```bash
make test-smoke        # UEFI + local update server (offline, deterministic)
make test-smoke-bios   # same flow under BIOS
make test-smoke-tls    # advisory: real GitHub HTTPS manifest (DNS + TLS)
```

`scripts/smoke_test.py` repacks `build/iso_root` into a test ISO with `smoke=1 smoke_manifest=<url>` appended to the Limine cmdline, builds `build/smoke-disk.img` (a 64 MiB raw disk with an MBR and a FAT32 partition holding `/bin/{sh,hello,echo,cat,ls,crash}` and `/hello.txt`), attaches it as an IDE disk (the CD-ROM is forced first in BIOS mode), boots QEMU with user networking (NIC selectable with `--nic e1000|pcnet|rtl8139|virtio`), and fails on any missing/failed marker or timeout. `.github/workflows/ci.yml` runs the UEFI and BIOS smoke tests on every push/PR to `main`, with the live TLS check as an advisory step.

#### Local smoke tests on Windows (no GNU make / WSL required)

Keep the Windows toolchain in one folder (`~/rustos-tools` by default, or set `RUSTOS_TOOLS`):

- `bin/` — `xorriso` (with its MSYS DLLs) and mtools (`mformat`, `mmd`, `mcopy`)
- `qemu/` — QEMU for Windows, unpacked (`qemu-system-x86_64.exe`; optional if QEMU is already on `PATH`)
- `ovmf/` — an unpacked `ovmf-prebuilt` release (`*/x64/code.fd` + `*/x64/vars.fd`)

`limine/limine.exe` is used as the host tool. Then from the repo root:

```bash
python scripts/build_iso.py                           # same ISO as `make iso`
python scripts/smoke_test.py --mode uefi              # builds ISO + UEFI smoke test
python scripts/smoke_test.py --mode bios --skip-build # reuse ISO, BIOS smoke test
python scripts/smoke_test.py --mode uefi --skip-build --js-test
```

`scripts/build_iso.py` mirrors the Makefile `iso` target (kernel and userland build with the gnu toolchain, `build/iso_root`, Limine BIOS install, xorriso). `scripts/smoke_test.py` discovers `~/rustos-tools` (or `RUSTOS_TOOLS`), OVMF under `ovmf/` and QEMU under `qemu/`; override with `--qemu`, `--ovmf-code` and `--ovmf-vars`.

#### Fast local loop

Two things dominate local iterations: the full-LTO release link and the two sequential QEMU boots. Both have a faster path that leaves the `release` profile, `make iso` and CI untouched:

```bash
python scripts/build_iso.py --fast                              # release-fast profile (thin LTO, 16 codegen units)
python scripts/smoke_test.py --mode uefi --skip-build --fast    # UEFI only, reuse the built ISO
python scripts/smoke_test.py --mode both --skip-build --fast    # UEFI + BIOS concurrently
python scripts/smoke_test.py --mode uefi --skip-build --quick   # also skips the fuzz + JS-engine self-tests
```

- `--fast` builds `[profile.release-fast]` (`lto = "thin"`, `codegen-units = 16`, same `panic = "abort"` and opt-level as `release`); the kernel it produces is signed and smoke-tested exactly like the release one.
- `smoke_test.py` chooses `-accel whpx -cpu max` on Windows when the QEMU binary reports WHPX support, `-accel kvm -cpu host` on Linux with `/dev/kvm`, and falls back to `-accel tcg -cpu max` automatically when the first boot never reaches the kernel (`--accel auto|kvm|whpx|tcg` overrides).
- Every mode keeps its own `build/smoke-serial-<mode>.log`, `build/smoke-disk-<mode>.img`, `build/OVMF_VARS_smoke-<mode>.fd` and `build/rust-os-v<ver>-smoke-<mode>.iso`, so UEFI and BIOS runs can overlap (`--mode both` spawns both); `build/smoke-serial.log` still mirrors the newest run.
- `--quick` appends `smoke_quick=1` to the kernel cmdline: the fuzz and JS-engine self-tests print `SMOKE: fuzz SKIP` / `SMOKE: js SKIP`, and the VM timeout drops from 240 s to 120 s.

Measured on the Windows dev box:

| step | release | release-fast |
| --- | --- | --- |
| kernel rebuild after a 1-file edit | 1m34s | 33s |
| full build from scratch (deps + ISO) | 2m27s | 1m59s |
| UEFI boot in QEMU (37 checks) | 13.0s (TCG) | 12.8s (WHPX) |
| UEFI + BIOS smoke, reusing the ISO | ~40s sequential | 21s (`--mode both --skip-build --fast`) |

On this box TCG and WHPX are within noise for the 37-check selftest, so the accelerator switch pays off when emulation is the bottleneck (slower hosts, heavier guest work); `--quick` trims ~0.2s of guest time under WHPX and more under TCG.

#### Selective checks and `scripts/dev.py`

`scripts/smoke_test.py --only a,b` puts `smoke_only=a,b` on the kernel cmdline: the in-kernel self-test runs only those checks, every other one prints `SMOKE: <name> SKIP reason=smoke_only`, and only the selected markers are validated (`SMOKE: DONE pass=N fail=M` is still printed). A `!` prefix excludes, `--only '!slow'` skips `fuzz`, `js` and every network check (group `net`), and `--only-notepadpp` is an alias for `--only notepadpp`. A run without `--only` is unchanged (`SMOKE: DONE pass=43 fail=0`).

`scripts/dev.py` wraps the whole local loop (stdlib only, prints each step, exits non-zero on the first failure):

```bash
python scripts/dev.py check                     # cargo check kernel + userland (gnu toolchain), then build_iso.py --fast
python scripts/dev.py build                     # build_iso.py --fast
python scripts/dev.py test --only win32_gui     # smoke_test.py --mode both --skip-build --only win32_gui
python scripts/dev.py all                       # check -> build -> test
python scripts/dev.py pycheck                   # py_compile every scripts/*.py
```

`test` and `all` forward their extra arguments to `scripts/smoke_test.py` (`--only`, `--quick`, `--fast`, `--js-test`, ...).

---

## Virtual Memory Manager (VMM)

`src/vmm.rs` provides the paging foundation for user-space processes:

- **Flags and CPU helpers:** `PRESENT`, `WRITABLE`, `USER`, `NO_EXECUTE`, `HUGE_PAGE`, ... plus `read_cr3()`, `write_cr3(pml4)` and `invlpg(virt)`.
- **`Mapper`** - operates on a single 4-level page-table tree:
  - `translate(virt)` walks the tables (4 KiB, 2 MiB or 1 GiB leaves) and returns the physical address, leaf flags and page size.
  - `map_page(virt, phys, flags)` maps one 4 KiB page, allocating missing tables and splitting 1 GiB / 2 MiB huge pages automatically (the new mapping replaces the inherited sub-page mapping).
  - `map_huge_2m(virt, phys, flags)`, `protect_page(virt, flags)` and `unmap_page(virt)` (which returns the mapped frame and frees tables that became empty).
- **`AddressSpace`** - one per process: owns a private PML4 whose lower (user) half starts empty, while the upper half is shared by copying the kernel PML4 entries (kernel text, HHDM, heap and MMIO stay mapped after `switch_to()`). `map`, `map_huge_2m`, `unmap`, `protect` and `translate` only accept user-half addresses and always set `USER` on leaves. `Drop` returns all user-half page tables to the PMM; leaf frames belong to the caller and are handed back by `unmap`.

The headless smoke test exercises all of the above on real page tables (`SMOKE: vmm PASS ...`).

---

## Multitasking, Ring 3, Syscalls & ELF64 Loader

- **`src/task.rs`** - preemptive round-robin scheduler for up to 8 user tasks. Each task owns an `AddressSpace` (loaded into CR3 on switch), a zeroed 16 KiB kernel stack and a 16-page user stack (`0x6FFF0000..0x70000000`, writable + non-executable). Switching is done entirely by returning a different `InterruptFrame` pointer from `interrupt_dispatch`: the ISR and syscall stubs load `rsp` from the return value, pop the frame and `iretq`. The kernel context (boot thread) is parked in `kernel_frame` while tasks run; every 8 timer ticks the running task hands the CPU back for one slice so the kernel can make progress, and when no task is runnable the kernel frame is resumed. `reap_finished()` frees every user leaf frame (`AddressSpace::unmap_all`), lets `Drop` return the page tables and deallocates the kernel stack.
- **`src/gdt.rs` / `src/interrupts.rs`** - GDT layout `0x08` kernel code, `0x10` kernel data, `0x18` user data (`0x1B`), `0x20` user code (`0x23`), `0x28` TSS; the TSS `rsp0` is updated on every task switch. `init_syscall()` sets EFER.SCE, STAR (`0x10 << 48 | 0x08 << 32`), LSTAR = `syscall_entry` and SFMASK = `0x700` (clears IF/TF/DF). Exceptions taken with `CS & 3 == 3` kill only the faulting task; ring-0 exceptions still halt the machine with diagnostics.
- **`src/syscall.rs`** - ABI: `rax` = syscall number, `rdi`/`rsi`/`rdx`/`r10` = arguments, result in `rax` (`rcx`/`r11` clobbered by `syscall`). Syscalls: `1 write(fd, buf, len)` (fd 1/2 → COM1 and a 512-byte kernel capture buffer, up to 128 bytes per call, buffer validated page by page in the caller's address space), `2 exit(code)`, `3 yield()`, `4 getpid()`, `5 getticks()`, plus the Step 4 process/file calls listed below; unknown numbers return `u64::MAX`.
- **`src/elf.rs`** - `load(image, space)` accepts static `ET_EXEC` x86_64 ELF64 files: checks the header and program headers, requires page-aligned `PT_LOAD` segments in the user half with `p_filesz <= p_memsz`, allocates and zeroes one frame per page, copies the file-backed part, maps pages with `WRITABLE` / `NO_EXECUTE` from `p_flags`, rejects overlapping segments and verifies the entry point is mapped, user-accessible and executable.

The smoke test runs `SMOKE: task PASS ...` (ELF validation, two tasks with exit codes 42 and 7 printing via `write` while spinning, a task killed by `#PF` and one by `#GP`, zero leaked frames).

---

## Processes, File Syscalls & Userland Shell (v0.15.0)

- **Process lifecycle (`src/task.rs`)** - each task stores its parent. `wait(pid)` blocks the parent until a matching child exits or faults (`pid = 0` waits for any child); the status (`exit code`, or `1 << 63 | vector` for a fault) is written into the parent's saved syscall frame and the parent becomes ready. A collected child is freed by `reap_collected()` at the next safe point (timer tick, syscall, spawn) so long scripts never exhaust the 8 task slots; uncollected zombies stay until the parent waits or exits (then become orphans reaped by the kernel). `exec` loads the new ELF into a fresh `AddressSpace`, switches CR3, frees the old space and closes file descriptors; on error the caller is untouched.
- **Program loader (`src/program.rs`)** - `BOOT_VOLUME` is the FAT32 volume mounted at boot; `prepare` builds the argv block and user stack (`rdi = argc`, `rsi = argv`), `spawn_path`/`spawn_path_named` and `exec_path` load static ELFs for syscalls 6/7, and `list_dir_text` powers `readdir`.
- **Syscalls (`src/syscall.rs`)** - `6 exec(path_ptr, path_len, argv_ptr, argc)`, `7 spawn(...) -> pid`, `8 wait(pid) -> status` (`u64::MAX` on error), `9 open(path, len, flags) -> fd` (fds 3..=6 per task), `10 read(fd, buf, len)` (fd 0 drains COM1 RX, files read from `open`), `11 close(fd)` and `12 readdir(path, len, buf, cap)` (newline-separated text, directories end with `/`). `argv` is an array of `{ ptr: u64, len: u64 }` in user memory (up to 16 arguments × 256 bytes; paths up to 255 bytes, must start with `/`). COM1 RX is buffered in a ring drained by the timer IRQ (`src/serial.rs`).
- **Userland (`userland/`)** - a separate `no_std` Rust crate (own `linker.ld`, static ELFs at `0x400000`) with a small runtime (syscall wrappers, `print`/`eprint`, `_start` → `user_main(argc, argv)`) and six programs: `sh`, `hello`, `echo`, `cat`, `ls`, `crash`. `sh -c "<script>"` splits on `;` and newlines; builtins are `echo`, `help`, `pid`, `exit [code]` and `exec <program> [args...]`; other commands resolve to `/bin/<cmd>` (or an absolute path) and run with `spawn` + `wait`, printing `FAULT vector=N`, `exit N` or load errors and continuing. Without `-c`, `sh` shows an interactive `rust-os> ` prompt on COM1. The Makefile's `userland` target builds the binaries (link flags passed via `RUSTFLAGS`), `make iso` bundles them as Limine `user:*` modules and the installer copies them to `/bin/*` on the installed FAT32 volume.
- **Smoke test (`SMOKE: shell PASS ...`)** - `scripts/smoke_test.py` attaches a 64 MiB FAT32 smoke disk as an IDE disk and the kernel runs three `sh -c` scripts: builtins, spawned children, `cat /hello.txt`, `ls /`, `ls /bin`, a faulting `/bin/crash` followed by `echo AFTER:CRASH`, a missing-file error, `exec /bin/echo EXEC:OK` replacing the shell, and `exec /bin/nope; echo STILL:ALIVE` keeping the shell alive — checking output order, exit status and zero leaked frames. The smoke test requires `SMOKE: shell PASS` and a minimum of 7 passes (6 for the live TLS run).

---

## Running in Oracle VirtualBox

1. Click **New** in VirtualBox.
2. Set **Type:** `Other`, **Version:** `Other/Unknown (64-bit)` *(important: do NOT choose 32-bit, or Limine will report `This CPU does not support 64-bit mode`)*.
3. Allocate at least **512 MiB RAM** (1024 MiB recommended).
4. Set **Video Memory** to **32–64 MiB** (default works for `1024x768`).
5. Under **Network → Adapter 1**, keep **NAT** enabled. All default VirtualBox adapters (**PCnet-FAST III**, **PCnet-PCI II**, and **Intel PRO/1000**) are auto-detected.
6. Create/attach a virtual hard disk (**>= 64 MiB**, e.g. 512 MiB–1 GiB), attach `build/rust-os-v0.15.0.iso` to the Optical Drive, and start the VM.
7. In the **Rust OS Setup** window, select the hard disk and click **Install OS**. Once complete, eject the ISO from the Optical Drive and click **Reboot Now** to boot directly from the hard disk.
8. Optional: Check **System → Enable EFI** if you want UEFI `1280x800` instead of BIOS `1024x768`.

---

## Using the Desktop & Built-in Apps

- **Top Status Bar:** Shows `Rust OS v0.15.0`, uptime clock (`MM:SS`), live `Net` dot (pulses during DHCP, solid sage green when online), free RAM, and the `Menu` button.
- **Centered Dock:** Quick toggles for `Apps`, `System`, `Files`, `Editor`, `Calc`, and `Update`.
- **Window Controls:** Drag titlebar to move, click `●` (grey) to maximize/restore, click `●` (muted rose) to close.
- **Keyboard Shortcuts:**
  - `Esc` closes the menu popup (or top window if menu is closed).
  - `Ctrl+S` inside **Editor** saves immediately to the active storage (FAT32 disk when installed, `RamFS` otherwise).
  - `Enter` inside the **Update** URL field triggers a non-blocking update check.
  - Only one network job runs at a time: starting DHCP, Ping, Check or Download stops a conflicting job or is rejected while another transfer is running.
- **Menu Actions:** Launch any app, **Reboot**, or **Shutdown** (QEMU/VirtualBox ACPI power-off).

---

## UI Library (`src/ui/`)

The desktop's Dark Clay + Frosted Glass toolkit is a documented, crate-public module under `src/ui/` (the GUI and apps consume it directly instead of reaching into drawing internals):

- **`geometry`** — integer `Rect` layout plus pure hit-test helpers (`Rect::contains`, `Rect::inset`, `Rect::split_row`/`split_col`, `hit_circle`, `hit_rect`).
- **`theme`** — palette tokens (`CLAY_TOP`, `CLAY_ACTIVE_TOP`, `CLAY_WELL`, `PEARL_TOP`, `GLASS_TINT`, `TEXT_PRIMARY`, `STATUS_SAGE`, `SEL_BG`, ...), metrics (`TOPBAR_H`, `DOCK_H`, `TITLEBAR_H`) and color math (`rgb`, `blend`, `rounded_rect_alpha`).
- **`canvas`** — the `Canvas` drawing surface (formerly the internal `Compositor`): SDF rounded rectangles, frosted-glass blur, soft shadows, clay surfaces, recessed wells, progress bars, spinners, shaped/RTL text with span recording, and cursor sprites.
- **`widgets`** — reusable widgets built on `Canvas`:
  - `Button::new(rect, label).kind(ButtonKind::Pearl).draw(&mut canvas)` (Clay, Pearl, Danger, Muted, Active styles)
  - `draw_toggle(canvas, rect, on, focused)` and pure `toggle_knob_rect(rect, on)`
  - `draw_list_row(canvas, rect, selected, hovered)` and `list_row_rect(list, index, stride, height, inset)`
  - `draw_text_field(canvas, &mut field, rect, focused, show_caret, placeholder)` over a `TextField`
  - `draw_glass_panel(...)` and `draw_window_chrome(canvas, rect, title, active, alpha, radius)`
  - pure `window_controls(rect)` / `window_control_hit(rect, x, y)` for the close/maximize dots
- **`text_input`** — `TextField` editing state (caret, selection, clipboard, UTF-8-safe input).
- **`selection`** — `TextSpan` recording and `GlobalSelection`.
- **`motion`** — integer `ease_out_cubic`, `progress` and `RectAnim` transitions.

```rust
use crate::ui::{Button, ButtonKind, Canvas, Rect};

let mut canvas = Canvas::new(1280, 800);
canvas.reset_frame();
Button::new(Rect::new(16, 16, 96, 28), "Open")
    .kind(ButtonKind::Pearl)
    .draw(&mut canvas);
```

The module docs (`src/ui/mod.rs`) describe each layer, and the headless self-test `SMOKE: ui_widgets` validates the pure layout/hit-test helpers plus an off-screen render of every widget.

---

## Ring-3 GUI Apps

Ring-3 tasks with the `gui` capability can open real on-screen windows managed by the kernel window manager (`src/window.rs`). Each window owns a page-backed shared pixel surface mapped into the task; the desktop compositor draws visible task windows with the same glass/clay chrome as the built-in apps (above built-in apps, below the dock), and mouse/keyboard input is delivered per window as events.

- **Capability:** every window syscall requires `CAP_GUI` (`1 << 11`, spelled `gui`/`window`/`display` in `parse_caps`). A task without it gets `ERR_CAP_DENIED`.
- **Syscalls** (numbers follow the vault block, see `src/syscall.rs`):

| # | name | signature | description |
|---|---|---|---|
| 51 | `win_create` | `(title_ptr, title_len, w, h) -> wid \| u64::MAX` | Creates an `w x h` content window, allocates + maps its surface and focuses it. Limits: title ≤ 48 B, content 8..=1280 × 8..=1024, surface ≤ 4 MiB. |
| 52 | `win_surface` | `(wid, info_ptr) -> 0 \| u64::MAX` | Writes 4 LE u64s `[ptr, byte_len, width, height]` for the window's back buffer. |
| 53 | `win_present` | `(wid) -> 0 \| u64::MAX` | Atomically copies the back buffer into the kernel's front buffer and schedules a repaint. |
| 54 | `win_close` | `(wid) -> 0 \| u64::MAX` | Destroys the window, unmaps and frees its surface. |
| 55 | `win_title` | `(wid, title_ptr, title_len) -> 0 \| u64::MAX` | Replaces the title-bar text (≤ 48 B). |
| 56 | `win_poll` | `(wid, events_ptr, max) -> count \| u64::MAX` | Drains up to `max` (≤ 64) queued events; `0` means the queue is empty. |

- **Window management (kernel side):** drag the title bar to move; drag an edge or corner (6 px band) to resize (minimum content size 160×120, clamped to the screen and the surface budget); click the maximize dot or double-click the title bar to maximize/restore (maximize fills the screen minus the title bar); click the close dot to queue `EV_CLOSE`. Closing the task — or a crash — tears its windows down automatically.
- **Resize notification:** a size change (edge drag, maximize, restore) allocates a new surface, remaps it into the task and queues an `EV_RESIZE` event with the new width/height and a maximized flag. The old mapping is unmapped and freed, so the app must call `win_surface` again after `EV_RESIZE` before painting.
- **Double buffering:** the surface returned by `win_surface` is the task's single **back buffer**. `win_present` snapshots it into the kernel's **front buffer**, which is the only buffer the compositor blits — so a compose never shows a partially drawn frame (one app buffer plus one kernel-presented copy).

### `WinEvent` layout

`win_poll` returns 24-byte, little-endian events (identical in kernel `window::WinEvent` and userland `user::WinEvent`):

| offset | size | field | meaning |
|---|---|---|---|
| 0 | 4 | `kind` | 0 none, 1 mouse move, 2 mouse down, 3 mouse up, 4 key down, 5 key up, 6 close request, 7 resize |
| 4 | 4 | `buttons` | mouse buttons held: bit 0 left, bit 1 right, bit 2 middle |
| 8 | 4 | `x` | content-relative x for mouse events; new width for `EV_RESIZE` |
| 12 | 4 | `y` | content-relative y for mouse events; new height for `EV_RESIZE` |
| 16 | 4 | `key` | unicode scalar for key events, button bit for mouse, `1` when a resize made the window maximized else `0` |
| 20 | 4 | `pad` | reserved, 0 |

Content coordinates are relative to the content origin `(win.x, win.y + TITLEBAR_H)` (`TITLEBAR_H = 38`). A mouse press in the content is followed by moves and the release on the same window (pointer capture); title-bar presses, edge drags and the control dots are handled by the window manager only. Key events go to the focused window.

### Userland API and `/bin/guihello`

The `user` crate wraps the syscalls: `win_create(title, w, h) -> Result<u64>`, `win_surface(wid) -> Result<WinSurface{ptr, len, width, height}>`, `win_present(wid)`, `win_close(wid)`, `win_title(wid, title)`, `win_poll(wid, &mut [WinEvent])`, plus `WinEvent` (`maximized()`), `WIN_EV_*`, `WIN_BTN_LEFT` and `CAP_GUI`.

`/bin/guihello` (`userland/src/bin/guihello.rs`) is the reference app: a 320×200 window with a click counter, hover button, last-key display, size readout and close-on-dot exit. On `WIN_EV_RESIZE` it re-fetches the surface with `win_surface` and repaints its layout at the new size; it logs `guihello: ready/click=N/key=K/resize=WxH max=M/closing` to the console. Add `guihello /bin/guihello` to `/etc/services` to start it at boot.

The headless self-test `SMOKE: gui_app` (`src/selftest/gui_app.rs`) covers create/surface/title, synthetic click and key delivery, a corner-drag resize (384×240: new surface size and repaint), maximize/restore (screen-clamped size and restored rect), close/cleanup on task exit and the `CAP_GUI` denial.

---

## Direct GitHub HTTPS OTA Updates & Local Test Server

### 1. Direct GitHub HTTPS OTA (Default)
Open **Update** from the dock. Once `Net` is online, the default URL is the repository's OTA manifest on `main`:

```text
https://raw.githubusercontent.com/Arvinb1386/rust-os/main/releases/latest.json
```

Click **Check**. Rust OS performs a real **TLS 1.3 / 1.2** handshake verified against `webpki-roots` and the CMOS RTC clock, fetches the JSON manifest, and compares its `tag_name` against the running version in `Cargo.toml`.

- Clicking **Check** while loading turns it into **Cancel**.
- The **Download** button activates automatically when a newer release includes a downloadable binary asset. The manifest may be the repo's `releases/latest.json` or the GitHub Releases API response: both `assets[]` entry formats are understood, the kernel `.elf` is preferred, and its checksum is read from `assets[].sha256`, `digest` (`sha256:...`), or a top-level `sha256`.
- Downloaded files are checked with pure-Rust **SHA-256** when the manifest provides one; a mismatch aborts the update. Kernel ELF downloads are written to `/boot/kernel` on an installed FAT32 disk (with a **Reboot** button), and non-ELF files are staged into `RamFS` as `update-vX.Y.Z.txt`.

### 2. Testing with the Included Local HTTP Server
If you want to test full manifest → download → SHA-256 verification locally (even offline):

```bash
python3 scripts/update_server.py 8000 0.13.1 target/x86_64-unknown-none/release/kernel
```

Then type `http://10.0.2.2:8000/latest.json` into the **Update** window URL well, click **Check**, and click **Download**. When booted from an installed hard disk, `/boot/kernel` is flashed on disk and a **Reboot** button appears.

---

## Verified Boot & Binary Signing

The build signs the kernel ELF and every userland ELF/PE binary with Ed25519 (trailer: `<payload> <64-byte signature> <"RUSTOSIG">`). At boot the kernel verifies its own Limine-loaded image, logs `[ OK ] verified boot: kernel signature ok`, and panics if it is unsigned or tampered. `spawn`/`exec` reject unsigned (`unsigned-binary`) or tampered (`bad-signature`) userland programs. The headless smoke suite covers both paths in `SMOKE: signing PASS ...`.

The development key pair lives in `keys/dev.ed25519` and `keys/dev.ed25519.pub`; the matching public key is baked into `src/verify.rs`. Signing/verification helper: `python scripts/sign_binary.py sign|verify|ensure <file>`. See [docs/verified-boot.md](docs/verified-boot.md) for the trust model and limits (UEFI Secure Boot / Limine are not covered).

---

## Versioning Rules

`Cargo.toml` is the **single source of truth**:
- `src/version.rs` reads `env!("CARGO_PKG_VERSION")` at compile time.
- `Makefile` reads `Cargo.toml` to generate `build/rust-os-v$(VERSION).iso` and `boot/limine/limine.conf` (`/Rust OS v$(VERSION)`).

To bump a release, change `version = "X.Y.Z"` in `Cargo.toml` and run `make iso`.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `PANIC: limine: This CPU does not support 64-bit mode` | VirtualBox VM configured as 32-bit | Switch VM **Version** to `Other/Unknown (64-bit)` and enable VT-x/AMD-V. |
| `Error: TLS: invalid peer certificate: UnknownIssuer` | Corporate/VPN/sandbox MITM proxy CA is intercepting TLS | Disable TLS interception or test on a direct NAT connection; production builds trust standard `webpki-roots`. |
| `Error: TCP connect timeout` on `10.0.2.2:8000` | No server is listening on host port `8000` | Run `python3 scripts/update_server.py 8000 0.13.1`, or click **Reset** to restore the GitHub raw manifest URL. |
| VirtualBox BIOS resolution looks smaller (`1024x768`) | Standard BIOS mode default | Enable **System → Enable EFI** in VirtualBox for `1280x800`. |
| `rust-os` shows `Unsupported PCI NIC (xxxx:yyyy)` | Virtual adapter is not one of the 4 implemented drivers | Switch VirtualBox Network Adapter Type to `PCnet-FAST III` or `Intel PRO/1000 MT Desktop`. |

---

## Known Limitations & Roadmap

- **Bitmap font coverage:** `src/font.rs` (`9x18` anti-aliased bitmaps) renders ASCII `0x20..=0x7E` plus Persian/Arabic Presentation Forms-B letters, lam-alef ligatures, ZWNJ-free shaped text, and Persian/Arabic digits (`۰..۹`, `٠..٩`). Other scripts still fall back to `?`; non-ASCII release notes are filtered to ASCII cleanly.
- **ISO is setup-only:** `build/rust-os-v0.15.0.iso` boots straight into the **Rust OS Setup** installer; to use the desktop you must install to a hard disk (or boot an already-installed disk). Without an installed disk, **Files** / **Editor** fall back to in-memory `RamFS`.
- **No hardware-validated test suite:** behaviour is verified by building the release kernel; QEMU/VirtualBox runs are still needed to exercise networking, TLS and OTA end to end.
- **User-space is still minimal:** the scheduler, ring-3 mode, syscalls, ELF64 loader, `exec`/`spawn`/`wait`, file calls and a small Ring-3 shell with six utilities (`sh`, `hello`, `echo`, `cat`, `ls`, `crash`) run from the FAT32 boot volume and are covered by the smoke test; the desktop GUI and apps still run in ring 0, and the shell has no pipes, redirection or quoting yet.
- **Future ideas:**
  - `ext2`/exFAT or multi-volume support beyond the single FAT32 system volume.
  - Shell pipes, redirection, quoting and more utilities (e.g. `mkdir`, `rm`, `cp`) on top of `open`/`read`/`close`/`readdir`.
  - Audio driver (`AC97` / `Intel HDA`).
  - Hardware-accelerated or partial-dirty-region GUI compositing.
