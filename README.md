# Rust OS

A modern, direct-to-GUI `x86_64` operating system built from scratch in **Rust** (`no_std` + `alloc`), booted via **Limine 11** (hybrid **UEFI + BIOS** ISO).

## Features (v0.5.0)
- **Dark Claymorphism + Glassmorphism Desktop:** Monochrome obsidian & brushed-platinum theme with cached ambient wallpaper, real frosted box-blur panels, anti-aliased SDF rounded rectangles, floating top status bar, and centered glass dock.
- **Built-in Apps:** System Monitor, Files (RamFS explorer with New/Edit/Del), Text Editor (`Ctrl+S` save), and Claymorphic Calculator.
- **Core Kernel:** Higher-half `x86_64`, `GDT/TSS` (dedicated `IST0` double-fault stack), `IDT`, `8259 PIC`, `PIT` timer (`100 Hz`), bitmap `PMM`, `32 MiB` coalescing heap (`GlobalAlloc`), heap-backed `RamFS`.
- **Input:** Interrupt-driven PS/2 keyboard (`IRQ1`) and PS/2 mouse (`IRQ12`).
- **Strict Versioning:** Single source of truth in `Cargo.toml`, synced across the kernel, Limine menu, and versioned ISO filenames (`build/rust-os-vX.Y.Z.iso`).

## Build & Run
Prerequisites: Rust (`x86_64-unknown-none` target), `qemu-system-x86_64`, `xorriso`, `ovmf`, and `limine` (`v11.x-binary` cloned into `./limine`).

```bash
make version     # Show exact OS version and ISO output path
make iso         # Build release kernel & hybrid UEFI+BIOS ISO
make run-uefi    # Boot in QEMU (UEFI)
make run-bios    # Boot in QEMU (BIOS)
```

For **VirtualBox**, create a **64-bit** VM (`Other/Unknown (64-bit)`), allocate at least **512 MiB RAM**, and attach `build/rust-os-vX.Y.Z.iso` as the optical drive.
