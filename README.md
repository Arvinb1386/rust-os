# Rust OS

A modern, direct-to-GUI `x86_64` operating system built from scratch in **Rust** (`no_std` + `alloc`), booted via **Limine 11** (hybrid **UEFI + BIOS** ISO).

## Features (v0.6.0)
- **Dark Claymorphism + Glassmorphism Desktop:** Monochrome obsidian & brushed-platinum theme with cached ambient wallpaper, frosted box-blur panels, anti-aliased SDF rounded rectangles, floating top status bar (with live `Net` indicator), and centered glass dock.
- **Networking & OTA Updater:**
  - PCI bus scanner (`src/pci.rs`) + polling **Intel `e1000` (`82540EM`)** NIC driver (`src/e1000.rs`) compatible with QEMU & VirtualBox.
  - Zero-dependency stack (`src/net.rs`): Ethernet II, ARP, IPv4, ICMP (`ping`), UDP, DHCP client, DNS resolver, TCP HTTP/1.0 GET.
  - **Network & Update** GUI app (`src/updater.rs`): checks `latest.json`, verifies **SHA-256**, and stages downloaded packages into `RamFS`.
- **Built-in Apps:** System Monitor, Files (RamFS explorer with New/Edit/Del), Text Editor (`Ctrl+S` save), Claymorphic Calculator, and Network & Update.
- **Core Kernel:** Higher-half `x86_64`, `GDT/TSS` (`IST0`), `IDT`, `8259 PIC`, `PIT` (`100 Hz`), bitmap `PMM`, `32 MiB` coalescing heap (`GlobalAlloc`), heap-backed `RamFS`.
- **Strict Versioning:** Single source of truth in `Cargo.toml`, synced across the kernel, Limine menu, and versioned ISO filenames (`build/rust-os-vX.Y.Z.iso`).

## Build & Run
Prerequisites: Rust (`x86_64-unknown-none`), `qemu-system-x86_64`, `xorriso`, `ovmf`, and `limine` (`v11.x-binary` cloned into `./limine`).

```bash
make version     # Show exact OS version and ISO output path
make iso         # Build release kernel & hybrid UEFI+BIOS ISO
make run-uefi    # Boot in QEMU (UEFI + Intel e1000 NAT)
make run-bios    # Boot in QEMU (BIOS + Intel e1000 NAT)
```

## Testing In-OS HTTP OTA Updates
1. Start the included update server on your host machine:
   ```bash
   python3 scripts/update_server.py 8000 0.6.1
   ```
2. Boot **Rust OS** in QEMU or VirtualBox (default NAT network + Intel `PRO/1000 MT Desktop` adapter).
3. Open **Update** from the dock, confirm `http://10.0.2.2:8000/latest.json`, click **Check**, then **Download**.
   *(Because `.iso` images are read-only, downloaded packages are SHA-256 verified and staged into `RamFS` for inspection in the Files app.)*

## VirtualBox Notes
Create a **64-bit** VM (`Other/Unknown (64-bit)`), allocate at least **512 MiB RAM**, keep Network set to **NAT** with adapter **Intel PRO/1000 MT Desktop (82540EM)**, and attach `build/rust-os-v0.6.0.iso`.
