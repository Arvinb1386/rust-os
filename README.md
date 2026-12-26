# Rust OS

A modern, direct-to-GUI `x86_64` operating system built from scratch in **Rust** (`no_std` + `alloc`), booted via **Limine 11** (hybrid **UEFI + BIOS** ISO).

## Features (v0.8.0)
- **Dark Claymorphism + Glassmorphism Desktop:** Monochrome obsidian & brushed-platinum theme with cached ambient wallpaper, frosted box-blur panels, anti-aliased SDF rounded rectangles, floating top status bar (with pulsing/live `Net` indicator), and centered glass dock.
- **Auto-Detecting Non-Blocking Networking & OTA Updater:**
  - Full 256-bus PCI scanner (`src/pci.rs`) + unified NIC manager (`src/nic.rs`) supporting:
    - **Intel `e1000` / `e1000e`** (`src/e1000.rs` — VirtualBox PRO/1000, VMware, QEMU, desktops)
    - **AMD `PCnet-PCI II / PCnet-FAST III`** (`src/pcnet.rs` — VirtualBox default for `Other/Unknown (64-bit)`)
    - **Realtek `RTL8139`** (`src/rtl8139.rs` — QEMU, Bochs, classic Realtek hardware)
    - **VirtIO-Net Legacy PCI** (`src/virtio_net.rs` — KVM, Proxmox, QEMU)
  - Non-blocking state-machine stack (`src/net.rs`): Ethernet II, ARP, IPv4, ICMP (`PingJob`), UDP, auto-retry DHCP client (`DhcpJob`), DNS resolver, and TCP HTTP/1.0 GET (`HttpJob`) — zero UI freezes during timeouts or downloads.
  - **Network & Update** GUI app (`src/updater.rs`): displays active driver (or exact unsupported PCI `vendor:device` ID), shows animated rotating spinners + gliding indeterminate progress bar + live stage text, supports cancelling pending operations, checks `latest.json`, verifies **SHA-256**, and stages downloaded packages into `RamFS`.
- **Built-in Apps:** System Monitor, Files (RamFS explorer with New/Edit/Del), Text Editor (`Ctrl+S` save), Claymorphic Calculator, and Network & Update.
- **Core Kernel:** Higher-half `x86_64`, `GDT/TSS` (`IST0`), `IDT`, `8259 PIC`, `PIT` (`100 Hz`), bitmap `PMM`, `32 MiB` coalescing heap (`GlobalAlloc`), heap-backed `RamFS`.
- **Strict Versioning:** Single source of truth in `Cargo.toml`, synced across the kernel, Limine menu, and versioned ISO filenames (`build/rust-os-vX.Y.Z.iso`).

## Build & Run
Prerequisites: Rust (`x86_64-unknown-none`), `qemu-system-x86_64`, `xorriso`, `ovmf`, and `limine` (`v11.x-binary` cloned into `./limine`).

```bash
make version     # Show exact OS version and ISO output path
make iso         # Build release kernel & hybrid UEFI+BIOS ISO
make run-uefi    # Boot in QEMU (UEFI + NAT)
make run-bios    # Boot in QEMU (BIOS + NAT)
```

## Testing In-OS HTTP OTA Updates
1. Start the included update server on your host machine:
   ```bash
   python3 scripts/update_server.py 8000 0.8.1
   ```
2. Boot **Rust OS** in QEMU or VirtualBox (default NAT network — works automatically with **PCnet**, **Intel PRO/1000**, **RTL8139**, and **VirtIO-Net**).
3. Open **Update** from the dock, confirm `http://10.0.2.2:8000/latest.json`, click **Check**, then **Download**.
   *(Because `.iso` images are read-only, downloaded packages are SHA-256 verified and staged into `RamFS` for inspection in the Files app.)*

## VirtualBox Notes
Create a **64-bit** VM (`Other/Unknown (64-bit)`), allocate at least **512 MiB RAM**, keep Network set to **NAT** (any of **PCnet-FAST III**, **PCnet-PCI II**, or **Intel PRO/1000** is auto-detected!), and attach `build/rust-os-v0.8.0.iso`.
