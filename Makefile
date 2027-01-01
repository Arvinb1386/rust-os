VERSION       := $(shell awk -F'"' '/^version =/{print $$2; exit}' Cargo.toml)
KERNEL_ELF    := target/x86_64-unknown-none/release/kernel
ISO_NAME      := build/rust-os-v$(VERSION).iso
ISO_ROOT      := build/iso_root
LIMINE_DIR    := limine
OVMF_CODE     := /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS_SRC := /usr/share/OVMF/OVMF_VARS_4M.fd
OVMF_VARS     := build/OVMF_VARS.fd
PYTHON        ?= python3
OTA_MANIFEST  := https://raw.githubusercontent.com/Arvinb1386/rust-os/main/releases/latest.json

# Ring-3 userland programs (built as separate static ELF binaries from userland/).
# Their link flags are passed through RUSTFLAGS because the kernel's
# .cargo/config.toml would otherwise leak -Tlinker-x86_64.ld into userland.
USERLAND_DIR      := userland
USERLAND_ELF_DIR  := $(USERLAND_DIR)/target/x86_64-unknown-none/release
USERLAND_BINS     := sh hello echo cat ls crash rm cp touch init svc idle wget beep reg sandbox vault sysfuzz guihello
PE_BINS           := pehello.exe regtest.exe pefile.exe pegui.exe dlltest.exe pethreads.exe pecrt.exe pehttp.exe pecom.exe pecrypto.exe peuictl.exe peseh.exe
DLL_BINS          := hello.dll
USERLAND_RUSTFLAGS := -C relocation-model=static -C link-arg=-Tlinker.ld -C link-arg=-nostdlib -C link-arg=-z -C link-arg=max-page-size=0x1000

.PHONY: all version kernel userland iso run run-uefi run-bios run-headless test-smoke test-smoke-bios test-smoke-tls clean

all: iso

version:
	@echo "Rust OS v$(VERSION) -> $(ISO_NAME)"

kernel:
	cargo build --release

userland:
	cd $(USERLAND_DIR) && RUSTFLAGS='$(USERLAND_RUSTFLAGS)' cargo build --release

iso: kernel userland
	$(PYTHON) scripts/sign_binary.py ensure $(KERNEL_ELF)
	for b in $(USERLAND_BINS); do $(PYTHON) scripts/sign_binary.py ensure $(USERLAND_ELF_DIR)/$$b; done
	rm -rf $(ISO_ROOT)
	mkdir -p $(ISO_ROOT)/boot/limine $(ISO_ROOT)/EFI/BOOT $(ISO_ROOT)/boot/bin
	cp -v $(KERNEL_ELF) $(ISO_ROOT)/boot/kernel
	for b in $(USERLAND_BINS); do cp -v $(USERLAND_ELF_DIR)/$$b $(ISO_ROOT)/boot/bin/$$b; done
	$(PYTHON) scripts/make_pe_exe.py $(ISO_ROOT)/boot/bin/pehello.exe
	$(PYTHON) scripts/make_reg_exe.py $(ISO_ROOT)/boot/bin/regtest.exe
	$(PYTHON) scripts/make_file_exe.py $(ISO_ROOT)/boot/bin/pefile.exe
	$(PYTHON) scripts/make_gui_exe.py $(ISO_ROOT)/boot/bin/pegui.exe
	$(PYTHON) scripts/make_dll_exe.py $(ISO_ROOT)/boot/bin/hello.dll $(ISO_ROOT)/boot/bin/dlltest.exe
	$(PYTHON) scripts/make_thread_exe.py $(ISO_ROOT)/boot/bin/pethreads.exe
	$(PYTHON) scripts/make_crt_exe.py $(ISO_ROOT)/boot/bin/pecrt.exe
	$(PYTHON) scripts/make_winsock_exe.py $(ISO_ROOT)/boot/bin/pehttp.exe
	$(PYTHON) scripts/make_com_exe.py $(ISO_ROOT)/boot/bin/pecom.exe
	$(PYTHON) scripts/make_crypto_exe.py $(ISO_ROOT)/boot/bin/pecrypto.exe
	$(PYTHON) scripts/make_ui_exe.py $(ISO_ROOT)/boot/bin/peuictl.exe
	$(PYTHON) scripts/make_seh_exe.py $(ISO_ROOT)/boot/bin/peseh.exe
	$(PYTHON) scripts/sign_binary.py sign $(ISO_ROOT)/boot/bin/pehello.exe $(ISO_ROOT)/boot/bin/regtest.exe $(ISO_ROOT)/boot/bin/pefile.exe $(ISO_ROOT)/boot/bin/pegui.exe $(ISO_ROOT)/boot/bin/dlltest.exe $(ISO_ROOT)/boot/bin/pethreads.exe $(ISO_ROOT)/boot/bin/pecrt.exe $(ISO_ROOT)/boot/bin/pehttp.exe $(ISO_ROOT)/boot/bin/pecom.exe $(ISO_ROOT)/boot/bin/pecrypto.exe $(ISO_ROOT)/boot/bin/peuictl.exe $(ISO_ROOT)/boot/bin/peseh.exe $(ISO_ROOT)/boot/bin/hello.dll
	python3 -c 'import struct,subprocess,os; img="/tmp/limine_mbr_tpl.img"; open(img,"wb").truncate(32*1024*1024); f=open(img,"r+b"); f.seek(0x1BE); f.write(struct.pack("<B3sB3sII",0x80,b"\xfe\xff\xff",0x0C,b"\xfe\xff\xff",2048,63488)); f.seek(0x1FE); f.write(b"\x55\xAA"); f.close(); subprocess.run(["mformat","-i",img+"@@1048576","-F","::"],check=True); subprocess.run(["./$(LIMINE_DIR)/limine","bios-install",img],check=True); open("$(ISO_ROOT)/boot/limine/limine-hdd-boot.bin","wb").write(open(img,"rb").read(64*512)); os.remove(img)'
	printf 'timeout: 0\n\n/Rust OS v$(VERSION) Setup\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: setup=1\n    module_path: boot():/EFI/BOOT/BOOTX64.EFI\n    module_string: bootx64.efi\n    module_path: boot():/boot/limine/limine-bios.sys\n    module_string: limine-bios.sys\n    module_path: boot():/boot/limine/limine-hdd-boot.bin\n    module_string: limine-hdd-boot.bin\n' > $(ISO_ROOT)/boot/limine/limine.conf
	for b in $(USERLAND_BINS) $(PE_BINS) $(DLL_BINS); do printf '    module_path: boot():/boot/bin/%s\n    module_string: user:%s\n' "$$b" "$$b" >> $(ISO_ROOT)/boot/limine/limine.conf; done
	cp -v $(LIMINE_DIR)/limine-bios.sys \
	      $(LIMINE_DIR)/limine-bios-cd.bin \
	      $(LIMINE_DIR)/limine-uefi-cd.bin \
	      $(ISO_ROOT)/boot/limine/
	cp -v $(LIMINE_DIR)/BOOTX64.EFI $(ISO_ROOT)/EFI/BOOT/
	cp -v $(LIMINE_DIR)/BOOTIA32.EFI $(ISO_ROOT)/EFI/BOOT/
	rm -f build/rust-os.iso
	xorriso -as mkisofs -R -r -J -b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table -hfsplus \
		-apm-block-size 2048 --efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		$(ISO_ROOT) -o $(ISO_NAME)
	./$(LIMINE_DIR)/limine bios-install $(ISO_NAME)
	@echo "Built Setup ISO: $(ISO_NAME)"

$(OVMF_VARS):
	mkdir -p build
	cp $(OVMF_VARS_SRC) $(OVMF_VARS)

run: run-uefi

run-uefi: iso $(OVMF_VARS)
	qemu-system-x86_64 -M q35 -m 512M \
		-drive if=pflash,unit=0,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,unit=1,format=raw,file=$(OVMF_VARS) \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-cdrom $(ISO_NAME) \
		-serial stdio \
		-no-reboot

run-bios: iso
	qemu-system-x86_64 -M q35 -m 512M \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-cdrom $(ISO_NAME) \
		-serial stdio \
		-no-reboot

run-headless: iso $(OVMF_VARS)
	qemu-system-x86_64 -M q35 -m 512M \
		-drive if=pflash,unit=0,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,unit=1,format=raw,file=$(OVMF_VARS) \
		-netdev user,id=net0 -device e1000,netdev=net0 \
		-cdrom $(ISO_NAME) \
		-display none \
		-serial stdio \
		-no-reboot

# Headless QEMU smoke tests (see scripts/smoke_test.py).
# Requires: qemu-system-x86_64, xorriso, mtools, python3, OVMF (for UEFI) and limine/.
# The kernel cmdline `smoke=1` (src/selftest.rs) runs DHCP, ping gateway and an OTA
# check/download against a local update server, prints SMOKE: markers to COM1 and
# powers the VM off. Non-zero exit if any marker is missing or failed.
test-smoke: iso
	$(PYTHON) scripts/smoke_test.py --mode uefi --skip-build

test-smoke-bios: iso
	$(PYTHON) scripts/smoke_test.py --mode bios --skip-build

# Advisory: exercises DNS + TLS against the real GitHub raw OTA manifest.
test-smoke-tls: iso
	$(PYTHON) scripts/smoke_test.py --mode uefi --skip-build --manifest-url $(OTA_MANIFEST)

clean:
	cargo clean
	cd $(USERLAND_DIR) && cargo clean
	rm -rf build
