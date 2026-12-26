VERSION       := $(shell awk -F'"' '/^version =/{print $$2; exit}' Cargo.toml)
KERNEL_ELF    := target/x86_64-unknown-none/release/kernel
ISO_NAME      := build/rust-os-v$(VERSION).iso
ISO_ROOT      := build/iso_root
LIMINE_DIR    := limine
OVMF_CODE     := /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS_SRC := /usr/share/OVMF/OVMF_VARS_4M.fd
OVMF_VARS     := build/OVMF_VARS.fd

.PHONY: all version kernel iso run run-uefi run-bios run-headless clean

all: iso

version:
	@echo "Rust OS v$(VERSION) -> $(ISO_NAME)"

kernel:
	cargo build --release

iso: kernel
	rm -rf $(ISO_ROOT)
	mkdir -p $(ISO_ROOT)/boot/limine $(ISO_ROOT)/EFI/BOOT
	cp -v $(KERNEL_ELF) $(ISO_ROOT)/boot/kernel
	printf 'timeout: 0\n\n/Rust OS v$(VERSION)\n    protocol: limine\n    path: boot():/boot/kernel\n' > $(ISO_ROOT)/boot/limine/limine.conf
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
	@echo "Built versioned ISO: $(ISO_NAME)"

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

clean:
	cargo clean
	rm -rf build
