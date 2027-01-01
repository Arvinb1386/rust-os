//! Step-by-step Rust OS Setup Installer (writes MBR + Limine BIOS/UEFI + FAT32 + Kernel to disk).

use alloc::format;
use alloc::string::String;

use crate::disk::{self, DiskInfo};
use crate::fat32::{self, Fat32Volume};
use crate::version;

/// Default service table installed to `/etc/services` (one `name path [args...]`
/// per line, `#` starts a comment). Matches the built-in default in `/bin/init`.
pub const DEFAULT_SERVICES: &str = "\
# Rust OS service table: name path [args...]
idle /bin/idle
";

#[derive(Clone, Copy)]
pub struct SetupPayload {
    pub is_setup_iso: bool,
    pub kernel_elf: &'static [u8],
    pub bootx64_efi: &'static [u8],
    pub limine_bios_sys: &'static [u8],
    pub limine_hdd_boot: &'static [u8],
    pub user_sh: &'static [u8],
    pub user_hello: &'static [u8],
    pub user_echo: &'static [u8],
    pub user_cat: &'static [u8],
    pub user_ls: &'static [u8],
    pub user_crash: &'static [u8],
    pub user_rm: &'static [u8],
    pub user_cp: &'static [u8],
    pub user_touch: &'static [u8],
    pub user_init: &'static [u8],
    pub user_svc: &'static [u8],
    pub user_idle: &'static [u8],
    pub user_wget: &'static [u8],
    pub user_beep: &'static [u8],
    pub user_reg: &'static [u8],
    pub user_sandbox: &'static [u8],
    pub user_vault: &'static [u8],
    pub user_sysfuzz: &'static [u8],
    pub user_guihello: &'static [u8],
    pub user_pefile_exe: &'static [u8],
    pub user_pegui_exe: &'static [u8],
    pub user_dlltest_exe: &'static [u8],
    pub user_pethreads_exe: &'static [u8],
    pub user_pecrt_exe: &'static [u8],
    pub user_pehttp_exe: &'static [u8],
    pub user_pecom_exe: &'static [u8],
    pub user_pecrypto_exe: &'static [u8],
    pub user_peuictl_exe: &'static [u8],
    pub user_peseh_exe: &'static [u8],
    pub user_hello_dll: &'static [u8],
}

impl SetupPayload {
    pub const fn empty() -> Self {
        Self {
            is_setup_iso: false,
            kernel_elf: &[],
            bootx64_efi: &[],
            limine_bios_sys: &[],
            limine_hdd_boot: &[],
            user_sh: &[],
            user_hello: &[],
            user_echo: &[],
            user_cat: &[],
            user_ls: &[],
            user_crash: &[],
            user_rm: &[],
            user_cp: &[],
            user_touch: &[],
            user_init: &[],
            user_svc: &[],
            user_idle: &[],
            user_wget: &[],
            user_beep: &[],
            user_reg: &[],
            user_sandbox: &[],
            user_vault: &[],
            user_sysfuzz: &[],
            user_guihello: &[],
            user_pefile_exe: &[],
            user_pegui_exe: &[],
            user_dlltest_exe: &[],
            user_pethreads_exe: &[],
            user_pecrt_exe: &[],
            user_pehttp_exe: &[],
            user_pecom_exe: &[],
            user_pecrypto_exe: &[],
            user_peuictl_exe: &[],
            user_peseh_exe: &[],
            user_hello_dll: &[],
        }
    }

    /// Userland binaries bundled in the Setup ISO, as `(/bin/<name>, bytes)`.
    pub fn user_bins(&self) -> [(&'static str, &'static [u8]); 29] {
        [
            ("/bin/sh", self.user_sh),
            ("/bin/hello", self.user_hello),
            ("/bin/echo", self.user_echo),
            ("/bin/cat", self.user_cat),
            ("/bin/ls", self.user_ls),
            ("/bin/crash", self.user_crash),
            ("/bin/rm", self.user_rm),
            ("/bin/cp", self.user_cp),
            ("/bin/touch", self.user_touch),
            ("/bin/init", self.user_init),
            ("/bin/svc", self.user_svc),
            ("/bin/idle", self.user_idle),
            ("/bin/wget", self.user_wget),
            ("/bin/beep", self.user_beep),
            ("/bin/reg", self.user_reg),
            ("/bin/sandbox", self.user_sandbox),
            ("/bin/vault", self.user_vault),
            ("/bin/sysfuzz", self.user_sysfuzz),
            ("/bin/guihello", self.user_guihello),
            ("/bin/pefile.exe", self.user_pefile_exe),
            ("/bin/pegui.exe", self.user_pegui_exe),
            ("/bin/dlltest.exe", self.user_dlltest_exe),
            ("/bin/pethreads.exe", self.user_pethreads_exe),
            ("/bin/pecrt.exe", self.user_pecrt_exe),
            ("/bin/pehttp.exe", self.user_pehttp_exe),
            ("/bin/pecom.exe", self.user_pecom_exe),
            ("/bin/pecrypto.exe", self.user_pecrypto_exe),
            ("/bin/peuictl.exe", self.user_peuictl_exe),
            ("/bin/peseh.exe", self.user_peseh_exe),
        ]
    }

    pub fn ready(&self) -> bool {
        self.is_setup_iso
            && !self.kernel_elf.is_empty()
            && !self.bootx64_efi.is_empty()
            && !self.limine_bios_sys.is_empty()
            && !self.limine_hdd_boot.is_empty()
    }
}

#[derive(Clone, Debug)]
pub enum InstallState {
    Idle,
    Installing {
        pct: usize,
        label: String,
    },
    Done {
        disk_id: usize,
        size_mib: u64,
    },
    Error(String),
}

pub struct InstallJob {
    disk: DiskInfo,
    payload: SetupPayload,
    stage: u8,
    vol: Option<Fat32Volume>,
}

impl InstallJob {
    pub fn start(disk: DiskInfo, payload: SetupPayload) -> Result<Self, &'static str> {
        if !payload.ready() {
            return Err("Setup payload modules missing (boot from Setup ISO)");
        }
        Ok(Self {
            disk,
            payload,
            stage: 0,
            vol: None,
        })
    }

    pub fn step(&mut self) -> InstallState {
        match self.stage {
            0 => {
                self.stage = 1;
                InstallState::Installing {
                    pct: 8,
                    label: format!("Formatting {} ({} MiB) as FAT32...", self.disk.model, self.disk.size_mib),
                }
            }
            1 => {
                match fat32::format_mbr_fat32(
                    self.disk.id,
                    self.disk.sectors,
                    Some(self.payload.limine_hdd_boot),
                ) {
                    Ok(v) => {
                        self.vol = Some(v);
                        self.stage = 2;
                        InstallState::Installing {
                            pct: 25,
                            label: String::from("Installing UEFI bootloader (/EFI/BOOT/BOOTX64.EFI)..."),
                        }
                    }
                    Err(e) => InstallState::Error(String::from(e)),
                }
            }
            2 => {
                let Some(vol) = self.vol.as_ref() else {
                    return InstallState::Error(String::from("Volume not formatted"));
                };
                if let Err(e) = vol.write_file("/EFI/BOOT/BOOTX64.EFI", self.payload.bootx64_efi) {
                    return InstallState::Error(String::from(e));
                }
                self.stage = 3;
                InstallState::Installing {
                    pct: 45,
                    label: String::from("Installing BIOS bootloader (/boot/limine/limine-bios.sys)..."),
                }
            }
            3 => {
                let Some(vol) = self.vol.as_ref() else {
                    return InstallState::Error(String::from("Volume not formatted"));
                };
                if let Err(e) = vol.write_file("/boot/limine/limine-bios.sys", self.payload.limine_bios_sys) {
                    return InstallState::Error(String::from(e));
                }
                let conf = format!(
                    "timeout: 0\n\n/Allin OS {}\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: installed=1\n",
                    version::VERSION_TAG
                );
                if let Err(e) = vol.write_file("/boot/limine/limine.conf", conf.as_bytes()) {
                    return InstallState::Error(String::from(e));
                }
                self.stage = 4;
                InstallState::Installing {
                    pct: 65,
                    label: format!("Copying kernel ELF ({} KiB) to /boot/kernel...", self.payload.kernel_elf.len() / 1024),
                }
            }
            4 => {
                let Some(vol) = self.vol.as_ref() else {
                    return InstallState::Error(String::from("Volume not formatted"));
                };
                if let Err(e) = vol.write_file("/boot/kernel", self.payload.kernel_elf) {
                    return InstallState::Error(String::from(e));
                }
                let readme = format!(
                    "Welcome to Allin OS {} (Installed on Disk)!\n\
                     This file lives on your writable FAT32 hard disk.\n\
                     Updates downloaded in the Update app replace /boot/kernel directly.\n",
                    version::VERSION_TAG
                );
                let _ = vol.write_file("/readme.txt", readme.as_bytes());
                let _ = vol.write_file(
                    "/notes.txt",
                    b"Persistent Storage Active\n\
                      - Files created or edited here are saved to FAT32.\n\
                      - Changes persist across reboots.\n",
                );
                let _ = disk::flush(self.disk.id);
                self.stage = 5;
                InstallState::Installing {
                    pct: 84,
                    label: String::from("Installing userland programs (/bin/sh, /bin/ls, ...)..."),
                }
            }
            5 => {
                let Some(vol) = self.vol.as_ref() else {
                    return InstallState::Error(String::from("Volume not formatted"));
                };
                for (path, bytes) in self.payload.user_bins() {
                    if bytes.is_empty() {
                        continue;
                    }
                    if let Err(e) = vol.write_file(path, bytes) {
                        return InstallState::Error(String::from(e));
                    }
                }
                if !self.payload.user_hello_dll.is_empty() {
                    if let Err(e) = vol.write_file("/system32/hello.dll", self.payload.user_hello_dll) {
                        return InstallState::Error(String::from(e));
                    }
                }
                if let Err(e) = vol.write_file("/etc/services", DEFAULT_SERVICES.as_bytes()) {
                    return InstallState::Error(String::from(e));
                }
                let _ = disk::flush(self.disk.id);
                self.stage = 6;
                InstallState::Done {
                    disk_id: self.disk.id,
                    size_mib: self.disk.size_mib,
                }
            }
            _ => InstallState::Done {
                disk_id: self.disk.id,
                size_mib: self.disk.size_mib,
            },
        }
    }
}
