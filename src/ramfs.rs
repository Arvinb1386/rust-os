//! Simple heap-backed in-memory filesystem (RamFS) powered by Rust's `alloc` crate.

use alloc::string::String;
use alloc::vec::Vec;

pub struct RamFile {
    pub name: String,
    pub data: Vec<u8>,
}

pub struct RamFs {
    files: Vec<RamFile>,
}

impl RamFs {
    pub fn new() -> Self {
        let mut fs = Self { files: Vec::new() };
        fs.write(
            "readme.txt",
            concat!(
                "Welcome to Allin OS v", env!("CARGO_PKG_VERSION"), ".\n",
                "A modern, direct-to-GUI operating system\n",
                "built from scratch in Rust.\n\n",
                "Click any file to preview it here, or\n",
                "press Edit to modify and save with Ctrl+S.\n"
            ),
        );
        fs.write(
            "about.md",
            concat!(
                "Allin OS v", env!("CARGO_PKG_VERSION"), " (x86_64)\n",
                "Bootloader : Limine 11 (UEFI + BIOS)\n",
                "Kernel     : Higher-half no_std + alloc\n",
                "CPU        : GDT/TSS (IST0), IDT, PIC, PIT\n",
                "Memory     : Bitmap PMM + 32 MiB Heap\n",
                "Input      : PS/2 Keyboard + Mouse (IRQ12)\n",
                "Theme      : Dark Clay + Glassmorphism\n"
            ),
        );
        fs.write(
            "notes.txt",
            "Design Goals\n\
             - Direct GUI boot (no text terminal)\n\
             - Calm, monochrome dark surfaces\n\
             - Soft clay buttons & frosted glass panels\n\
             - Clean responsive layout on any screen\n",
        );
        fs
    }

    fn normalize(name: &str) -> &str {
        name.trim().trim_start_matches('/')
    }

    pub fn files(&self) -> &[RamFile] {
        &self.files
    }

    pub fn clear(&mut self) {
        self.files.clear();
    }

    pub fn touch(&mut self, name: &str) -> bool {
        let name = Self::normalize(name);
        if name.is_empty() {
            return false;
        }
        if self.files.iter().any(|f| f.name == name) {
            return true;
        }
        self.files.push(RamFile {
            name: String::from(name),
            data: Vec::new(),
        });
        true
    }

    pub fn write(&mut self, name: &str, content: &str) -> bool {
        let name = Self::normalize(name);
        if name.is_empty() {
            return false;
        }
        if let Some(file) = self.files.iter_mut().find(|f| f.name == name) {
            file.data.clear();
            file.data.extend_from_slice(content.as_bytes());
        } else {
            self.files.push(RamFile {
                name: String::from(name),
                data: Vec::from(content.as_bytes()),
            });
        }
        true
    }

    pub fn read(&self, name: &str) -> Option<&str> {
        let name = Self::normalize(name);
        let file = self.files.iter().find(|f| f.name == name)?;
        core::str::from_utf8(&file.data).ok()
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let name = Self::normalize(name);
        if let Some(pos) = self.files.iter().position(|f| f.name == name) {
            self.files.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn stats(&self) -> (usize, usize) {
        let total_bytes: usize = self.files.iter().map(|f| f.data.len()).sum();
        (self.files.len(), total_bytes)
    }
}
