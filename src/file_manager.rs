//! Arke-inspired modular File Manager state & helpers (`github.com/Koimsurai/Arke`).
//!
//! Adds:
//! - Quick Access sidebar shortcuts (`/`, `/bin`, `/boot`, `/EFI`)
//! - Real FAT32 directory navigation (`Up`, click folder to enter) with RamFS fallback
//! - Details (`List`) and Icons (`Grid`) view modes
//! - Color-coded file-type badges (folder, text, executable, Windows PE, generic)
//! - Live search filter for the active directory

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fat32::Fat32Volume;
use crate::ramfs::RamFs;

pub const QUICK_ACCESS: &[(&str, &str)] = &[
    ("Root", "/"),
    ("Apps", "/bin"),
    ("Boot", "/boot"),
    ("EFI", "/EFI"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    List,
    Grid,
}

#[derive(Clone, Debug)]
pub struct FsItem {
    pub name: String,
    pub is_dir: bool,
    pub size: u32,
}

impl FsItem {
    /// Returns a compact 1-letter badge and subtle monochrome/calm accent color.
    pub fn badge(&self) -> (&'static str, u32) {
        if self.is_dir {
            return ("D", 0xD4_C6_AA); // Warm platinum folder
        }
        let lower = self.name.to_ascii_lowercase();
        if lower.ends_with(".txt") || lower.ends_with(".conf") || lower.ends_with(".md") {
            ("T", 0x8C_B4_98) // Sage text
        } else if lower.ends_with(".exe") {
            ("W", 0xA8_95_B8) // Dusty lavender PE32+
        } else if lower.ends_with(".elf") || lower.starts_with("sh") || !lower.contains('.') {
            ("B", 0x7F_9B_B8) // Slate binary
        } else {
            ("F", 0xC9_CD_D8) // Pearl file
        }
    }

    pub fn size_label(&self) -> String {
        if self.is_dir {
            String::from("<DIR>")
        } else if self.size >= 1024 * 1024 {
            format!("{}M", self.size / (1024 * 1024))
        } else if self.size >= 1024 {
            format!("{}K", self.size / 1024)
        } else {
            format!("{}B", self.size)
        }
    }
}

pub struct FileManager {
    pub cwd: String,
    pub view: ViewMode,
    pub search: String,
    pub selected: usize,
    pub entries: Vec<FsItem>,
}

impl FileManager {
    pub fn new() -> Self {
        Self {
            cwd: String::from("/"),
            view: ViewMode::List,
            search: String::new(),
            selected: 0,
            entries: Vec::new(),
        }
    }

    pub fn toggle_view(&mut self) {
        self.view = match self.view {
            ViewMode::List => ViewMode::Grid,
            ViewMode::Grid => ViewMode::List,
        };
    }

    pub fn join_path(&self, name: &str) -> String {
        if self.cwd == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", self.cwd, name)
        }
    }

    pub fn go_up(&mut self, vol: Option<&Fat32Volume>, ramfs: &RamFs) {
        if self.cwd == "/" {
            return;
        }
        if let Some((parent, _)) = self.cwd.rsplit_once('/') {
            self.cwd = if parent.is_empty() {
                String::from("/")
            } else {
                String::from(parent)
            };
        } else {
            self.cwd = String::from("/");
        }
        self.selected = 0;
        self.refresh(vol, ramfs);
    }

    pub fn navigate(&mut self, path: &str, vol: Option<&Fat32Volume>, ramfs: &RamFs) {
        self.cwd = if path.is_empty() {
            String::from("/")
        } else {
            String::from(path)
        };
        self.selected = 0;
        self.search.clear();
        self.refresh(vol, ramfs);
    }

    pub fn refresh(&mut self, vol: Option<&Fat32Volume>, ramfs: &RamFs) {
        let mut items: Vec<FsItem> = Vec::new();
        if let Some(v) = vol {
            if let Ok(list) = v.list_dir(&self.cwd) {
                for e in list {
                    items.push(FsItem {
                        name: e.name,
                        is_dir: e.is_dir,
                        size: e.size,
                    });
                }
            }
        } else {
            for f in ramfs.files() {
                items.push(FsItem {
                    name: f.name.clone(),
                    is_dir: false,
                    size: f.data.len() as u32,
                });
            }
        }

        // Sort directories first, then alphabetically (case-insensitive).
        items.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        self.entries = items;
        if self.selected >= self.filtered_len() && self.filtered_len() > 0 {
            self.selected = 0;
        }
    }

    pub fn filtered(&self) -> Vec<&FsItem> {
        if self.search.is_empty() {
            return self.entries.iter().collect();
        }
        let q = self.search.to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| e.name.to_ascii_lowercase().contains(&q))
            .collect()
    }

    pub fn filtered_len(&self) -> usize {
        self.filtered().len()
    }

    pub fn selected_item(&self) -> Option<&FsItem> {
        self.filtered().get(self.selected).copied()
    }

    pub fn preview_text(&self, vol: Option<&Fat32Volume>, ramfs: &RamFs) -> String {
        let Some(item) = self.selected_item() else {
            return String::from("(nothing selected)");
        };
        if item.is_dir {
            return format!("Folder: {}\nClick Open to browse.", self.join_path(&item.name));
        }
        let full = self.join_path(&item.name);
        if let Some(v) = vol {
            if item.size > 64 * 1024 {
                return format!("Binary / large file ({})\nSize: {} bytes", item.name, item.size);
            }
            if let Ok(bytes) = v.read_file(&full) {
                if bytes.len() > 4 && &bytes[0..4] == b"\x7fELF" {
                    return format!("ELF64 executable\nSize: {} bytes", bytes.len());
                }
                if bytes.len() > 2 && &bytes[0..2] == b"MZ" {
                    return format!("Windows PE32+ executable\nSize: {} bytes", bytes.len());
                }
                return core::str::from_utf8(&bytes)
                    .map(String::from)
                    .unwrap_or_else(|_| format!("(binary data, {} bytes)", bytes.len()));
            }
        } else if let Some(text) = ramfs.read(&item.name) {
            return String::from(text);
        }
        String::from("(preview unavailable)")
    }
}
