//! Virtual File System (VFS) trait and longest-prefix mount table.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct VfsEntry {
    pub name: String,
    pub size: usize,
    pub is_dir: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    NoMount,
    IoError,
}

/// Common interface implemented by filesystems (`AllinFS`, `RamFS`, `FAT32` adapters).
pub trait FileSystem {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError>;
    fn remove(&mut self, path: &str) -> Result<(), VfsError>;
    fn list_dir(&self, path: &str) -> Result<Vec<VfsEntry>, VfsError>;
}

pub struct MountPoint<'a> {
    pub prefix: &'a str,
    pub fs: &'a mut dyn FileSystem,
}

/// Resolves the longest matching mount prefix and returns `(mount_index, relative_path)`.
pub fn resolve_mount<'a>(mounts: &[(&'a str, usize)], path: &'a str) -> Option<(usize, &'a str)> {
    let mut best: Option<(&str, usize)> = None;
    for &(prefix, idx) in mounts {
        if path.starts_with(prefix) {
            if best.is_none_or(|(bp, _)| prefix.len() > bp.len()) {
                best = Some((prefix, idx));
            }
        }
    }
    let (prefix, idx) = best?;
    let rest = if prefix == "/" {
        path
    } else {
        path.strip_prefix(prefix).unwrap_or(path)
    };
    let rel = if rest.is_empty() { "/" } else { rest };
    Some((idx, rel))
}
