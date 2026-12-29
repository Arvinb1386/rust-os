//! AllinFS: lightweight ext2-inspired inode filesystem implementing `vfs::FileSystem`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::security::{GUEST_GID, GUEST_UID, Mode};
use crate::vfs::{FileSystem, VfsEntry, VfsError};

pub const ALLINFS_MAGIC: u32 = 0xA11F_5001;

#[derive(Clone, Debug)]
pub struct Inode {
    pub ino: u32,
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: Mode,
    pub data: Vec<u8>,
}

pub struct AllinFs {
    pub magic: u32,
    next_ino: u32,
    inodes: Vec<Inode>,
}

impl AllinFs {
    pub fn new() -> Self {
        Self {
            magic: ALLINFS_MAGIC,
            next_ino: 2, // 1 reserved for root '/'
            inodes: Vec::new(),
        }
    }

    fn normalize(path: &str) -> &str {
        path.trim_start_matches('/')
    }
}

impl FileSystem for AllinFs {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, VfsError> {
        let name = Self::normalize(path);
        self.inodes
            .iter()
            .find(|i| i.name == name)
            .map(|i| i.data.clone())
            .ok_or(VfsError::NotFound)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError> {
        let name = Self::normalize(path);
        if name.is_empty() {
            return Err(VfsError::IoError);
        }
        if let Some(ino) = self.inodes.iter_mut().find(|i| i.name == name) {
            ino.data.clear();
            ino.data.extend_from_slice(data);
        } else {
            let ino = self.next_ino;
            self.next_ino += 1;
            self.inodes.push(Inode {
                ino,
                name: String::from(name),
                uid: GUEST_UID,
                gid: GUEST_GID,
                mode: Mode::new(0o644),
                data: Vec::from(data),
            });
        }
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), VfsError> {
        let name = Self::normalize(path);
        let pos = self
            .inodes
            .iter()
            .position(|i| i.name == name)
            .ok_or(VfsError::NotFound)?;
        self.inodes.remove(pos);
        Ok(())
    }

    fn list_dir(&self, _path: &str) -> Result<Vec<VfsEntry>, VfsError> {
        Ok(self
            .inodes
            .iter()
            .map(|i| VfsEntry {
                name: i.name.clone(),
                size: i.data.len(),
                is_dir: false,
            })
            .collect())
    }
}
