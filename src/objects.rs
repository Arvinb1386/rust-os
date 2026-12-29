//! Kernel Object & Handle Manager with capability rights enforcement.

use core::fmt;

pub const MAX_HANDLES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const MAP: Self = Self(1 << 2);
    pub const DUPLICATE: Self = Self(1 << 3);
    pub const ALL: Self = Self(0x0F);

    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    PipeRead(usize),
    PipeWrite(usize),
    Channel(usize),
    Shm(usize),
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    kind: ObjectKind,
    rights: Rights,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleError {
    TableFull,
    InvalidHandle,
    AccessDenied,
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TableFull => "handle table full",
            Self::InvalidHandle => "invalid handle",
            Self::AccessDenied => "access denied",
        })
    }
}

/// Fixed-capacity handle table mapping integer handles to typed kernel objects.
pub struct HandleTable {
    slots: [Option<Entry>; MAX_HANDLES],
}

impl HandleTable {
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_HANDLES],
        }
    }

    pub fn insert(&mut self, kind: ObjectKind, rights: Rights) -> Result<Handle, HandleError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Entry { kind, rights });
                return Ok(Handle(idx as u32));
            }
        }
        Err(HandleError::TableFull)
    }

    pub fn get(&self, handle: Handle, required: Rights) -> Result<ObjectKind, HandleError> {
        let entry = self
            .slots
            .get(handle.0 as usize)
            .and_then(|s| s.as_ref())
            .ok_or(HandleError::InvalidHandle)?;
        if !entry.rights.contains(required) {
            return Err(HandleError::AccessDenied);
        }
        Ok(entry.kind)
    }

    pub fn duplicate(
        &mut self,
        handle: Handle,
        narrow_rights: Rights,
    ) -> Result<Handle, HandleError> {
        let entry = self
            .slots
            .get(handle.0 as usize)
            .and_then(|s| s.as_ref())
            .copied()
            .ok_or(HandleError::InvalidHandle)?;
        if !entry.rights.contains(Rights::DUPLICATE) {
            return Err(HandleError::AccessDenied);
        }
        let next_rights = Rights(entry.rights.0 & narrow_rights.0);
        self.insert(entry.kind, next_rights)
    }

    pub fn close(&mut self, handle: Handle) -> Result<ObjectKind, HandleError> {
        let slot = self
            .slots
            .get_mut(handle.0 as usize)
            .ok_or(HandleError::InvalidHandle)?;
        slot.take()
            .map(|e| e.kind)
            .ok_or(HandleError::InvalidHandle)
    }
}
