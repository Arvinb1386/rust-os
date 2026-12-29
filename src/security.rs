//! Users, groups, credentials, and Unix-style `rwx` permission checks.

use alloc::string::String;
use alloc::vec::Vec;

pub const ROOT_UID: u32 = 0;
pub const ROOT_GID: u32 = 0;
pub const GUEST_UID: u32 = 1000;
pub const GUEST_GID: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credentials {
    pub uid: u32,
    pub gid: u32,
}

impl Credentials {
    pub const ROOT: Self = Self {
        uid: ROOT_UID,
        gid: ROOT_GID,
    };
    pub const GUEST: Self = Self {
        uid: GUEST_UID,
        gid: GUEST_GID,
    };

    #[inline]
    pub const fn is_root(self) -> bool {
        self.uid == ROOT_UID
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode(pub u16);

impl Mode {
    pub const fn new(octal: u16) -> Self {
        Self(octal & 0o777)
    }

    pub fn allows(self, creds: Credentials, owner_uid: u32, owner_gid: u32, mask: u16) -> bool {
        if creds.is_root() {
            return true;
        }
        let shift = if creds.uid == owner_uid {
            6
        } else if creds.gid == owner_gid {
            3
        } else {
            0
        };
        (((self.0 >> shift) & 0o7) & mask) == mask
    }
}

#[derive(Clone, Debug)]
pub struct UserAccount {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: String,
}

pub struct UserManager {
    users: Vec<UserAccount>,
    next_uid: u32,
}

impl UserManager {
    pub fn new() -> Self {
        let mut mgr = Self {
            users: Vec::new(),
            next_uid: GUEST_UID + 1,
        };
        mgr.users.push(UserAccount {
            uid: ROOT_UID,
            gid: ROOT_GID,
            name: String::from("root"),
            home: String::from("/root"),
        });
        mgr.users.push(UserAccount {
            uid: GUEST_UID,
            gid: GUEST_GID,
            name: String::from("guest"),
            home: String::from("/home/guest"),
        });
        mgr
    }

    pub fn add_user(&mut self, name: &str) -> u32 {
        let uid = self.next_uid;
        self.next_uid += 1;
        self.users.push(UserAccount {
            uid,
            gid: uid,
            name: String::from(name),
            home: alloc::format!("/home/{}", name),
        });
        uid
    }

    pub fn find_by_name(&self, name: &str) -> Option<&UserAccount> {
        self.users.iter().find(|u| u.name == name)
    }
}
