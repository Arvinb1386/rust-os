//! Unified Kernel Driver Registry (Platform, Bus, Storage, Network, Display, Input).

use alloc::vec::Vec;
use crate::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum DriverKind {
    Platform,
    Bus,
    Storage,
    Network,
    Display,
    Input,
    Audio,
}

#[derive(Clone, Copy, Debug)]
pub struct DriverEntry {
    pub name: &'static str,
    pub kind: DriverKind,
    pub bus: u8,
    pub slot: u8,
    pub ready: bool,
}

static REGISTRY: Mutex<Vec<DriverEntry>> = Mutex::new(Vec::new());

pub fn register(name: &'static str, kind: DriverKind, bus: u8, slot: u8, ready: bool) {
    REGISTRY.lock().push(DriverEntry {
        name,
        kind,
        bus,
        slot,
        ready,
    });
}

#[allow(dead_code)]
pub fn list() -> Vec<DriverEntry> {
    REGISTRY.lock().clone()
}

pub fn count() -> usize {
    REGISTRY.lock().len()
}
