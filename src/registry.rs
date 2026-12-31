//! Windows-style registry: hives, keys, typed values and best-effort persistence.
//!
//! The tree lives in memory (three hive roots: `HKLM`, `HKCU`, `HKCR`) and every
//! mutating operation also writes `/registry.dat` on the boot FAT32 volume when one
//! is mounted. The on-disk format is a small line-oriented text file:
//!
//! ```text
//! RUSTOS-REG 1
//! K HKLM\\SOFTWARE\\RustOS
//! V HKLM\\SOFTWARE\\RustOS|InstallPath|SZ|C:\\RustOS
//! V HKLM\\SOFTWARE\\RustOS|Build|DWORD|1
//! V HKLM\\HARDWARE\\DESCRIPTION\\System|KernelSignature|BIN|525553544f53
//! ```
//!
//! Paths are canonicalised to `HIVE\Sub\Key` (backslash separated, hive aliases
//! `HKEY_LOCAL_MACHINE` etc. accepted). Key and value names compare ASCII
//! case-insensitively, as on Windows. Error codes are the Win32 `ERROR_*` values so
//! the `advapi32` stubs can pass them straight through.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::task::IrqLock;

pub const HKLM: &str = "HKLM";
pub const HKCU: &str = "HKCU";
pub const HKCR: &str = "HKCR";

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INVALID_NAME: u32 = 123;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;

/// Registry hive file on the boot FAT32 volume.
pub const REGISTRY_FILE: &str = "/registry.dat";

const MAX_PATH: usize = 240;
const MAX_NAME: usize = 128;
const FORMAT_HEADER: &str = "RUSTOS-REG 1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Sz(String),
    Dword(u32),
    Binary(Vec<u8>),
}

impl Value {
    pub fn type_code(&self) -> u32 {
        match self {
            Value::Sz(_) => REG_SZ,
            Value::Dword(_) => REG_DWORD,
            Value::Binary(_) => REG_BINARY,
        }
    }

    /// Self-describing text form used by the syscall surface and `/bin/reg`.
    pub fn wire_text(&self) -> String {
        match self {
            Value::Sz(s) => format!("sz:{}", s),
            Value::Dword(n) => format!("dword:{}", n),
            Value::Binary(b) => {
                let mut out = String::from("bin:");
                for byte in b {
                    out.push_str(&format!("{:02x}", byte));
                }
                out
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeyInfo {
    pub subkeys: u32,
    pub max_subkey_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_len: u32,
}

#[derive(Clone, Debug)]
struct Key {
    name: String,
    subkeys: Vec<Key>,
    values: Vec<(String, Value)>,
}

impl Key {
    fn new(name: &str) -> Self {
        Self {
            name: String::from(name),
            subkeys: Vec::new(),
            values: Vec::new(),
        }
    }

    fn find_subkey(&self, name: &str) -> Option<&Key> {
        self.subkeys
            .iter()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }

    fn find_subkey_mut(&mut self, name: &str) -> Option<&mut Key> {
        self.subkeys
            .iter_mut()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }

    fn find_value(&self, name: &str) -> Option<&Value> {
        self.values
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    fn set_value(&mut self, name: &str, value: Value) {
        if let Some(slot) = self
            .values
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            slot.1 = value;
        } else {
            self.values.push((String::from(name), value));
        }
    }

    fn remove_value(&mut self, name: &str) -> bool {
        if let Some(pos) = self
            .values
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            self.values.remove(pos);
            true
        } else {
            false
        }
    }
}

struct Registry {
    hives: Vec<Key>,
    handles: Vec<(u64, String)>,
    next_handle: u64,
    seeded: bool,
}

impl Registry {
    const fn new() -> Self {
        Self {
            hives: Vec::new(),
            handles: Vec::new(),
            next_handle: 0x0001_0000,
            seeded: false,
        }
    }
}

static REGISTRY: IrqLock<Registry> = IrqLock::new(Registry::new());

// --- Paths -------------------------------------------------------------------

fn hive_alias(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("HKLM") || name.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
        Some(HKLM)
    } else if name.eq_ignore_ascii_case("HKCU") || name.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
        Some(HKCU)
    } else if name.eq_ignore_ascii_case("HKCR") || name.eq_ignore_ascii_case("HKEY_CLASSES_ROOT") {
        Some(HKCR)
    } else {
        None
    }
}

fn hive_index(hive: &str) -> Option<usize> {
    match hive {
        HKLM => Some(0),
        HKCU => Some(1),
        HKCR => Some(2),
        _ => None,
    }
}

/// True when `name` is a hive root name or alias.
pub fn is_hive_name(name: &str) -> bool {
    hive_alias(name).is_some()
}

/// Normalises a registry path to `HIVE\Sub\Key` (accepts `\` and `/` separators).
pub fn canonical(path: &str) -> Option<String> {
    let mut hive: Option<&'static str> = None;
    let mut out = String::new();
    for raw in path.split(|c| c == '\\' || c == '/') {
        if raw.is_empty() {
            continue;
        }
        if raw.len() > MAX_NAME || raw.chars().any(|c| c.is_control()) {
            return None;
        }
        if hive.is_none() {
            let Some(h) = hive_alias(raw) else {
                return None;
            };
            hive = Some(h);
            out.push_str(h);
        } else {
            out.push('\\');
            out.push_str(raw);
        }
    }
    hive?;
    if out.len() > MAX_PATH {
        return None;
    }
    Some(out)
}

/// Resolves `sub` relative to an already canonical `base` path. A `sub` that starts
/// with a hive root is treated as absolute.
pub fn join_path(base: &str, sub: &str) -> Option<String> {
    if sub.is_empty() {
        return Some(String::from(base));
    }
    let first = sub.split(['\\', '/']).find(|c| !c.is_empty())?;
    if is_hive_name(first) {
        return canonical(sub);
    }
    canonical(&format!("{}\\{}", base, sub))
}

fn ensure_hives(reg: &mut Registry) {
    if reg.hives.len() < 3 {
        reg.hives.clear();
        for h in [HKLM, HKCU, HKCR] {
            reg.hives.push(Key::new(h));
        }
    }
}

fn find_key<'a>(reg: &'a Registry, path: &str) -> Option<&'a Key> {
    let mut parts = path.split('\\');
    let idx = hive_index(parts.next()?)?;
    let mut cur = reg.hives.get(idx)?;
    for comp in parts {
        cur = cur.find_subkey(comp)?;
    }
    Some(cur)
}

fn ensure_key<'a>(reg: &'a mut Registry, path: &str) -> Result<&'a mut Key, u32> {
    ensure_hives(reg);
    let mut parts = path.split('\\');
    let hive = parts.next().ok_or(ERROR_INVALID_NAME)?;
    let idx = hive_index(hive).ok_or(ERROR_INVALID_NAME)?;
    let mut cur = &mut reg.hives[idx];
    for comp in parts {
        let pos = match cur.subkeys.iter().position(|k| k.name.eq_ignore_ascii_case(comp)) {
            Some(p) => p,
            None => {
                cur.subkeys.push(Key::new(comp));
                cur.subkeys.len() - 1
            }
        };
        cur = &mut cur.subkeys[pos];
    }
    Ok(cur)
}

fn with_registry<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    REGISTRY.with(|reg| {
        if !reg.seeded {
            reg.seeded = true;
            ensure_hives(reg);
            seed_defaults(reg);
            load_from_boot_volume(reg);
        }
        ensure_hives(reg);
        f(reg)
    })
}

// --- Defaults ----------------------------------------------------------------

fn set_value_in(reg: &mut Registry, path: &str, name: &str, value: Value) -> Result<(), u32> {
    let key = ensure_key(reg, path)?;
    key.set_value(name, value);
    Ok(())
}

fn seed_defaults(reg: &mut Registry) {
    let mem_mb = crate::memory::stats().total_frames as u64 * crate::vmm::PAGE / (1024 * 1024);
    let defaults: &[(&str, &str, Value)] = &[
        (
            "HKLM\\SOFTWARE\\RustOS",
            "InstallPath",
            Value::Sz(String::from("C:\\RustOS")),
        ),
        (
            "HKLM\\SOFTWARE\\RustOS",
            "Version",
            Value::Sz(String::from(crate::version::VERSION)),
        ),
        (
            "HKLM\\SOFTWARE\\RustOS",
            "RegisteredOwner",
            Value::Sz(String::from("RustOS User")),
        ),
        ("HKLM\\SOFTWARE\\RustOS", "Build", Value::Dword(1)),
        (
            "HKLM\\HARDWARE\\DESCRIPTION\\System",
            "CpuVendor",
            Value::Sz(String::from(crate::sysinfo::cpu_vendor_string())),
        ),
        (
            "HKLM\\HARDWARE\\DESCRIPTION\\System",
            "CpuBrand",
            Value::Sz(crate::sysinfo::cpu_brand_string()),
        ),
        (
            "HKLM\\HARDWARE\\DESCRIPTION\\System",
            "MemoryMb",
            Value::Dword(mem_mb.min(u32::MAX as u64) as u32),
        ),
        (
            "HKLM\\HARDWARE\\DESCRIPTION\\System",
            "KernelSignature",
            Value::Binary(alloc::vec![0x52, 0x55, 0x53, 0x54, 0x4F, 0x53]),
        ),
        (
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\ComputerName",
            "ComputerName",
            Value::Sz(String::from("RUSTOS")),
        ),
        (
            "HKLM\\SYSTEM\\CurrentControlSet\\Control",
            "RegistrySizeLimit",
            Value::Dword(0x0010_0000),
        ),
        (
            "HKCR\\.rs",
            "",
            Value::Sz(String::from("RustOS.Program")),
        ),
        (
            "HKCU\\Software\\RustOS",
            "Shell",
            Value::Sz(String::from("C:\\bin\\sh")),
        ),
        (
            "HKCU\\Software\\RustOS",
            "Theme",
            Value::Sz(String::from("dark")),
        ),
    ];
    for (path, name, value) in defaults {
        let _ = set_value_in(reg, path, name, value.clone());
    }
}

// --- Public operations -------------------------------------------------------

pub fn key_exists(path: &str) -> bool {
    let Some(c) = canonical(path) else {
        return false;
    };
    with_registry(|reg| find_key(reg, &c).is_some())
}

pub fn create_key(path: &str) -> Result<(), u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    let existed = with_registry(|reg| {
        let existed = find_key(reg, &c).is_some();
        ensure_key(reg, &c).map(|_| existed)
    })?;
    if !existed {
        persist();
    }
    Ok(())
}

pub fn delete_key(path: &str) -> Result<(), u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    if !c.contains('\\') {
        return Err(ERROR_ACCESS_DENIED);
    }
    let (parent, leaf) = c.rsplit_once('\\').ok_or(ERROR_INVALID_NAME)?;
    let (parent, leaf) = (String::from(parent), String::from(leaf));
    with_registry(|reg| -> Result<(), u32> {
        let Some(pkey) = find_key_mut_path(reg, &parent) else {
            return Err(ERROR_FILE_NOT_FOUND);
        };
        let Some(pos) = pkey
            .subkeys
            .iter()
            .position(|k| k.name.eq_ignore_ascii_case(&leaf))
        else {
            return Err(ERROR_FILE_NOT_FOUND);
        };
        if !pkey.subkeys[pos].subkeys.is_empty() {
            return Err(ERROR_ACCESS_DENIED);
        }
        pkey.subkeys.remove(pos);
        Ok(())
    })?;
    persist();
    Ok(())
}

fn find_key_mut_path<'a>(reg: &'a mut Registry, path: &str) -> Option<&'a mut Key> {
    let mut parts = path.split('\\');
    let idx = hive_index(parts.next()?)?;
    let mut cur = reg.hives.get_mut(idx)?;
    for comp in parts {
        cur = cur.find_subkey_mut(comp)?;
    }
    Some(cur)
}

/// Opens a key and returns an opaque handle (used by both the Win32 layer and the
/// list helper below).
pub fn open_key(path: &str) -> Result<u64, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        if find_key(reg, &c).is_none() {
            return Err(ERROR_FILE_NOT_FOUND);
        }
        let handle = reg.next_handle;
        reg.next_handle = reg.next_handle.wrapping_add(1).max(0x0001_0000);
        reg.handles.push((handle, c));
        Ok(handle)
    })
}

pub fn close_key(handle: u64) -> Result<(), u32> {
    with_registry(|reg| {
        if let Some(pos) = reg.handles.iter().position(|(h, _)| *h == handle) {
            reg.handles.remove(pos);
            Ok(())
        } else {
            Err(ERROR_INVALID_HANDLE)
        }
    })
}

/// Canonical path behind a handle returned by [`open_key`].
pub fn handle_path(handle: u64) -> Option<String> {
    with_registry(|reg| {
        reg.handles
            .iter()
            .find(|(h, _)| *h == handle)
            .map(|(_, p)| p.clone())
    })
}

pub fn set_value(path: &str, name: &str, value: Value) -> Result<(), u32> {
    if name.len() > MAX_NAME || name.chars().any(|c| c.is_control()) {
        return Err(ERROR_INVALID_NAME);
    }
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| -> Result<(), u32> {
        let key = find_key_mut_path(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        key.set_value(name, value);
        Ok(())
    })?;
    persist();
    Ok(())
}

pub fn get_value(path: &str, name: &str) -> Result<Value, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        key.find_value(name).cloned().ok_or(ERROR_FILE_NOT_FOUND)
    })
}

pub fn delete_value(path: &str, name: &str) -> Result<(), u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key_mut_path(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        if key.remove_value(name) {
            Ok(())
        } else {
            Err(ERROR_FILE_NOT_FOUND)
        }
    })?;
    persist();
    Ok(())
}

pub fn enum_subkeys(path: &str) -> Result<Vec<String>, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        Ok(key.subkeys.iter().map(|k| k.name.clone()).collect())
    })
}

pub fn enum_values(path: &str) -> Result<Vec<(String, Value)>, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        Ok(key.values.clone())
    })
}

pub fn key_info(path: &str) -> Result<KeyInfo, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        let mut info = KeyInfo {
            subkeys: key.subkeys.len() as u32,
            values: key.values.len() as u32,
            ..KeyInfo::default()
        };
        for sub in &key.subkeys {
            info.max_subkey_len = info.max_subkey_len.max(sub.name.len() as u32);
        }
        for (name, value) in &key.values {
            info.max_value_name_len = info.max_value_name_len.max(name.len() as u32);
            let len = match value {
                Value::Sz(s) => s.len() as u32 + 1,
                Value::Dword(_) => 4,
                Value::Binary(b) => b.len() as u32,
            };
            info.max_value_len = info.max_value_len.max(len);
        }
        Ok(info)
    })
}

/// Human-readable listing: one `key <name>` line per subkey and one
/// `value <name> = <type>:<data>` line per value.
pub fn list_text(path: &str) -> Result<String, u32> {
    let Some(c) = canonical(path) else {
        return Err(ERROR_INVALID_NAME);
    };
    with_registry(|reg| {
        let key = find_key(reg, &c).ok_or(ERROR_FILE_NOT_FOUND)?;
        let mut out = String::new();
        for sub in &key.subkeys {
            out.push_str(&format!("key {}\n", sub.name));
        }
        for (name, value) in &key.values {
            let shown = if name.is_empty() { "(Default)" } else { name.as_str() };
            out.push_str(&format!("value {} = {}\n", shown, value.wire_text()));
        }
        Ok(out)
    })
}

/// Clears the tree (handles included) and re-seeds the built-in defaults.
pub fn reset_to_defaults() {
    REGISTRY.with(|reg| {
        reg.hives.clear();
        reg.handles.clear();
        reg.seeded = true;
        ensure_hives(reg);
        seed_defaults(reg);
    });
}

// --- Persistence -------------------------------------------------------------

fn escape_field(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\p"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape_field(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('p') => out.push('|'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn export_key(key: &Key, path: &str, out: &mut String, root: bool) {
    if !root {
        out.push_str(&format!("K {}\n", escape_field(path)));
    }
    for (name, value) in &key.values {
        let (ty, data) = match value {
            Value::Sz(s) => ("SZ", escape_field(s)),
            Value::Dword(n) => ("DWORD", n.to_string()),
            Value::Binary(b) => ("BIN", hex_encode(b)),
        };
        out.push_str(&format!(
            "V {}|{}|{}|{}\n",
            escape_field(path),
            escape_field(name),
            ty,
            data
        ));
    }
    for sub in &key.subkeys {
        let child = format!("{}\\{}", path, sub.name);
        export_key(sub, &child, out, false);
    }
}

pub fn export_text() -> String {
    with_registry(|reg| {
        let mut out = String::from(FORMAT_HEADER);
        out.push('\n');
        for (i, hive) in reg.hives.iter().take(3).enumerate() {
            let root = [HKLM, HKCU, HKCR][i];
            export_key(hive, root, &mut out, true);
        }
        out
    })
}

fn import_into(reg: &mut Registry, text: &str) -> Result<(), u32> {
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line == FORMAT_HEADER || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("K ") {
            let path = unescape_field(rest);
            let Some(c) = canonical(&path) else {
                continue;
            };
            ensure_key(reg, &c)?;
        } else if let Some(rest) = line.strip_prefix("V ") {
            let fields: Vec<&str> = rest.splitn(4, '|').collect();
            if fields.len() != 4 {
                continue;
            }
            let path = unescape_field(fields[0]);
            let name = unescape_field(fields[1]);
            let Some(c) = canonical(&path) else {
                continue;
            };
            let value = match fields[2] {
                "SZ" => Value::Sz(unescape_field(fields[3])),
                "DWORD" => Value::Dword(fields[3].parse::<u32>().unwrap_or(0)),
                "BIN" => Value::Binary(hex_decode(fields[3]).unwrap_or_default()),
                _ => continue,
            };
            let key = ensure_key(reg, &c)?;
            key.set_value(&name, value);
        }
    }
    Ok(())
}

/// Merges registry text into the in-memory tree (used by load and the smoke test).
pub fn import_text(text: &str) -> Result<(), u32> {
    with_registry(|reg| import_into(reg, text))
}

/// Writes the whole hive to `/registry.dat` on the boot volume.
pub fn save() -> Result<(), &'static str> {
    if !crate::program::has_boot_volume() {
        return Err("no-boot-volume");
    }
    let text = export_text();
    crate::program::write_file(REGISTRY_FILE, text.as_bytes())
}

/// Reads `/registry.dat` from the boot volume and merges it into memory.
pub fn load() -> Result<(), &'static str> {
    if !crate::program::has_boot_volume() {
        return Err("no-boot-volume");
    }
    let data = crate::program::read_file(REGISTRY_FILE)?;
    let text = core::str::from_utf8(&data).map_err(|_| "bad-registry-file")?;
    import_text(text).map_err(|_| "bad-registry-data")
}

fn load_from_boot_volume(reg: &mut Registry) {
    if !crate::program::has_boot_volume() {
        return;
    }
    let Ok(data) = crate::program::read_file(REGISTRY_FILE) else {
        return;
    };
    if let Ok(text) = core::str::from_utf8(&data) {
        let _ = import_into(reg, text);
    }
}

/// Best-effort persistence: every mutation rewrites the hive file when a boot
/// volume is mounted; the in-memory tree stays authoritative if the write fails.
fn persist() {
    if crate::program::has_boot_volume() {
        let _ = save();
    }
}

/// Ensures the built-in defaults exist and loads `/registry.dat` when present.
pub fn init() {
    with_registry(|_| ());
}
