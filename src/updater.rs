//! Non-blocking HTTP OTA Updater with semantic version check, JSON manifest parser, and SHA-256 verification.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fat32::Fat32Volume;
use crate::interrupts::TIMER_HZ;
use crate::net::{HttpJob, HttpResponse, JobPoll};
use crate::ramfs::RamFs;
use crate::version;

pub const DEFAULT_MANIFEST_URL: &str =
    "https://api.github.com/repos/Arvinb1386/rust-os/releases/latest";

#[derive(Clone, Debug)]
pub struct UpdateManifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub notes: String,
}

#[derive(Clone, Debug)]
pub enum UpdateState {
    Idle,
    Checking(String),
    Downloading(String),
    Installing {
        pct: usize,
        label: String,
    },
    UpToDate(String),
    Available(UpdateManifest),
    Downloaded {
        version: String,
        filename: String,
        bytes: usize,
        verified: bool,
        disk_updated: bool,
    },
    Error(String),
}

pub enum UpdateJob {
    Check(HttpJob),
    Download {
        manifest: UpdateManifest,
        http: HttpJob,
    },
    Install {
        manifest: UpdateManifest,
        body: Vec<u8>,
        stage: u8,
        digest: String,
        verified: bool,
        has_backup: bool,
    },
}

impl UpdateJob {
    pub fn start_check(manifest_url: &str) -> Result<Self, &'static str> {
        Ok(Self::Check(HttpJob::start(manifest_url, TIMER_HZ * 12)?))
    }

    pub fn start_download(manifest: UpdateManifest) -> Result<Self, &'static str> {
        if manifest.url.is_empty() {
            return Err("Release has no downloadable asset");
        }
        let http = HttpJob::start(&manifest.url, TIMER_HZ * 30)?;
        Ok(Self::Download { manifest, http })
    }

    pub fn step(
        &mut self,
        ramfs: &mut RamFs,
        mounted_vol: Option<&Fat32Volume>,
    ) -> Option<UpdateState> {
        let mut next_install: Option<UpdateJob> = None;
        let out = match self {
            Self::Check(http) => match http.step() {
                JobPoll::Pending(stage) => Some(UpdateState::Checking(stage)),
                JobPoll::Done(res) => Some(finish_check(res)),
            },
            Self::Download { manifest, http } => match http.step() {
                JobPoll::Pending(stage) => Some(UpdateState::Downloading(stage)),
                JobPoll::Done(res) => match res {
                    Ok(resp) => {
                        if resp.status_code != 200 {
                            Some(UpdateState::Error(format!("Download HTTP {}", resp.status_code)))
                        } else {
                            let is_elf = resp.body.len() > 64 && &resp.body[0..4] == b"\x7fELF";
                            if is_elf && mounted_vol.is_some() {
                                next_install = Some(Self::Install {
                                    manifest: manifest.clone(),
                                    body: resp.body,
                                    stage: 0,
                                    digest: String::new(),
                                    verified: false,
                                    has_backup: false,
                                });
                                Some(UpdateState::Installing {
                                    pct: 10,
                                    label: String::from("Verifying SHA-256 checksum..."),
                                })
                            } else {
                                Some(finish_download(manifest, Ok(resp), ramfs, mounted_vol))
                            }
                        }
                    }
                    Err(e) => Some(UpdateState::Error(e)),
                },
            },
            Self::Install { manifest, body, stage, digest, verified, has_backup } => {
                let Some(vol) = mounted_vol else {
                    return Some(UpdateState::Error(String::from("Disk unmounted")));
                };
                match *stage {
                    0 => {
                        let d = sha256_hex(body);
                        let ver_ok = if !manifest.sha256.is_empty() {
                            if !d.eq_ignore_ascii_case(manifest.sha256.trim()) {
                                return Some(UpdateState::Error(String::from("SHA-256 mismatch!")));
                            }
                            true
                        } else {
                            false
                        };
                        *digest = d;
                        *verified = ver_ok;
                        *stage = 1;
                        Some(UpdateState::Installing {
                            pct: 30,
                            label: String::from("Staging /boot/kernel.new..."),
                        })
                    }
                    1 => {
                        if let Err(e) = vol.write_file("/boot/kernel.new", body) {
                            return Some(UpdateState::Error(format!("Stage write error: {}", e)));
                        }
                        *stage = 2;
                        Some(UpdateState::Installing {
                            pct: 55,
                            label: String::from("Verifying staged kernel..."),
                        })
                    }
                    2 => {
                        match vol.read_file("/boot/kernel.new") {
                            Ok(staged) if staged.len() == body.len() && &staged[0..4] == b"\x7fELF" => {}
                            Ok(_) => {
                                let _ = vol.delete_file("/boot/kernel.new");
                                return Some(UpdateState::Error(String::from("Staged kernel verify failed!")));
                            }
                            Err(e) => {
                                let _ = vol.delete_file("/boot/kernel.new");
                                return Some(UpdateState::Error(format!("Stage readback error: {}", e)));
                            }
                        }
                        *stage = 3;
                        Some(UpdateState::Installing {
                            pct: 70,
                            label: String::from("Backing up previous kernel..."),
                        })
                    }
                    3 => {
                        *has_backup = match vol.read_file("/boot/kernel") {
                            Ok(prev) if prev.len() > 64 && &prev[0..4] == b"\x7fELF" => {
                                vol.write_file("/boot/kernel.bak", &prev).is_ok()
                            }
                            _ => false,
                        };
                        *stage = 4;
                        Some(UpdateState::Installing {
                            pct: 85,
                            label: String::from("Installing /boot/kernel..."),
                        })
                    }
                    4 => {
                        if let Err(e) = vol.write_file("/boot/kernel", body) {
                            return Some(UpdateState::Error(format!("Disk write error: {}", e)));
                        }
                        let _ = vol.delete_file("/boot/kernel.new");
                        let ver_clean = manifest.version.trim_start_matches('v');
                        let conf = if *has_backup {
                            format!(
                                "timeout: 0\n\n/Allin OS v{}\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: installed=1\n\n/Allin OS (Previous)\n    protocol: limine\n    path: boot():/boot/kernel.bak\n    cmdline: installed=1\n",
                                ver_clean
                            )
                        } else {
                            format!(
                                "timeout: 0\n\n/Allin OS v{}\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: installed=1\n",
                                ver_clean
                            )
                        };
                        if let Err(e) = vol.write_file("/boot/limine/limine.conf", conf.as_bytes()) {
                            return Some(UpdateState::Error(format!("Config write error: {}", e)));
                        }
                        *stage = 5;
                        Some(UpdateState::Downloaded {
                            version: manifest.version.clone(),
                            filename: String::from("/boot/kernel (Disk)"),
                            bytes: body.len(),
                            verified: *verified,
                            disk_updated: true,
                        })
                    }
                    _ => Some(UpdateState::Downloaded {
                        version: manifest.version.clone(),
                        filename: String::from("/boot/kernel (Disk)"),
                        bytes: body.len(),
                        verified: *verified,
                        disk_updated: true,
                    }),
                }
            }
        };
        if let Some(job) = next_install {
            *self = job;
        }
        out
    }

    pub fn is_done_state(state: &UpdateState) -> bool {
        !matches!(
            state,
            UpdateState::Checking(_) | UpdateState::Downloading(_) | UpdateState::Installing { .. }
        )
    }
}

#[derive(Eq, PartialEq)]
struct SemVer<'a> {
    major: u32,
    minor: u32,
    patch: u32,
    is_stable: bool,
    pre: &'a str,
}

impl Ord for SemVer<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.major, self.minor, self.patch, self.is_stable, self.pre).cmp(&(
            other.major,
            other.minor,
            other.patch,
            other.is_stable,
            other.pre,
        ))
    }
}

impl PartialOrd for SemVer<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(s: &str) -> SemVer<'_> {
    let clean = s.trim().trim_start_matches('v');
    let no_build = clean.split('+').next().unwrap_or(clean);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, p),
        None => (no_build, ""),
    };
    let mut it = core.split('.');
    let major = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let minor = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    let patch = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
    SemVer {
        major,
        minor,
        patch,
        is_stable: pre.is_empty(),
        pre,
    }
}

pub fn is_newer(remote: &str, local: &str) -> bool {
    parse_semver(remote) > parse_semver(local)
}

fn parse_json_string_at(bytes: &[u8], mut i: usize) -> Option<(String, usize)> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let mut out = String::new();
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if escaped {
            match b {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => {}
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                other => out.push(other as char),
            }
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some((out, i));
        } else {
            out.push(b as char);
        }
    }
    None
}

fn json_str_field_at_depth(json: &str, key: &str, target_depth: usize) -> Option<String> {
    let b = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let (s, next_i) = parse_json_string_at(b, i)?;
                i = next_i;
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < b.len() && b[j] == b':' {
                    j += 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if depth == target_depth && s == key && b.get(j) == Some(&b'"') {
                        return parse_json_string_at(b, j).map(|(v, _)| v);
                    }
                    i = j;
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn json_asset_download_url(json: &str) -> Option<String> {
    // Look for "browser_download_url" inside "assets": [ { ... } ] (depth 3), or shallower.
    json_str_field_at_depth(json, "browser_download_url", 3)
        .or_else(|| json_str_field_at_depth(json, "browser_download_url", 2))
        .or_else(|| json_str_field_at_depth(json, "browser_download_url", 1))
}

#[derive(Default)]
struct JsonAsset {
    name: String,
    url: String,
    sha256: String,
}

/// Collects the objects of the top-level "assets": [ { ... }, ... ] array.
/// Handles both GitHub Releases API assets (browser_download_url + digest
/// "sha256:<hex>") and the repo's releases/latest.json (name, browser_download_url,
/// sha256, size). Other keys/objects are skipped safely, including escaped strings.
fn parse_json_assets(json: &str) -> alloc::vec::Vec<JsonAsset> {
    let b = json.as_bytes();
    let mut out: alloc::vec::Vec<JsonAsset> = alloc::vec::Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut cur: Option<JsonAsset> = None;
    while i < b.len() {
        match b[i] {
            b'{' => {
                depth += 1;
                if depth == 3 {
                    cur = Some(JsonAsset::default());
                }
                i += 1;
            }
            b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                if depth == 3 {
                    if let Some(a) = cur.take() {
                        if !a.url.is_empty() {
                            out.push(a);
                        }
                    }
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let Some((key, next_i)) = parse_json_string_at(b, i) else {
                    break;
                };
                i = next_i;
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < b.len() && b[j] == b':' {
                    j += 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if depth == 3 {
                        if let Some(asset) = cur.as_mut() {
                            if b.get(j) == Some(&b'"') {
                                if let Some((v, nj)) = parse_json_string_at(b, j) {
                                    match key.as_str() {
                                        "name" => asset.name = v,
                                        "browser_download_url" => asset.url = v,
                                        "url" => {
                                            if asset.url.is_empty() {
                                                asset.url = v;
                                            }
                                        }
                                        "sha256" => asset.sha256 = v,
                                        "digest" => {
                                            let v = v.trim();
                                            if let Some(hex) = v.strip_prefix("sha256:") {
                                                asset.sha256 = String::from(hex);
                                            } else if v.len() == 64 {
                                                asset.sha256 = String::from(v);
                                            }
                                        }
                                        _ => {}
                                    }
                                    i = nj;
                                    continue;
                                }
                            }
                        }
                    }
                    if b.get(j) == Some(&b'"') {
                        if let Some((_, nj)) = parse_json_string_at(b, j) {
                            i = nj;
                            continue;
                        }
                    }
                    i = j;
                    continue;
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

/// Picks the best downloadable asset: a kernel ELF first (needed for on-disk OTA),
/// then any other asset. Returns (url, sha256).
fn select_release_asset(json: &str) -> (String, String) {
    let assets = parse_json_assets(json);
    let is_kernel = |a: &JsonAsset| {
        let n = a.name.to_ascii_lowercase();
        n.ends_with(".elf") || n.contains("kernel")
    };
    let chosen = assets
        .iter()
        .find(|a| is_kernel(a))
        .or_else(|| assets.first());
    match chosen {
        Some(a) => (a.url.clone(), a.sha256.clone()),
        None => (json_asset_download_url(json).unwrap_or_default(), String::new()),
    }
}

fn sanitize_ascii_line(s: &str, max_len: usize) -> String {
    let mut out = String::new();
    for line in s.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim_start_matches('-').trim();
        if trimmed.is_empty() {
            continue;
        }
        for ch in trimmed.chars() {
            if out.len() >= max_len {
                return out;
            }
            if ch.is_ascii() && !ch.is_ascii_control() {
                out.push(ch);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    out
}

fn finish_check(res: Result<HttpResponse, String>) -> UpdateState {
    let resp = match res {
        Ok(r) => r,
        Err(e) => return UpdateState::Error(e),
    };
    if resp.status_code != 200 {
        return UpdateState::Error(format!("HTTP {}", resp.status_code));
    }
    let text = match core::str::from_utf8(&resp.body) {
        Ok(s) => s,
        Err(_) => return UpdateState::Error(String::from("Invalid UTF-8 manifest")),
    };

    // Support both GitHub Releases API JSON (`tag_name`) and custom `latest.json` (`version`).
    let (remote_ver, url, sha256, notes) = if let Some(tag) = json_str_field_at_depth(text, "tag_name", 1) {
        let (asset_url, asset_sha256) = select_release_asset(text);
        let asset_sha256 = if asset_sha256.is_empty() {
            json_str_field_at_depth(text, "sha256", 1).unwrap_or_default()
        } else {
            asset_sha256
        };
        let name = json_str_field_at_depth(text, "name", 1).unwrap_or_default();
        let body = json_str_field_at_depth(text, "body", 1).unwrap_or_default();
        let note_src = if !name.is_empty() {
            name
        } else if !body.is_empty() {
            body
        } else {
            String::from("GitHub release available.")
        };
        let notes = sanitize_ascii_line(&note_src, 56);
        (tag, asset_url, asset_sha256, notes)
    } else if let Some(ver) = json_str_field_at_depth(text, "version", 1) {
        let url = json_str_field_at_depth(text, "url", 1).unwrap_or_default();
        let sha256 = json_str_field_at_depth(text, "sha256", 1).unwrap_or_default();
        let notes_raw = json_str_field_at_depth(text, "notes", 1)
            .unwrap_or_else(|| String::from("New release available."));
        (ver, url, sha256, sanitize_ascii_line(&notes_raw, 56))
    } else {
        return UpdateState::Error(String::from("Missing 'tag_name' or 'version'"));
    };

    if is_newer(&remote_ver, version::VERSION) {
        UpdateState::Available(UpdateManifest {
            version: remote_ver,
            url,
            sha256,
            notes,
        })
    } else {
        UpdateState::UpToDate(remote_ver)
    }
}

fn finish_download(
    manifest: &UpdateManifest,
    res: Result<HttpResponse, String>,
    ramfs: &mut RamFs,
    mounted_vol: Option<&Fat32Volume>,
) -> UpdateState {
    let resp = match res {
        Ok(r) => r,
        Err(e) => return UpdateState::Error(e),
    };
    if resp.status_code != 200 {
        return UpdateState::Error(format!("Download HTTP {}", resp.status_code));
    }

    let digest = sha256_hex(&resp.body);
    let verified = if !manifest.sha256.is_empty() {
        if !digest.eq_ignore_ascii_case(manifest.sha256.trim()) {
            return UpdateState::Error(String::from("SHA-256 mismatch!"));
        }
        true
    } else {
        false
    };

    let ver_clean = manifest.version.trim_start_matches('v');
    let is_elf = resp.body.len() > 64 && &resp.body[0..4] == b"\x7fELF";

    if is_elf {
        if let Some(vol) = mounted_vol {
            // 1. Stage to /boot/kernel.new and verify read-back before touching /boot/kernel.
            if let Err(e) = vol.write_file("/boot/kernel.new", &resp.body) {
                return UpdateState::Error(format!("Stage write error: {}", e));
            }
            match vol.read_file("/boot/kernel.new") {
                Ok(staged) if staged.len() == resp.body.len() && sha256_hex(&staged) == digest => {}
                Ok(_) => {
                    let _ = vol.delete_file("/boot/kernel.new");
                    return UpdateState::Error(String::from("Staged kernel verify failed!"));
                }
                Err(e) => {
                    let _ = vol.delete_file("/boot/kernel.new");
                    return UpdateState::Error(format!("Stage readback error: {}", e));
                }
            }

            // 2. Preserve current /boot/kernel as /boot/kernel.bak for Limine rollback.
            let has_backup = match vol.read_file("/boot/kernel") {
                Ok(prev) if prev.len() > 64 && &prev[0..4] == b"\x7fELF" => {
                    vol.write_file("/boot/kernel.bak", &prev).is_ok()
                }
                _ => false,
            };

            // 3. Replace /boot/kernel and verify read-back.
            if let Err(e) = vol.write_file("/boot/kernel", &resp.body) {
                return UpdateState::Error(format!("Disk write error: {}", e));
            }
            match vol.read_file("/boot/kernel") {
                Ok(installed) if installed.len() == resp.body.len() && sha256_hex(&installed) == digest => {}
                _ => {
                    // Best-effort restore from /boot/kernel.bak if verification failed.
                    if has_backup {
                        if let Ok(prev) = vol.read_file("/boot/kernel.bak") {
                            let _ = vol.write_file("/boot/kernel", &prev);
                        }
                    }
                    let _ = vol.delete_file("/boot/kernel.new");
                    return UpdateState::Error(String::from("Installed kernel verify failed!"));
                }
            }
            let _ = vol.delete_file("/boot/kernel.new");

            let conf = if has_backup {
                format!(
                    "timeout: 0\n\n/Allin OS v{}\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: installed=1\n\n/Allin OS (Previous)\n    protocol: limine\n    path: boot():/boot/kernel.bak\n    cmdline: installed=1\n",
                    ver_clean
                )
            } else {
                format!(
                    "timeout: 0\n\n/Allin OS v{}\n    protocol: limine\n    path: boot():/boot/kernel\n    cmdline: installed=1\n",
                    ver_clean
                )
            };
            if let Err(e) = vol.write_file("/boot/limine/limine.conf", conf.as_bytes()) {
                return UpdateState::Error(format!("Config write error: {}", e));
            }
            return UpdateState::Downloaded {
                version: manifest.version.clone(),
                filename: String::from("/boot/kernel (Disk)"),
                bytes: resp.body.len(),
                verified,
                disk_updated: true,
            };
        }
    }

    let filename = format!("update-v{}.txt", ver_clean);
    let report = format!(
        "Allin OS Update Package v{}\n\
         Source   : {}\n\
         Size     : {} bytes\n\
         SHA-256  : {}\n\
         Verified : {}\n\
         ELF      : {}\n\n\
         Notes:\n{}\n\n\
         Note: Booted from live ISO or no writable FAT32 disk mounted.\n\
         Install Allin OS to disk first to enable persistent Reboot updates.\n",
        ver_clean,
        manifest.url,
        resp.body.len(),
        digest,
        if verified { "YES" } else { "SKIPPED (no hash)" },
        if is_elf { "YES" } else { "NO (package)" },
        manifest.notes
    );
    ramfs.write(&filename, &report);

    UpdateState::Downloaded {
        version: manifest.version.clone(),
        filename,
        bytes: resp.body.len(),
        verified,
        disk_updated: false,
    }
}

// --- Compact Pure-Rust SHA-256 ---
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = alloc::vec::Vec::from(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}
