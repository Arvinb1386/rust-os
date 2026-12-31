//! Pure-Rust FAT32 read/write filesystem with MBR partitioning and VFAT Long File Name (LFN) support.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::disk::{self, SECTOR_SIZE};

pub const PART_START_LBA: u64 = 2048;
const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_DIR: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;
const FAT_EOC: u32 = 0x0FFF_FFF8;

#[derive(Clone, Debug)]
pub struct FatEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u32,
    pub first_cluster: u32,
    pub attr: u8,
    /// Last-write time from the directory entry, as Unix seconds (0 when unknown).
    pub mtime: u64,
}

#[derive(Clone, Debug)]
pub struct Fat32Volume {
    pub disk_id: usize,
    pub part_lba: u64,
    #[allow(dead_code)]
    pub part_sectors: u64,
    pub sec_per_clus: u32,
    pub rsvd_sec: u32,
    pub num_fats: u32,
    pub fat_sz: u32,
    pub root_clus: u32,
    pub total_clusters: u32,
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Formats `disk_id` with an MBR (using `limine_boot_bin` sectors 0..64 if provided),
/// creates a single active FAT32 LBA (`0x0C`) partition at LBA 2048, and mounts it.
pub fn format_mbr_fat32(
    disk_id: usize,
    total_sectors: u64,
    limine_boot_bin: Option<&[u8]>,
) -> Result<Fat32Volume, &'static str> {
    if total_sectors <= PART_START_LBA + 70_000 {
        return Err("Disk too small for FAT32 (need >= 36 MiB)");
    }

    let part_sectors = total_sectors - PART_START_LBA;
    let sec_per_clus: u32 = if part_sectors < 262_144 {
        1 // < 128 MiB -> 512 B clusters (ensures >= 65525 clusters for FAT32)
    } else if part_sectors < 2_097_152 {
        8 // < 1 GiB -> 4 KiB clusters
    } else if part_sectors < 16_777_216 {
        16 // < 8 GiB -> 8 KiB clusters
    } else {
        64 // >= 8 GiB -> 32 KiB clusters
    };

    let rsvd_sec: u32 = 32;
    let num_fats: u32 = 2;
    let approx_clus = (part_sectors as u32).saturating_sub(rsvd_sec) / sec_per_clus;
    let fat_sz = ((approx_clus + 2) * 4).div_ceil(SECTOR_SIZE as u32);
    let data_secs = (part_sectors as u32).saturating_sub(rsvd_sec + num_fats * fat_sz);
    let total_clusters = data_secs / sec_per_clus;
    if total_clusters < 65525 {
        return Err("Disk too small for FAT32 cluster count");
    }

    // 1. Write MBR + Limine stage2 sectors (LBA 0..64)
    let mut boot_area = vec![0u8; 64 * SECTOR_SIZE];
    if let Some(bin) = limine_boot_bin {
        let copy_len = bin.len().min(boot_area.len());
        boot_area[..copy_len].copy_from_slice(&bin[..copy_len]);
    }
    // Preserve/set MBR partition entry 1 (0x1BE..0x1CE) and 0x55AA signature.
    boot_area[446..510].fill(0);
    boot_area[446] = 0x80; // Bootable
    boot_area[447] = 0xFE;
    boot_area[448] = 0xFF;
    boot_area[449] = 0xFF;
    boot_area[450] = 0x0C; // FAT32 LBA
    boot_area[451] = 0xFE;
    boot_area[452] = 0xFF;
    boot_area[453] = 0xFF;
    write_u32(&mut boot_area, 454, PART_START_LBA as u32);
    write_u32(
        &mut boot_area,
        458,
        part_sectors.min(u32::MAX as u64) as u32,
    );
    boot_area[510] = 0x55;
    boot_area[511] = 0xAA;
    disk::write_sectors(disk_id, 0, 64, &boot_area)?;

    // 2. Write FAT32 BPB (LBA 2048) & backup BPB (LBA 2048 + 6)
    let mut bpb = [0u8; SECTOR_SIZE];
    bpb[0] = 0xEB;
    bpb[1] = 0x58;
    bpb[2] = 0x90;
    bpb[3..11].copy_from_slice(b"RUSTOS  ");
    write_u16(&mut bpb, 11, SECTOR_SIZE as u16);
    bpb[13] = sec_per_clus as u8;
    write_u16(&mut bpb, 14, rsvd_sec as u16);
    bpb[16] = num_fats as u8;
    write_u16(&mut bpb, 17, 0); // root_ent_cnt = 0 for FAT32
    write_u16(&mut bpb, 19, 0); // tot_sec16 = 0
    bpb[21] = 0xF8; // media fixed disk
    write_u16(&mut bpb, 22, 0); // fat_sz16 = 0
    write_u16(&mut bpb, 24, 63);
    write_u16(&mut bpb, 26, 255);
    write_u32(&mut bpb, 28, PART_START_LBA as u32);
    write_u32(&mut bpb, 32, part_sectors.min(u32::MAX as u64) as u32);
    write_u32(&mut bpb, 36, fat_sz);
    write_u16(&mut bpb, 40, 0);
    write_u16(&mut bpb, 42, 0);
    write_u32(&mut bpb, 44, 2); // root_clus = 2
    write_u16(&mut bpb, 48, 1); // fsinfo sector
    write_u16(&mut bpb, 50, 6); // backup boot sector
    bpb[64] = 0x80;
    bpb[66] = 0x29;
    write_u32(&mut bpb, 67, 0x5255_5354);
    bpb[71..82].copy_from_slice(b"RUST OS    ");
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    disk::write_sectors(disk_id, PART_START_LBA, 1, &bpb)?;
    disk::write_sectors(disk_id, PART_START_LBA + 6, 1, &bpb)?;

    // 3. Write FSInfo sector (LBA 2049)
    let mut fsinfo = [0u8; SECTOR_SIZE];
    write_u32(&mut fsinfo, 0, 0x4161_5252);
    write_u32(&mut fsinfo, 484, 0x6141_7272);
    write_u32(&mut fsinfo, 488, total_clusters.saturating_sub(1));
    write_u32(&mut fsinfo, 492, 3);
    fsinfo[510] = 0x55;
    fsinfo[511] = 0xAA;
    disk::write_sectors(disk_id, PART_START_LBA + 1, 1, &fsinfo)?;
    disk::write_sectors(disk_id, PART_START_LBA + 7, 1, &fsinfo)?;

    // 4. Zero both FAT tables and initialize clusters 0, 1, 2 (root dir)
    let zero_chunk = vec![0u8; 64 * SECTOR_SIZE];
    let fat_total_secs = num_fats * fat_sz;
    let mut sec = 0u32;
    while sec < fat_total_secs {
        let cnt = (fat_total_secs - sec).min(64);
        disk::write_sectors(
            disk_id,
            PART_START_LBA + rsvd_sec as u64 + sec as u64,
            cnt as usize,
            &zero_chunk[..cnt as usize * SECTOR_SIZE],
        )?;
        sec += cnt;
    }

    let mut fat0 = [0u8; SECTOR_SIZE];
    write_u32(&mut fat0, 0, 0x0FFF_FFF8);
    write_u32(&mut fat0, 4, 0x0FFF_FFFF);
    write_u32(&mut fat0, 8, 0x0FFF_FFFF); // cluster 2 (root dir) EOC
    for f in 0..num_fats {
        disk::write_sectors(
            disk_id,
            PART_START_LBA + rsvd_sec as u64 + (f * fat_sz) as u64,
            1,
            &fat0,
        )?;
    }

    // 5. Zero root directory cluster (cluster 2)
    let clus_zeros = vec![0u8; sec_per_clus as usize * SECTOR_SIZE];
    let root_lba = PART_START_LBA + (rsvd_sec + num_fats * fat_sz) as u64;
    disk::write_sectors(disk_id, root_lba, sec_per_clus as usize, &clus_zeros)?;
    disk::flush(disk_id)?;

    Ok(Fat32Volume {
        disk_id,
        part_lba: PART_START_LBA,
        part_sectors,
        sec_per_clus,
        rsvd_sec,
        num_fats,
        fat_sz,
        root_clus: 2,
        total_clusters,
    })
}

/// Mounts an existing FAT32 partition on `disk_id`.
pub fn mount(disk_id: usize) -> Result<Fat32Volume, &'static str> {
    let mut mbr = [0u8; SECTOR_SIZE];
    disk::read_sectors(disk_id, 0, 1, &mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err("No MBR signature");
    }

    let mut part_lba = 0u64;
    let mut part_sectors = 0u64;
    for i in 0..4usize {
        let off = 446 + i * 16;
        let ptype = mbr[off + 4];
        if matches!(ptype, 0x0B | 0x0C) {
            part_lba = read_u32(&mbr, off + 8) as u64;
            part_sectors = read_u32(&mbr, off + 12) as u64;
            break;
        }
    }
    if part_lba == 0 {
        return Err("No FAT32 partition");
    }

    let mut bpb = [0u8; SECTOR_SIZE];
    disk::read_sectors(disk_id, part_lba, 1, &mut bpb)?;
    if bpb[510] != 0x55 || bpb[511] != 0xAA {
        return Err("Invalid FAT32 BPB");
    }
    let bytes_per_sec = read_u16(&bpb, 11) as usize;
    let sec_per_clus = bpb[13] as u32;
    let rsvd_sec = read_u16(&bpb, 14) as u32;
    let num_fats = bpb[16] as u32;
    let fat_sz = read_u32(&bpb, 36);
    let root_clus = read_u32(&bpb, 44);
    if bytes_per_sec != SECTOR_SIZE || sec_per_clus == 0 || fat_sz == 0 || root_clus < 2 {
        return Err("Unsupported FAT32 geometry");
    }
    let data_secs = (part_sectors as u32).saturating_sub(rsvd_sec + num_fats * fat_sz);
    let total_clusters = data_secs / sec_per_clus;

    Ok(Fat32Volume {
        disk_id,
        part_lba,
        part_sectors,
        sec_per_clus,
        rsvd_sec,
        num_fats,
        fat_sz,
        root_clus,
        total_clusters,
    })
}

impl Fat32Volume {
    #[inline]
    fn cluster_size(&self) -> usize {
        self.sec_per_clus as usize * SECTOR_SIZE
    }

    #[inline]
    fn data_start_lba(&self) -> u64 {
        self.part_lba + (self.rsvd_sec + self.num_fats * self.fat_sz) as u64
    }

    #[inline]
    fn cluster_lba(&self, clus: u32) -> u64 {
        self.data_start_lba() + ((clus - 2) as u64) * (self.sec_per_clus as u64)
    }

    fn read_fat(&self, clus: u32) -> Result<u32, &'static str> {
        let fat_offset = clus * 4;
        let sec = self.part_lba + self.rsvd_sec as u64 + (fat_offset / SECTOR_SIZE as u32) as u64;
        let off = (fat_offset % SECTOR_SIZE as u32) as usize;
        let mut buf = [0u8; SECTOR_SIZE];
        disk::read_sectors(self.disk_id, sec, 1, &mut buf)?;
        Ok(read_u32(&buf, off) & 0x0FFF_FFFF)
    }

    fn write_fat(&self, clus: u32, val: u32) -> Result<(), &'static str> {
        let fat_offset = clus * 4;
        let sec_rel = (fat_offset / SECTOR_SIZE as u32) as u64;
        let off = (fat_offset % SECTOR_SIZE as u32) as usize;
        for f in 0..self.num_fats {
            let sec = self.part_lba + self.rsvd_sec as u64 + (f * self.fat_sz) as u64 + sec_rel;
            let mut buf = [0u8; SECTOR_SIZE];
            disk::read_sectors(self.disk_id, sec, 1, &mut buf)?;
            let old = read_u32(&buf, off) & 0xF000_0000;
            write_u32(&mut buf, off, old | (val & 0x0FFF_FFFF));
            disk::write_sectors(self.disk_id, sec, 1, &buf)?;
        }
        Ok(())
    }

    fn read_cluster(&self, clus: u32, buf: &mut [u8]) -> Result<(), &'static str> {
        disk::read_sectors(self.disk_id, self.cluster_lba(clus), self.sec_per_clus as usize, buf)
    }

    fn write_cluster(&self, clus: u32, buf: &[u8]) -> Result<(), &'static str> {
        disk::write_sectors(self.disk_id, self.cluster_lba(clus), self.sec_per_clus as usize, buf)
    }

    fn alloc_cluster(&self) -> Result<u32, &'static str> {
        self.alloc_cluster_from(2)
    }

    fn alloc_cluster_from(&self, hint: u32) -> Result<u32, &'static str> {
        let max_clus = self.total_clusters + 2;
        let start = if hint >= 2 && hint < max_clus { hint } else { 2 };
        let mut buf = [0u8; SECTOR_SIZE];
        let mut cur_sec = u64::MAX;
        for pass in 0..2 {
            let (from, to) = if pass == 0 { (start, max_clus) } else { (2, start) };
            for c in from..to {
                let fat_off = c * 4;
                let sec = self.part_lba + self.rsvd_sec as u64 + (fat_off / SECTOR_SIZE as u32) as u64;
                if sec != cur_sec {
                    disk::read_sectors(self.disk_id, sec, 1, &mut buf)?;
                    cur_sec = sec;
                }
                let off = (fat_off % SECTOR_SIZE as u32) as usize;
                if (read_u32(&buf, off) & 0x0FFF_FFFF) == 0 {
                    self.write_fat(c, 0x0FFF_FFFF)?;
                    let zeros = vec![0u8; self.cluster_size()];
                    self.write_cluster(c, &zeros)?;
                    return Ok(c);
                }
            }
        }
        Err("FAT32 disk full")
    }

    fn free_chain(&self, mut clus: u32) -> Result<(), &'static str> {
        while clus >= 2 && clus < FAT_EOC {
            let next = self.read_fat(clus)?;
            self.write_fat(clus, 0)?;
            clus = next;
        }
        Ok(())
    }

    fn cluster_chain(&self, start: u32) -> Result<Vec<u32>, &'static str> {
        let mut chain = Vec::new();
        let mut c = start;
        while c >= 2 && c < FAT_EOC {
            chain.push(c);
            if chain.len() > 262_144 {
                return Err("FAT32 cluster loop");
            }
            c = self.read_fat(c)?;
        }
        Ok(chain)
    }

    fn read_dir_entries_raw(&self, dir_clus: u32) -> Result<Vec<(FatEntry, usize, usize)>, &'static str> {
        let chain = self.cluster_chain(dir_clus)?;
        let csize = self.cluster_size();
        let mut out = Vec::new();
        let mut lfn_parts: Vec<(u8, String)> = Vec::new();
        let mut buf = vec![0u8; csize];

        for (ci, &clus) in chain.iter().enumerate() {
            self.read_cluster(clus, &mut buf)?;
            for slot in 0..(csize / 32) {
                let ent = &buf[slot * 32..(slot + 1) * 32];
                let first = ent[0];
                if first == 0x00 {
                    return Ok(out);
                }
                if first == 0xE5 {
                    lfn_parts.clear();
                    continue;
                }
                let attr = ent[11];
                if attr == ATTR_LFN {
                    let seq = first & 0x1F;
                    lfn_parts.push((seq, decode_lfn_entry(ent)));
                    continue;
                }
                if (attr & 0x08) != 0 {
                    lfn_parts.clear();
                    continue; // Volume label
                }
                let name = if !lfn_parts.is_empty() {
                    lfn_parts.sort_by_key(|(s, _)| *s);
                    let mut full = String::new();
                    for (_, part) in &lfn_parts {
                        full.push_str(part);
                    }
                    lfn_parts.clear();
                    full
                } else {
                    decode_short_name_cased(&ent[0..11], ent[12])
                };
                let hi = read_u16(ent, 20) as u32;
                let lo = read_u16(ent, 26) as u32;
                let first_cluster = (hi << 16) | lo;
                let size = read_u32(ent, 28);
                let is_dir = (attr & ATTR_DIR) != 0;
                let write_time = read_u16(ent, 22);
                let write_date = read_u16(ent, 24);
                out.push((
                    FatEntry {
                        name,
                        is_dir,
                        size,
                        first_cluster,
                        attr,
                        mtime: fat_datetime_to_unix(write_date, write_time),
                    },
                    ci,
                    slot,
                ));
            }
        }
        Ok(out)
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<FatEntry>, &'static str> {
        let dir_clus = self.resolve_dir(path)?;
        let entries = self.read_dir_entries_raw(dir_clus)?;
        Ok(entries
            .into_iter()
            .map(|(e, _, _)| e)
            .filter(|e| e.name != "." && e.name != "..")
            .collect())
    }

    fn resolve_dir(&self, path: &str) -> Result<u32, &'static str> {
        let mut cur = self.root_clus;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let entries = self.read_dir_entries_raw(cur)?;
            let found = entries
                .into_iter()
                .find(|(e, _, _)| e.is_dir && e.name.eq_ignore_ascii_case(seg))
                .ok_or("Directory not found")?;
            cur = if found.0.first_cluster < 2 {
                self.root_clus
            } else {
                found.0.first_cluster
            };
        }
        Ok(cur)
    }

    fn resolve_parent(&self, path: &str, create_dirs: bool) -> Result<(u32, String), &'static str> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err("Empty path");
        }
        let filename = String::from(*parts.last().ok_or("Empty path")?);
        let mut cur = self.root_clus;
        for &dir_name in &parts[..parts.len() - 1] {
            let entries = self.read_dir_entries_raw(cur)?;
            if let Some((e, _, _)) = entries
                .into_iter()
                .find(|(e, _, _)| e.is_dir && e.name.eq_ignore_ascii_case(dir_name))
            {
                cur = e.first_cluster.max(2);
            } else if create_dirs {
                cur = self.create_subdir(cur, dir_name)?;
            } else {
                return Err("Parent directory not found");
            }
        }
        Ok((cur, filename))
    }

    fn create_subdir(&self, parent_clus: u32, name: &str) -> Result<u32, &'static str> {
        let new_clus = self.alloc_cluster()?;
        let csize = self.cluster_size();
        let mut buf = vec![0u8; csize];
        // "." entry
        buf[0..11].copy_from_slice(b".          ");
        buf[11] = ATTR_DIR;
        write_u16(&mut buf, 20, (new_clus >> 16) as u16);
        write_u16(&mut buf, 26, (new_clus & 0xFFFF) as u16);
        // ".." entry
        buf[32..43].copy_from_slice(b"..         ");
        buf[43] = ATTR_DIR;
        let p_ref = if parent_clus == self.root_clus { 0 } else { parent_clus };
        write_u16(&mut buf, 52, (p_ref >> 16) as u16);
        write_u16(&mut buf, 58, (p_ref & 0xFFFF) as u16);
        self.write_cluster(new_clus, &buf)?;

        self.insert_dir_entry(parent_clus, name, ATTR_DIR, new_clus, 0)?;
        Ok(new_clus)
    }

    fn insert_dir_entry(
        &self,
        dir_clus: u32,
        name: &str,
        attr: u8,
        first_clus: u32,
        size: u32,
    ) -> Result<(), &'static str> {
        let short = make_short_name(name);
        let need_lfn = !is_exact_83(name, &short);
        let lfn_count = if need_lfn { name.len().div_ceil(13) } else { 0 };
        let needed_slots = lfn_count + 1;

        let mut chain = self.cluster_chain(dir_clus)?;
        let csize = self.cluster_size();
        let slots_per_clus = csize / 32;

        // Find `needed_slots` contiguous free/end slots across the directory chain.
        let mut run = 0usize;
        let mut run_start = (0usize, 0usize);
        let mut found: Option<(usize, usize)> = None;
        let mut buf = vec![0u8; csize];

        'outer: for (ci, &clus) in chain.iter().enumerate() {
            self.read_cluster(clus, &mut buf)?;
            for s in 0..slots_per_clus {
                let first = buf[s * 32];
                if first == 0x00 || first == 0xE5 {
                    if run == 0 {
                        run_start = (ci, s);
                    }
                    run += 1;
                    if run == needed_slots {
                        found = Some(run_start);
                        break 'outer;
                    }
                } else {
                    run = 0;
                }
            }
        }

        if found.is_none() {
            let new_clus = self.alloc_cluster()?;
            let last = *chain.last().ok_or("Empty dir chain")?;
            self.write_fat(last, new_clus)?;
            chain.push(new_clus);
            found = Some((chain.len() - 1, 0));
        }

        let (start_ci, start_slot) = found.ok_or("No free directory slot")?;
        let mut records: Vec<[u8; 32]> = Vec::with_capacity(needed_slots);
        if need_lfn {
            let csum = short_name_checksum(&short);
            let utf16: Vec<u16> = name.encode_utf16().collect();
            for seq in (1..=lfn_count).rev() {
                let mut rec = [0u8; 32];
                let ord = (seq as u8) | if seq == lfn_count { 0x40 } else { 0 };
                rec[0] = ord;
                rec[11] = ATTR_LFN;
                rec[13] = csum;
                let base = (seq - 1) * 13;
                let mut chars = [0xFFFFu16; 13];
                for j in 0..13 {
                    let idx = base + j;
                    if idx < utf16.len() {
                        chars[j] = utf16[idx];
                    } else if idx == utf16.len() {
                        chars[j] = 0x0000;
                    }
                }
                for j in 0..5 {
                    write_u16(&mut rec, 1 + j * 2, chars[j]);
                }
                for j in 0..6 {
                    write_u16(&mut rec, 14 + j * 2, chars[5 + j]);
                }
                for j in 0..2 {
                    write_u16(&mut rec, 28 + j * 2, chars[11 + j]);
                }
                records.push(rec);
            }
        }

        let mut sfn = [0u8; 32];
        sfn[0..11].copy_from_slice(&short);
        sfn[11] = attr;
        let (wdate, wtime) = unix_to_fat_datetime(crate::rtc::unix_timestamp());
        write_u16(&mut sfn, 22, wtime);
        write_u16(&mut sfn, 24, wdate);
        write_u16(&mut sfn, 20, (first_clus >> 16) as u16);
        write_u16(&mut sfn, 26, (first_clus & 0xFFFF) as u16);
        write_u32(&mut sfn, 28, size);
        records.push(sfn);

        let mut ci = start_ci;
        let mut slot = start_slot;
        self.read_cluster(chain[ci], &mut buf)?;
        for rec in records {
            buf[slot * 32..(slot + 1) * 32].copy_from_slice(&rec);
            slot += 1;
            if slot == slots_per_clus {
                self.write_cluster(chain[ci], &buf)?;
                ci += 1;
                if ci >= chain.len() {
                    let nc = self.alloc_cluster()?;
                    let last = *chain.last().ok_or("Empty dir chain")?;
                    self.write_fat(last, nc)?;
                    chain.push(nc);
                }
                self.read_cluster(chain[ci], &mut buf)?;
                slot = 0;
            }
        }
        self.write_cluster(chain[ci], &buf)?;
        Ok(())
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, &'static str> {
        let (dir_clus, filename) = self.resolve_parent(path, false)?;
        let entries = self.read_dir_entries_raw(dir_clus)?;
        let (entry, _, _) = entries
            .into_iter()
            .find(|(e, _, _)| !e.is_dir && e.name.eq_ignore_ascii_case(&filename))
            .ok_or("File not found")?;

        if entry.size == 0 || entry.first_cluster < 2 {
            return Ok(Vec::new());
        }

        let chain = self.cluster_chain(entry.first_cluster)?;
        let csize = self.cluster_size();
        let mut out = Vec::with_capacity(entry.size as usize);
        let mut buf = vec![0u8; csize];
        for &clus in &chain {
            self.read_cluster(clus, &mut buf)?;
            let remain = (entry.size as usize).saturating_sub(out.len());
            let take = remain.min(csize);
            out.extend_from_slice(&buf[..take]);
            if out.len() >= entry.size as usize {
                break;
            }
        }
        Ok(out)
    }

    pub fn delete_file(&self, path: &str) -> Result<(), &'static str> {
        let (dir_clus, filename) = self.resolve_parent(path, false)?;
        self.delete_in_dir(dir_clus, &filename)
    }

    fn delete_in_dir(&self, dir_clus: u32, filename: &str) -> Result<(), &'static str> {
        let entries = self.read_dir_entries_raw(dir_clus)?;
        let Some((entry, target_ci, target_slot)) = entries
            .into_iter()
            .find(|(e, _, _)| !e.is_dir && e.name.eq_ignore_ascii_case(filename))
        else {
            return Err("File not found");
        };
        self.mark_entry_deleted(dir_clus, target_ci, target_slot)?;
        if entry.first_cluster >= 2 {
            self.free_chain(entry.first_cluster)?;
        }
        Ok(())
    }

    fn mark_entry_deleted(&self, dir_clus: u32, target_ci: usize, target_slot: usize) -> Result<(), &'static str> {
        let chain = self.cluster_chain(dir_clus)?;
        let csize = self.cluster_size();
        let slots_per_clus = csize / 32;
        let mut buf = vec![0u8; csize];
        self.read_cluster(chain[target_ci], &mut buf)?;
        buf[target_slot * 32] = 0xE5;
        self.write_cluster(chain[target_ci], &buf)?;

        // Also mark preceding LFN slots in the same/previous cluster as 0xE5.
        let mut g_idx = target_ci * slots_per_clus + target_slot;
        while g_idx > 0 {
            g_idx -= 1;
            let ci = g_idx / slots_per_clus;
            let sl = g_idx % slots_per_clus;
            self.read_cluster(chain[ci], &mut buf)?;
            if buf[sl * 32] != 0xE5 && buf[sl * 32 + 11] == ATTR_LFN {
                buf[sl * 32] = 0xE5;
                self.write_cluster(chain[ci], &buf)?;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Creates an empty directory at `path` (parent must exist).
    pub fn create_dir(&self, path: &str) -> Result<(), &'static str> {
        let (dir_clus, name) = self.resolve_parent(path, false)?;
        if name.is_empty() || name == "." || name == ".." {
            return Err("bad-path");
        }
        let entries = self.read_dir_entries_raw(dir_clus)?;
        if entries
            .iter()
            .any(|(e, _, _)| e.name.eq_ignore_ascii_case(&name))
        {
            return Err("already exists");
        }
        self.create_subdir(dir_clus, &name)?;
        disk::flush(self.disk_id)?;
        Ok(())
    }

    /// Removes an empty directory at `path`.
    pub fn remove_dir(&self, path: &str) -> Result<(), &'static str> {
        let (dir_clus, name) = self.resolve_parent(path, false)?;
        let entries = self.read_dir_entries_raw(dir_clus)?;
        let Some((entry, ci, slot)) = entries
            .into_iter()
            .find(|(e, _, _)| e.name.eq_ignore_ascii_case(&name))
        else {
            return Err("Directory not found");
        };
        if !entry.is_dir {
            return Err("Not a directory");
        }
        let clus = if entry.first_cluster < 2 {
            self.root_clus
        } else {
            entry.first_cluster
        };
        let kids = self.read_dir_entries_raw(clus)?;
        if kids
            .iter()
            .any(|(e, _, _)| e.name != "." && e.name != "..")
        {
            return Err("Directory not empty");
        }
        self.mark_entry_deleted(dir_clus, ci, slot)?;
        if entry.first_cluster >= 2 {
            self.free_chain(entry.first_cluster)?;
        }
        disk::flush(self.disk_id)?;
        Ok(())
    }

    /// Renames/moves a file or directory (`to` must not exist yet).
    pub fn rename_path(&self, from: &str, to: &str) -> Result<(), &'static str> {
        let (src_dir, src_name) = self.resolve_parent(from, false)?;
        let src_entries = self.read_dir_entries_raw(src_dir)?;
        let Some((src, s_ci, s_slot)) = src_entries
            .into_iter()
            .find(|(e, _, _)| e.name.eq_ignore_ascii_case(&src_name))
        else {
            return Err("File not found");
        };
        if src.name == "." || src.name == ".." {
            return Err("File not found");
        }
        let (dst_dir, dst_name) = self.resolve_parent(to, false)?;
        if dst_name.is_empty() || dst_name == "." || dst_name == ".." {
            return Err("bad-path");
        }
        let dst_entries = self.read_dir_entries_raw(dst_dir)?;
        if dst_entries
            .iter()
            .any(|(e, _, _)| e.name.eq_ignore_ascii_case(&dst_name))
        {
            return Err("already exists");
        }
        let attr = if src.is_dir { ATTR_DIR } else { ATTR_ARCHIVE };
        let size = if src.is_dir { 0 } else { src.size };
        self.insert_dir_entry(dst_dir, &dst_name, attr, src.first_cluster, size)?;
        if src.is_dir && src.first_cluster >= 2 {
            let csize = self.cluster_size();
            let mut buf = vec![0u8; csize];
            self.read_cluster(src.first_cluster, &mut buf)?;
            let p_ref = if dst_dir == self.root_clus { 0 } else { dst_dir };
            write_u16(&mut buf, 52, (p_ref >> 16) as u16);
            write_u16(&mut buf, 58, (p_ref & 0xFFFF) as u16);
            self.write_cluster(src.first_cluster, &buf)?;
        }
        self.mark_entry_deleted(src_dir, s_ci, s_slot)?;
        disk::flush(self.disk_id)?;
        Ok(())
    }

    /// Returns metadata for a file or directory (`/` is the root directory).
    pub fn entry_info(&self, path: &str) -> Result<FatEntry, &'static str> {
        if path == "/" || path.is_empty() {
            return Ok(FatEntry {
                name: String::from("/"),
                is_dir: true,
                size: 0,
                first_cluster: self.root_clus,
                attr: ATTR_DIR,
                mtime: crate::rtc::unix_timestamp(),
            });
        }
        let (dir_clus, name) = self.resolve_parent(path, false)?;
        let entries = self.read_dir_entries_raw(dir_clus)?;
        entries
            .into_iter()
            .map(|(e, _, _)| e)
            .find(|e| e.name.eq_ignore_ascii_case(&name))
            .ok_or("File not found")
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), &'static str> {
        let (dir_clus, filename) = self.resolve_parent(path, true)?;
        let _ = self.delete_in_dir(dir_clus, &filename);

        let csize = self.cluster_size();
        let mut first_clus = 0u32;
        if !data.is_empty() {
            let mut prev_clus = 0u32;
            let mut offset = 0usize;
            let mut alloc_hint = 2u32;
            let mut buf = vec![0u8; csize];
            while offset < data.len() {
                let clus = self.alloc_cluster_from(alloc_hint)?;
                alloc_hint = clus.saturating_add(1);
                if first_clus == 0 {
                    first_clus = clus;
                } else {
                    self.write_fat(prev_clus, clus)?;
                }
                let take = (data.len() - offset).min(csize);
                buf[..take].copy_from_slice(&data[offset..offset + take]);
                if take < csize {
                    buf[take..].fill(0);
                }
                self.write_cluster(clus, &buf)?;
                prev_clus = clus;
                offset += take;
            }
        }

        self.insert_dir_entry(dir_clus, &filename, ATTR_ARCHIVE, first_clus, data.len() as u32)?;
        disk::flush(self.disk_id)?;
        Ok(())
    }
}

fn decode_short_name(raw: &[u8]) -> String {
    let name = core::str::from_utf8(&raw[0..8]).unwrap_or("").trim_end();
    let ext = core::str::from_utf8(&raw[8..11]).unwrap_or("").trim_end();
    if ext.is_empty() {
        String::from(name)
    } else {
        format!("{}.{}", name, ext)
    }
}

/// Decodes an 8.3 short name honouring the NT lowercase flags in the entry's
/// reserved byte 12 (bit 3 = lowercase base name, bit 4 = lowercase extension).
fn decode_short_name_cased(raw: &[u8], flags: u8) -> String {
    let name = core::str::from_utf8(&raw[0..8]).unwrap_or("").trim_end();
    let ext = core::str::from_utf8(&raw[8..11]).unwrap_or("").trim_end();
    let mut out = String::new();
    if flags & 0x08 != 0 {
        out.push_str(&name.to_ascii_lowercase());
    } else {
        out.push_str(name);
    }
    if !ext.is_empty() {
        out.push('.');
        if flags & 0x10 != 0 {
            out.push_str(&ext.to_ascii_lowercase());
        } else {
            out.push_str(ext);
        }
    }
    out
}

fn decode_lfn_entry(ent: &[u8]) -> String {
    let mut code_units = [0u16; 13];
    for i in 0..5 {
        code_units[i] = read_u16(ent, 1 + i * 2);
    }
    for i in 0..6 {
        code_units[5 + i] = read_u16(ent, 14 + i * 2);
    }
    for i in 0..2 {
        code_units[11 + i] = read_u16(ent, 28 + i * 2);
    }
    let mut out = String::new();
    for u in code_units {
        if u == 0x0000 || u == 0xFFFF {
            break;
        }
        if let Some(ch) = char::from_u32(u as u32) {
            out.push(ch);
        }
    }
    out
}

fn make_short_name(name: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, e),
        _ => (name, ""),
    };
    let mut i = 0usize;
    for b in stem.bytes() {
        if i >= 8 {
            break;
        }
        let up = b.to_ascii_uppercase();
        if up.is_ascii_alphanumeric() || matches!(up, b'_' | b'-' | b'~') {
            out[i] = up;
            i += 1;
        }
    }
    let mut j = 0usize;
    for b in ext.bytes() {
        if j >= 3 {
            break;
        }
        let up = b.to_ascii_uppercase();
        if up.is_ascii_alphanumeric() {
            out[8 + j] = up;
            j += 1;
        }
    }
    out
}

fn is_exact_83(name: &str, short: &[u8; 11]) -> bool {
    decode_short_name(short).eq_ignore_ascii_case(name)
}

fn short_name_checksum(short: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

#[allow(dead_code)]
pub fn is_readonly(attr: u8) -> bool {
    (attr & ATTR_READ_ONLY) != 0
}

/// Converts Unix seconds to a FAT (date, time) pair (clamped to 1980..=2107).
pub fn unix_to_fat_datetime(unix: u64) -> (u16, u16) {
    let days = (unix / 86_400) as i64;
    let secs = (unix % 86_400) as u32;
    let (mut y, mut m, mut d) = civil_from_days(days);
    if y < 1980 {
        y = 1980;
        m = 1;
        d = 1;
    } else if y > 2107 {
        y = 2107;
        m = 12;
        d = 31;
    }
    let date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | (d as u16);
    let time = (((secs / 3600) as u16) << 11)
        | ((((secs % 3600) / 60) as u16) << 5)
        | (((secs % 60) / 2) as u16);
    (date, time)
}

/// Converts a FAT (date, time) pair to Unix seconds (0 when the date is unset).
pub fn fat_datetime_to_unix(date: u16, time: u16) -> u64 {
    if date == 0 {
        return 0;
    }
    let year = 1980 + ((date >> 9) & 0x7F) as i64;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    if month == 0 || day == 0 {
        return 0;
    }
    let days = days_from_civil(year, month, day);
    let h = ((time >> 11) & 0x1F) as u64;
    let mi = ((time >> 5) & 0x3F) as u64;
    let s = ((time & 0x1F) as u64) * 2;
    let secs = h * 3600 + mi * 60 + s;
    if days < 0 {
        secs
    } else {
        days as u64 * 86_400 + secs
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}
