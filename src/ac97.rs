//! Intel 82801 AA/AB/BA AC'97 audio controller driver (PCI class 0x04 subclass 0x01).
//!
//! Probe and playback flow:
//! 1. Enable PCI I/O space + bus mastering and map BAR0 = NAM (AC'97 mixer) and
//!    BAR1 = NABM (bus master) — I/O ports on the Intel/QEMU controller, with an MMIO
//!    fallback for controllers that expose memory BARs.
//! 2. Cold reset: write NAM index 0x00, then poll NABM GLOB_STA (0x30) bit 8
//!    (primary codec ready) and read the vendor/extended IDs.
//! 3. Mixer setup: unmute Master (0x02) and PCM Out (0x18), power down nothing (0x26),
//!    enable variable rate audio (0x2A = VRA|VRM) and program the PCM front DAC
//!    rate (0x2C) to 48 kHz (16-bit stereo).
//! 4. Playback: scatter the samples over up to 16 page-sized buffers and build a
//!    Buffer Descriptor List (8-byte entries: 32-bit physical address, length in
//!    16-bit samples, flags with IOC on the last entry). Point PO_BDBAR (NABM 0x10) at
//!    it, set PO_LVI (0x15), run the PCM Out box through PO_CR (0x1B) and poll
//!    PO_SR (0x16: LVBCI / DCH) and PO_CIV/PO_LVI (0x14/0x15) until it completes.

use crate::sync::Mutex;

use crate::interrupts::{self, TIMER_HZ};
use crate::io::{inb, inl, inw, outb, outl, outw};
use crate::memory;
use crate::pci::{self, PciDevice};

const AUDIO_CLASS: u8 = 0x04;
const AUDIO_SUBCLASS: u8 = 0x01;
const INTEL_VENDOR: u16 = 0x8086;
const ICH_AC97_DEVICE: u16 = 0x2415;

// Native Audio Mixer (NAM) register offsets.
const NAM_RESET: u8 = 0x00;
const NAM_MASTER_VOL: u8 = 0x02;
const NAM_PCM_OUT_VOL: u8 = 0x18;
const NAM_POWERDOWN: u8 = 0x26;
const NAM_EXT_AUDIO_ID: u8 = 0x28;
const NAM_EXT_AUDIO_CTRL: u8 = 0x2A;
const NAM_PCM_DAC_RATE: u8 = 0x2C;
const EXT_CTRL_VRA: u16 = 0x0001;
const EXT_CTRL_VRM: u16 = 0x0008;

// Native Audio Bus Master (NABM) register offsets — PCM Out box at +0x10.
const NABM_PO_BDBAR: u8 = 0x10;
const NABM_PO_CIV: u8 = 0x14;
const NABM_PO_LVI: u8 = 0x15;
const NABM_PO_SR: u8 = 0x16;
const NABM_PO_CR: u8 = 0x1B;
const NABM_GLOB_CNT: u8 = 0x2C;
const NABM_GLOB_STA: u8 = 0x30;

const CR_RPBM: u8 = 0x01;
const CR_RR: u8 = 0x02;
const SR_DCH: u8 = 0x01;
const SR_CELV: u8 = 0x02;
const SR_LVBCI: u8 = 0x04;
const SR_BCIS: u8 = 0x08;
const SR_CLEAR: u8 = SR_LVBCI | SR_BCIS | 0x10;
const GS_S0CR: u32 = 1 << 8;

/// Playback rate programmed into the PCM front DAC (Hz).
pub const SAMPLE_RATE: u32 = 48_000;
/// Stereo frames per Buffer Descriptor entry (= one 4 KiB page of 16-bit stereo).
const CHUNK_FRAMES: usize = 1024;
/// Maximum Buffer Descriptor entries (hardware supports up to 32).
const MAX_ENTRIES: usize = 16;
/// Bit 15 of the BDL flags word: interrupt on completion of this buffer.
const BD_IOC: u16 = 0x8000;
/// Upper bound accepted for `play_tone` (keeps the kernel buffer allocation small).
const MAX_TONE_MS: u32 = 3_000;

#[derive(Clone, Copy)]
enum RegBus {
    Io(u16),
    Mmio(usize),
}

impl RegBus {
    fn r8(&self, off: u8) -> u8 {
        match *self {
            RegBus::Io(base) => unsafe { inb(base + off as u16) },
            RegBus::Mmio(base) => unsafe { core::ptr::read_volatile((base + off as usize) as *const u8) },
        }
    }

    fn r16(&self, off: u8) -> u16 {
        match *self {
            RegBus::Io(base) => unsafe { inw(base + off as u16) },
            RegBus::Mmio(base) => unsafe { core::ptr::read_volatile((base + off as usize) as *const u16) },
        }
    }

    fn r32(&self, off: u8) -> u32 {
        match *self {
            RegBus::Io(base) => unsafe { inl(base + off as u16) },
            RegBus::Mmio(base) => unsafe { core::ptr::read_volatile((base + off as usize) as *const u32) },
        }
    }

    fn w8(&self, off: u8, val: u8) {
        match *self {
            RegBus::Io(base) => unsafe { outb(base + off as u16, val) },
            RegBus::Mmio(base) => unsafe { core::ptr::write_volatile((base + off as usize) as *mut u8, val) },
        }
    }

    fn w16(&self, off: u8, val: u16) {
        match *self {
            RegBus::Io(base) => unsafe { outw(base + off as u16, val) },
            RegBus::Mmio(base) => unsafe { core::ptr::write_volatile((base + off as usize) as *mut u16, val) },
        }
    }

    fn w32(&self, off: u8, val: u32) {
        match *self {
            RegBus::Io(base) => unsafe { outl(base + off as u16, val) },
            RegBus::Mmio(base) => unsafe { core::ptr::write_volatile((base + off as usize) as *mut u32, val) },
        }
    }
}

/// Buffer Descriptor List entry (8 bytes, little endian).
#[repr(C)]
#[derive(Clone, Copy)]
struct BdlEntry {
    addr: u32,
    length: u16,
    flags: u16,
}

/// Summary of the probed AC'97 controller.
#[derive(Clone, Copy, Debug)]
pub struct AudioInfo {
    pub vendor_id: u16,
    pub device_id: u16,
    pub pci_bus: u8,
    pub pci_slot: u8,
    pub nam_base: u64,
    pub nabm_base: u64,
    pub codec_id: u16,
    pub ext_id: u16,
    pub codec_ready: bool,
    pub sample_rate: u32,
    pub master_vol: u16,
    pub pcm_vol: u16,
}

/// Result of the most recent playback, captured from the bus master registers.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlayStats {
    pub samples: u32,
    pub entries: u8,
    pub lvi: u8,
    pub civ: u8,
    pub status: u8,
    pub completed: bool,
    pub elapsed_ms: u64,
}

struct Controller {
    nabm: RegBus,
    info: AudioInfo,
    stats: PlayStats,
}

static CONTROLLER: Mutex<Option<Controller>> = Mutex::new(None);

fn find_device() -> Option<PciDevice> {
    let mut fallback = None;
    for dev in pci::list_devices_by_class(AUDIO_CLASS) {
        if dev.subclass != AUDIO_SUBCLASS {
            continue;
        }
        if dev.vendor_id == INTEL_VENDOR && dev.device_id == ICH_AC97_DEVICE {
            return Some(dev);
        }
        if fallback.is_none() {
            fallback = Some(dev);
        }
    }
    fallback
}

fn map_bar(dev: PciDevice, idx: u8) -> Option<(RegBus, u64)> {
    if let Some(port) = pci::read_bar_io(dev, idx) {
        return Some((RegBus::Io(port), port as u64));
    }
    let phys = pci::read_bar_mmio(dev, idx)?;
    let virt = memory::map_mmio(phys, 0x100, memory::hhdm_offset())?;
    Some((RegBus::Mmio(virt), phys))
}

/// Probes the AC'97 controller, resets the codec and configures 48 kHz 16-bit stereo
/// playback. Returns `None` when no supported controller is present.
pub fn init() -> Option<AudioInfo> {
    let dev = find_device()?;
    pci::enable_bus_master(dev);

    let (nam, nam_base) = map_bar(dev, 0)?;
    let (nabm, nabm_base) = map_bar(dev, 1)?;

    // Cold reset: any write to NAM index 0 resets the codec and its mixer.
    nam.w16(NAM_RESET, 0x0001);
    let mut primary_ready = false;
    for _ in 0..100_000 {
        if nabm.r32(NABM_GLOB_STA) & GS_S0CR != 0 {
            primary_ready = true;
            break;
        }
        unsafe { crate::io::io_wait() };
    }

    let ext_id = nam.r16(NAM_EXT_AUDIO_ID);
    let codec_ready = primary_ready && ext_id != 0xFFFF;

    // Mixer: unmute Master and PCM Out (bit 15 = mute, attenuation 0 = 0 dB), power
    // the analog sections up, enable variable rate and set the front DAC rate.
    nam.w16(NAM_MASTER_VOL, 0x0000);
    nam.w16(NAM_PCM_OUT_VOL, 0x0000);
    nam.w16(NAM_POWERDOWN, 0x0000);
    if ext_id & EXT_CTRL_VRA != 0 {
        nam.w16(NAM_EXT_AUDIO_CTRL, EXT_CTRL_VRA | EXT_CTRL_VRM);
        nam.w16(NAM_PCM_DAC_RATE, SAMPLE_RATE as u16);
    }
    let master_vol = nam.r16(NAM_MASTER_VOL);
    let pcm_vol = nam.r16(NAM_PCM_OUT_VOL);

    // Idle the PCM Out channel and clear any stale status/interrupt state.
    nabm.w8(NABM_PO_CR, 0x00);
    nabm.w8(NABM_PO_SR, SR_CLEAR);
    nabm.w32(NABM_GLOB_CNT, 0x0000);

    let info = AudioInfo {
        vendor_id: dev.vendor_id,
        device_id: dev.device_id,
        pci_bus: dev.bus,
        pci_slot: dev.slot,
        nam_base,
        nabm_base,
        codec_id: nam.r16(0x7C),
        ext_id,
        codec_ready,
        sample_rate: if ext_id & EXT_CTRL_VRA != 0 { SAMPLE_RATE } else { 48_000 },
        master_vol,
        pcm_vol,
    };
    *CONTROLLER.lock() = Some(Controller {
        nabm,
        info,
        stats: PlayStats::default(),
    });
    Some(info)
}

/// Returns the probed controller summary, if an AC'97 device was found.
pub fn info() -> Option<AudioInfo> {
    CONTROLLER.lock().as_ref().map(|c| c.info)
}

/// Returns the statistics of the most recent playback.
pub fn last_stats() -> Option<PlayStats> {
    CONTROLLER.lock().as_ref().map(|c| c.stats)
}

/// Plays mono 16-bit PCM samples at 48 kHz (each sample is duplicated to left and
/// right). Blocks until the PCM Out channel has consumed the whole buffer or a
/// timeout expires; returns `true` when the last buffer completed.
pub fn play_pcm(samples: &[i16]) -> bool {
    if samples.is_empty() {
        return false;
    }
    let mut guard = CONTROLLER.lock();
    let Some(ctrl) = guard.as_mut() else {
        return false;
    };
    if !ctrl.info.codec_ready {
        return false;
    }

    let nabm = ctrl.nabm;
    let hhdm = memory::hhdm_offset();
    let total_chunks = samples.len().div_ceil(CHUNK_FRAMES).min(MAX_ENTRIES);

    let mut frames = [0u64; MAX_ENTRIES];
    let mut frame_count = 0usize;
    let cleanup = |frames: &[u64; MAX_ENTRIES], count: usize, bdl: Option<u64>| {
        for f in &frames[..count] {
            memory::free_frame(*f);
        }
        if let Some(b) = bdl {
            memory::free_frame(b);
        }
    };

    let Some(bdl_phys) = memory::alloc_frame() else {
        return false;
    };
    let bdl_virt = (hhdm + bdl_phys) as *mut BdlEntry;
    unsafe { core::ptr::write_bytes(bdl_virt as *mut u8, 0, memory::PAGE_SIZE) };

    let mut played = 0usize;
    for i in 0..total_chunks {
        let start = i * CHUNK_FRAMES;
        let end = (start + CHUNK_FRAMES).min(samples.len());
        let chunk = &samples[start..end];
        let Some(phys) = memory::alloc_frame() else {
            cleanup(&frames, frame_count, Some(bdl_phys));
            return false;
        };
        frames[frame_count] = phys;
        frame_count += 1;
        let buf = (hhdm + phys) as *mut i16;
        for (j, &s) in chunk.iter().enumerate() {
            unsafe {
                buf.add(j * 2).write_volatile(s);
                buf.add(j * 2 + 1).write_volatile(s);
            }
        }
        let flags = if i + 1 == total_chunks { BD_IOC } else { 0 };
        unsafe {
            bdl_virt.add(i).write_volatile(BdlEntry {
                addr: phys as u32,
                length: (chunk.len() * 2) as u16,
                flags,
            });
        }
        played += chunk.len();
    }

    // Program the PCM Out channel: reset registers, BDL base, last valid index,
    // clear status, then run.
    nabm.w8(NABM_PO_CR, 0x00);
    nabm.w8(NABM_PO_CR, CR_RR);
    nabm.w32(NABM_PO_BDBAR, bdl_phys as u32);
    nabm.w8(NABM_PO_LVI, (total_chunks - 1) as u8);
    nabm.w8(NABM_PO_SR, SR_CLEAR);
    nabm.w8(NABM_PO_CR, CR_RPBM);

    // Poll for completion: LVBCI (last valid buffer completed) or DCH+CELV with
    // CIV caught up to LVI.
    let start_tick = interrupts::ticks();
    let max_ms = (played as u64) * 1000 / SAMPLE_RATE as u64 + 2_000;
    let mut sr;
    let mut civ;
    let mut lvi;
    let mut completed = false;
    let mut spins: u64 = 0;
    let mut elapsed_ms = 0u64;
    loop {
        sr = nabm.r8(NABM_PO_SR);
        civ = nabm.r8(NABM_PO_CIV);
        lvi = nabm.r8(NABM_PO_LVI);
        if sr & SR_LVBCI != 0 {
            completed = true;
            break;
        }
        if civ == lvi && (sr & (SR_DCH | SR_CELV)) != 0 && spins > 64 {
            completed = true;
            break;
        }
        spins += 1;
        if spins % 2048 == 0 {
            elapsed_ms = interrupts::ticks().wrapping_sub(start_tick) * 1000 / TIMER_HZ;
            if elapsed_ms > max_ms || spins > 800_000_000 {
                break;
            }
        }
        core::hint::spin_loop();
    }
    elapsed_ms = interrupts::ticks().wrapping_sub(start_tick) * 1000 / TIMER_HZ;

    // Stop the channel, reset it and release the DMA pages.
    nabm.w8(NABM_PO_CR, 0x00);
    nabm.w8(NABM_PO_SR, SR_CLEAR);
    nabm.w8(NABM_PO_CR, CR_RR);
    cleanup(&frames, frame_count, Some(bdl_phys));

    ctrl.stats = PlayStats {
        samples: played as u32,
        entries: total_chunks as u8,
        lvi,
        civ,
        status: sr,
        completed,
        elapsed_ms,
    };
    completed
}

fn sine(x: f32) -> f32 {
    let x2 = x * x;
    x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0))))
}

/// Plays a sine tone at `freq_hz` for `duration_ms` milliseconds (48 kHz mono,
/// duplicated to both stereo channels). Blocks for the duration of the tone.
pub fn play_tone(freq_hz: u32, duration_ms: u32) -> bool {
    if duration_ms == 0 {
        return false;
    }
    let freq = freq_hz.clamp(20, 20_000);
    let ms = duration_ms.min(MAX_TONE_MS);
    let count = ((SAMPLE_RATE as u64 * ms as u64) / 1000).max(1) as usize;

    let two_pi = core::f32::consts::TAU;
    let pi = core::f32::consts::PI;
    let step = two_pi * freq as f32 / SAMPLE_RATE as f32;
    let mut phase = 0.0f32;
    let mut samples = alloc::vec::Vec::with_capacity(count + 16);
    for i in 0..count {
        if phase >= two_pi {
            phase -= two_pi;
        }
        let x = if phase > pi { phase - two_pi } else { phase };
        let amp = 8000.0f32;
        // Short fade-in/fade-out (4 ms) to avoid clicks at the start and end.
        let fade = 192usize.min(count / 2);
        let gain = if fade > 0 && i < fade {
            i as f32 / fade as f32
        } else if fade > 0 && i >= count - fade {
            (count - i) as f32 / fade as f32
        } else {
            1.0
        };
        samples.push((sine(x) * amp * gain) as i16);
        phase += step;
    }
    play_pcm(&samples)
}
