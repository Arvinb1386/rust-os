//! Kernel audio subsystem facade backed by the Intel AC'97 driver (`src/ac97.rs`).

/// Plays a sine tone for `duration_ms` milliseconds. Blocking; returns `true` when
/// the controller consumed the whole buffer.
pub fn play_tone(freq_hz: u32, duration_ms: u32) -> bool {
    crate::ac97::play_tone(freq_hz, duration_ms)
}

/// Plays mono 16-bit PCM samples at 48 kHz (duplicated to both stereo channels).
pub fn play_pcm(samples: &[i16]) -> bool {
    crate::ac97::play_pcm(samples)
}
