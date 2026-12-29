//! Pure-integer easing & animation primitives for smooth 60 Hz UI transitions.

/// Cubic ease-out mapping `t` in `0..=256` to `0..=256` (zero floating point).
#[inline]
pub(super) fn ease_out_cubic(t_256: u32) -> u32 {
    let t = t_256.min(256);
    let inv = 256 - t;
    let inv3 = (inv * inv * inv) >> 16; // 0..=256
    256 - inv3
}

/// Animates a single `i32` property from `start` to `target` over `duration` ticks.
#[derive(Clone, Copy)]
pub(super) struct RectAnim {
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    tx: i32,
    ty: i32,
    tw: i32,
    th: i32,
    start_tick: u64,
    dur: u64,
    active: bool,
}

impl RectAnim {
    pub(super) const fn idle() -> Self {
        Self {
            sx: 0,
            sy: 0,
            sw: 0,
            sh: 0,
            tx: 0,
            ty: 0,
            tw: 0,
            th: 0,
            start_tick: 0,
            dur: 0,
            active: false,
        }
    }

    pub(super) fn start(
        &mut self,
        from: (i32, i32, i32, i32),
        to: (i32, i32, i32, i32),
        now: u64,
        dur: u64,
    ) {
        self.sx = from.0;
        self.sy = from.1;
        self.sw = from.2;
        self.sh = from.3;
        self.tx = to.0;
        self.ty = to.1;
        self.tw = to.2;
        self.th = to.3;
        self.start_tick = now;
        self.dur = dur.max(1);
        self.active = true;
    }

    /// Steps the animation, returning `Some((x, y, w, h))` while in progress.
    pub(super) fn step(&mut self, now: u64) -> Option<(i32, i32, i32, i32)> {
        if !self.active {
            return None;
        }
        let elapsed = now.saturating_sub(self.start_tick);
        if elapsed >= self.dur {
            self.active = false;
            return Some((self.tx, self.ty, self.tw, self.th));
        }
        let t = ((elapsed * 256) / self.dur) as u32;
        let e = ease_out_cubic(t) as i64;
        let lerp = |a: i32, b: i32| -> i32 {
            a + (((b - a) as i64 * e) >> 8) as i32
        };
        Some((
            lerp(self.sx, self.tx),
            lerp(self.sy, self.ty),
            lerp(self.sw, self.tw),
            lerp(self.sh, self.th),
        ))
    }

    #[inline]
    pub(super) fn is_active(&self) -> bool {
        self.active
    }
}

/// Returns eased progress in `0..=256` starting at `start_tick` over `dur` ticks.
#[inline]
pub(super) fn progress(now: u64, start_tick: u64, dur: u64) -> u32 {
    if dur == 0 {
        return 256;
    }
    let elapsed = now.saturating_sub(start_tick);
    if elapsed >= dur {
        256
    } else {
        ease_out_cubic(((elapsed * 256) / dur) as u32)
    }
}
