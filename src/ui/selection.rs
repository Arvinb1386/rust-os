//! Global screen-space text selection registry & extractor.
//!
//! Every `Compositor::draw_text` call during normal app rendering records a `TextSpan`.
//! Dragging over any window text selects characters across spans in reading order,
//! allowing Copy (`Ctrl+C` or right-click -> Copy) in every app in the OS.

use alloc::string::String;
use alloc::vec::Vec;

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH};

/// One rendered run of text recorded by the canvas for global selection.
#[derive(Clone)]
pub struct TextSpan {
    /// Left edge of the run in screen pixels.
    pub x: i32,
    /// Top edge of the run in screen pixels.
    pub y: i32,
    /// Width of the run in screen pixels.
    pub w: i32,
    /// Height of the run in screen pixels.
    pub h: i32,
    /// Visual text drawn in the run.
    pub text: String,
}

/// Screen-space drag selection state over recorded [`TextSpan`]s.
pub struct GlobalSelection {
    pub anchor: Option<(i32, i32)>,
    pub focus: Option<(i32, i32)>,
    pub dragging: bool,
    pub pending_anchor: Option<(i32, i32)>,
    pub selected_text: String,
    pub highlights: Vec<(i32, i32, i32, i32)>,
}

impl GlobalSelection {
    /// Creates an empty selection.
    pub fn new() -> Self {
        Self {
            anchor: None,
            focus: None,
            dragging: false,
            pending_anchor: None,
            selected_text: String::new(),
            highlights: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.anchor = None;
        self.focus = None;
        self.dragging = false;
        self.pending_anchor = None;
        self.selected_text.clear();
        self.highlights.clear();
    }

    #[inline]
    pub fn has_selection(&self) -> bool {
        !self.selected_text.is_empty()
    }

    /// Selects the entire bounding rectangle of a window so `Select All` works everywhere.
    pub fn select_rect(&mut self, rect: (i32, i32, i32, i32), spans: &[TextSpan]) {
        let (rx, ry, rw, rh) = rect;
        self.anchor = Some((rx, ry));
        self.focus = Some((rx + rw, ry + rh));
        self.dragging = false;
        self.pending_anchor = None;
        self.recompute(spans);
    }

    /// Recomputes `selected_text` and highlight rectangles from the recorded `spans`.
    pub fn recompute(&mut self, spans: &[TextSpan]) {
        self.selected_text.clear();
        self.highlights.clear();
        let (Some((ax, ay)), Some((fx, fy))) = (self.anchor, self.focus) else {
            return;
        };

        // Normalize into reading order: start = top-left-most, end = bottom-right-most
        let ((sx, sy), (ex, ey)) = if (ay / 10) < (fy / 10) || ((ay / 10) == (fy / 10) && ax <= fx) {
            ((ax, ay), (fx, fy))
        } else {
            ((fx, fy), (ax, ay))
        };

        let mut matching: Vec<(i32, i32, usize, usize, &str)> = Vec::new();
        for sp in spans {
            if sp.text.is_empty() || sp.w <= 0 {
                continue;
            }
            let mid_y = sp.y + sp.h / 2;
            if sp.y + sp.h < sy || sp.y > ey {
                continue;
            }
            let same_start_row = mid_y >= sy - 10 && mid_y <= sy + 10;
            let same_end_row = mid_y >= ey - 10 && mid_y <= ey + 10;

            let min_x = if same_start_row { sx } else { i32::MIN };
            let max_x = if same_end_row { ex } else { i32::MAX };
            if max_x <= min_x {
                continue;
            }

            let clip_l = min_x.max(sp.x);
            let clip_r = max_x.min(sp.x + sp.w);
            if clip_r <= clip_l {
                continue;
            }

            let n_chars = sp.text.chars().count();
            let c0 = (((clip_l - sp.x).max(0) as usize) / GLYPH_WIDTH).min(n_chars);
            let c1 = ((((clip_r - sp.x).max(0) as usize) + GLYPH_WIDTH - 1) / GLYPH_WIDTH).min(n_chars);
            if c1 > c0 {
                matching.push((sp.y, sp.x, c0, c1, &sp.text));
            }
        }

        // Sort into reading order: row bucket (8px tolerance), then left-to-right x.
        matching.sort_by_key(|item| (item.0 / 8, item.1));

        let mut prev_row: Option<i32> = None;
        for (y, x, c0, c1, text) in matching {
            let row = y / 8;
            if let Some(pr) = prev_row {
                if row != pr {
                    self.selected_text.push('\n');
                } else {
                    self.selected_text.push(' ');
                }
            }
            prev_row = Some(row);

            let b0 = text.char_indices().nth(c0).map(|(i, _)| i).unwrap_or(text.len());
            let b1 = text.char_indices().nth(c1).map(|(i, _)| i).unwrap_or(text.len());
            if b1 > b0 {
                self.selected_text.push_str(&text[b0..b1]);
                let hx = x + (c0 * GLYPH_WIDTH) as i32;
                let hw = ((c1 - c0) * GLYPH_WIDTH) as i32;
                self.highlights.push((hx, y, hw, GLYPH_HEIGHT as i32));
            }
        }
    }
}
