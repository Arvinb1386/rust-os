//! Terminal cell grid and scrollback buffer inspired by WezTerm's `termwiz::Surface`.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

pub const DEFAULT_COLS: usize = 80;
pub const DEFAULT_ROWS: usize = 24;
const MAX_SCROLLBACK: usize = 128;

// Calm obsidian + brushed-platinum ANSI palette (matching Rust OS theme)
pub const DEFAULT_FG: u32 = 0xE6_E8_F0;
pub const DEFAULT_BG: u32 = 0x0F_11_17;

pub const ANSI_COLORS: [u32; 16] = [
    0x18_1A_22, // 0 black
    0xC4_7C_80, // 1 red (muted clay rose)
    0x8C_B4_98, // 2 green (sage)
    0xD4_C6_AA, // 3 yellow (warm platinum)
    0x7F_9B_B8, // 4 blue (slate)
    0xA8_95_B8, // 5 magenta (dusty lavender)
    0x7F_B0_B4, // 6 cyan (muted teal)
    0xC9_CD_D8, // 7 white
    0x5A_60_72, // 8 bright black
    0xDA_96_9A, // 9 bright red
    0xA6_CE_B2, // 10 bright green
    0xE5_D9_C0, // 11 bright yellow
    0x9B_B7_D4, // 12 bright blue
    0xC0_AD_CF, // 13 bright magenta
    0x9B_C9_CD, // 14 bright cyan
    0xF2_F4_F9, // 15 bright white
];

#[derive(Clone, Copy, Debug)]
pub struct Cell {
    pub ch: u8,
    pub fg: u32,
    pub bg: u32,
    pub bold: bool,
}

impl Cell {
    pub const fn blank() -> Self {
        Self {
            ch: b' ',
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
        }
    }
}

pub struct Grid {
    pub cols: usize,
    pub rows: usize,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub fg: u32,
    pub bg: u32,
    pub bold: bool,
    cells: Vec<Cell>,
    scrollback: VecDeque<Vec<Cell>>,
    pub scroll_offset: usize,
}

impl Grid {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(20);
        let rows = rows.max(6);
        Self {
            cols,
            rows,
            cursor_x: 0,
            cursor_y: 0,
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            cells: vec![Cell::blank(); cols * rows],
            scrollback: VecDeque::new(),
            scroll_offset: 0,
        }
    }

    #[inline]
    pub fn cell(&self, col: usize, row: usize) -> Cell {
        if col >= self.cols || row >= self.rows {
            return Cell::blank();
        }
        if self.scroll_offset == 0 {
            return self.cells[row * self.cols + col];
        }
        let sb_len = self.scrollback.len();
        let view_start = sb_len.saturating_sub(self.scroll_offset);
        let global_row = view_start + row;
        if global_row < sb_len {
            self.scrollback[global_row].get(col).copied().unwrap_or(Cell::blank())
        } else {
            let live_row = global_row - sb_len;
            if live_row < self.rows {
                self.cells[live_row * self.cols + col]
            } else {
                Cell::blank()
            }
        }
    }

    pub fn scroll_up_view(&mut self, lines: usize) {
        self.scroll_offset = (self.scroll_offset + lines).min(self.scrollback.len());
    }

    pub fn scroll_down_view(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }

    pub fn clear_all(&mut self) {
        self.cells.fill(Cell::blank());
        self.cursor_x = 0;
        self.cursor_y = 0;
        self.scroll_offset = 0;
    }

    pub fn erase_line_from_cursor(&mut self) {
        let row_base = self.cursor_y * self.cols;
        for c in self.cursor_x..self.cols {
            self.cells[row_base + c] = Cell::blank();
        }
    }

    fn scroll_one_line(&mut self) {
        let top = self.cells[0..self.cols].to_vec();
        if self.scrollback.len() >= MAX_SCROLLBACK {
            self.scrollback.pop_front();
        }
        self.scrollback.push_back(top);
        let total = self.cols * self.rows;
        self.cells.copy_within(self.cols..total, 0);
        for c in (total - self.cols)..total {
            self.cells[c] = Cell::blank();
        }
        self.cursor_y = self.rows - 1;
    }

    pub fn newline(&mut self) {
        self.cursor_x = 0;
        if self.cursor_y + 1 >= self.rows {
            self.scroll_one_line();
        } else {
            self.cursor_y += 1;
        }
    }

    pub fn put_char(&mut self, ch: u8) {
        self.scroll_offset = 0;
        if self.cursor_x >= self.cols {
            self.newline();
        }
        let idx = self.cursor_y * self.cols + self.cursor_x;
        self.cells[idx] = Cell {
            ch,
            fg: self.fg,
            bg: self.bg,
            bold: self.bold,
        };
        self.cursor_x += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor_x > 0 {
            self.cursor_x -= 1;
            let idx = self.cursor_y * self.cols + self.cursor_x;
            self.cells[idx] = Cell::blank();
        }
    }

    pub fn tab(&mut self) {
        let next = ((self.cursor_x / 4) + 1) * 4;
        while self.cursor_x < next && self.cursor_x < self.cols {
            self.put_char(b' ');
        }
    }

    pub fn apply_csi(&mut self, params: &[u16], count: usize, final_byte: u8) {
        let p0 = if count > 0 && params[0] > 0 { params[0] as usize } else { 1 };
        let p1 = if count > 1 && params[1] > 0 { params[1] as usize } else { 1 };
        match final_byte {
            b'A' => self.cursor_y = self.cursor_y.saturating_sub(p0),
            b'B' => self.cursor_y = (self.cursor_y + p0).min(self.rows - 1),
            b'C' => self.cursor_x = (self.cursor_x + p0).min(self.cols - 1),
            b'D' => self.cursor_x = self.cursor_x.saturating_sub(p0),
            b'H' | b'f' => {
                self.cursor_y = (p0.saturating_sub(1)).min(self.rows - 1);
                self.cursor_x = (p1.saturating_sub(1)).min(self.cols - 1);
            }
            b'J' => {
                let mode = if count > 0 { params[0] } else { 0 };
                if mode == 2 || mode == 3 {
                    self.clear_all();
                } else if mode == 0 {
                    self.erase_line_from_cursor();
                    for r in (self.cursor_y + 1)..self.rows {
                        let base = r * self.cols;
                        for c in 0..self.cols {
                            self.cells[base + c] = Cell::blank();
                        }
                    }
                }
            }
            b'K' => self.erase_line_from_cursor(),
            b'm' => self.apply_sgr(params, count),
            _ => {}
        }
    }

    fn apply_sgr(&mut self, params: &[u16], count: usize) {
        if count == 0 {
            self.fg = DEFAULT_FG;
            self.bg = DEFAULT_BG;
            self.bold = false;
            return;
        }
        for &code in &params[..count] {
            match code {
                0 => {
                    self.fg = DEFAULT_FG;
                    self.bg = DEFAULT_BG;
                    self.bold = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                30..=37 => {
                    let idx = (code - 30) as usize + if self.bold { 8 } else { 0 };
                    self.fg = ANSI_COLORS[idx];
                }
                39 => self.fg = DEFAULT_FG,
                40..=47 => self.bg = ANSI_COLORS[(code - 40) as usize],
                49 => self.bg = DEFAULT_BG,
                90..=97 => self.fg = ANSI_COLORS[(code - 90 + 8) as usize],
                100..=107 => self.bg = ANSI_COLORS[(code - 100 + 8) as usize],
                _ => {}
            }
        }
    }
}
