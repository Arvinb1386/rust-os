//! Single-line / multi-line text field widget with caret movement, selection,
//! clipboard operations, and rendering onto a [`Canvas`](super::canvas::Canvas).
//!
//! [`TextField`] owns only editing state; call [`TextField::handle_key`] for
//! keyboard input and [`TextField::draw_single_line`] (or
//! [`super::widgets::draw_text_field`]) to render it.

use alloc::string::String;

use crate::font::GLYPH_WIDTH;
use crate::keyboard::KeyEvent;

use super::theme::{PEARL_TOP, SEL_BG, TEXT_DIM, TEXT_PRIMARY};
use super::canvas::Canvas;

/// Editable text state for a single-line or multi-line text field.
pub struct TextField {
    pub text: String,
    pub caret: usize,
    pub sel_anchor: Option<usize>,
    pub max_len: usize,
    pub scroll_chars: usize,
    pub multiline: bool,
}

impl TextField {
    /// Creates an empty text field with a byte limit and optional multi-line mode.
    pub fn new(max_len: usize, multiline: bool) -> Self {
        Self {
            text: String::new(),
            caret: 0,
            sel_anchor: None,
            max_len,
            scroll_chars: 0,
            multiline,
        }
    }

    /// Replaces the contents and moves the caret to the end.
    pub fn set_text(&mut self, s: &str) {
        self.text = String::from(s);
        self.caret = self.char_len();
        self.sel_anchor = None;
        self.scroll_chars = 0;
    }

    #[inline]
    /// Number of Unicode scalar values in the field.
    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    /// Byte offset for a character index (clamped to the string end).
    pub fn byte_index(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map(|(i, _)| i)
            .unwrap_or(self.text.len())
    }

    /// Normalized `(start, end)` character range of the current selection.
    pub fn selected_range(&self) -> Option<(usize, usize)> {
        let anchor = self.sel_anchor?;
        if anchor == self.caret {
            None
        } else if anchor < self.caret {
            Some((anchor, self.caret))
        } else {
            Some((self.caret, anchor))
        }
    }

    /// Borrows the currently selected substring (empty when nothing is selected).
    pub fn selected_text(&self) -> &str {
        if let Some((a, b)) = self.selected_range() {
            let ba = self.byte_index(a);
            let bb = self.byte_index(b);
            &self.text[ba..bb]
        } else {
            ""
        }
    }

    /// Selects the whole field.
    pub fn select_all(&mut self) {
        let len = self.char_len();
        if len > 0 {
            self.sel_anchor = Some(0);
            self.caret = len;
        }
    }

    pub fn delete_selection(&mut self) -> bool {
        let Some((a, b)) = self.selected_range() else {
            return false;
        };
        let ba = self.byte_index(a);
        let bb = self.byte_index(b);
        self.text.replace_range(ba..bb, "");
        self.caret = a;
        self.sel_anchor = None;
        true
    }

    fn move_to(&mut self, pos: usize, shift: bool) {
        let clamped = pos.min(self.char_len());
        if shift {
            if self.sel_anchor.is_none() {
                self.sel_anchor = Some(self.caret);
            }
        } else {
            self.sel_anchor = None;
        }
        self.caret = clamped;
    }

    /// Moves the caret left, extending the selection when `shift` is set.
    pub fn move_left(&mut self, shift: bool) {
        if !shift && let Some((a, _)) = self.selected_range() {
            self.caret = a;
            self.sel_anchor = None;
            return;
        }
        let next = self.caret.saturating_sub(1);
        self.move_to(next, shift);
    }

    /// Moves the caret right, extending the selection when `shift` is set.
    pub fn move_right(&mut self, shift: bool) {
        if !shift && let Some((_, b)) = self.selected_range() {
            self.caret = b;
            self.sel_anchor = None;
            return;
        }
        let next = self.caret.saturating_add(1).min(self.char_len());
        self.move_to(next, shift);
    }

    /// Moves the caret to the start of the line, extending when `shift` is set.
    pub fn move_home(&mut self, shift: bool) {
        if self.multiline {
            let b = self.byte_index(self.caret);
            let line_start_byte = self.text[..b].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let line_start_char = self.text[..line_start_byte].chars().count();
            self.move_to(line_start_char, shift);
        } else {
            self.move_to(0, shift);
        }
    }

    /// Moves the caret to the end of the line, extending when `shift` is set.
    pub fn move_end(&mut self, shift: bool) {
        if self.multiline {
            let b = self.byte_index(self.caret);
            let line_end_byte = self.text[b..].find('\n').map(|p| b + p).unwrap_or(self.text.len());
            let line_end_char = self.text[..line_end_byte].chars().count();
            self.move_to(line_end_char, shift);
        } else {
            let len = self.char_len();
            self.move_to(len, shift);
        }
    }

    /// Places the caret from a click at `click_x` relative to the text origin `text_x`.
    pub fn set_caret_from_click(&mut self, click_x: i32, text_x: i32, select: bool) {
        let rel = (click_x - text_x).max(0) as usize;
        let col = (rel + GLYPH_WIDTH / 2) / GLYPH_WIDTH;
        let pos = (self.scroll_chars + col).min(self.char_len());
        self.move_to(pos, select);
    }

    /// Inserts a character at the caret; returns `false` when over `max_len`.
    pub fn insert_char(&mut self, ch: char) -> bool {
        self.delete_selection();
        let ch_len = ch.len_utf8();
        if self.text.len() + ch_len > self.max_len {
            return false;
        }
        let b = self.byte_index(self.caret);
        self.text.insert(b, ch);
        self.caret += 1;
        true
    }

    /// Inserts a string at the caret, filtering control characters.
    pub fn insert_str(&mut self, s: &str) -> bool {
        if s.is_empty() {
            return false;
        }
        self.delete_selection();
        let mut inserted = 0usize;
        let mut b = self.byte_index(self.caret);
        for ch in s.chars() {
            if !self.multiline && (ch == '\n' || ch == '\r') {
                continue;
            }
            if ch.is_ascii_control() && !(self.multiline && ch == '\n') {
                continue;
            }
            if self.text.len() + ch.len_utf8() > self.max_len {
                break;
            }
            self.text.insert(b, ch);
            b += ch.len_utf8();
            self.caret += 1;
            inserted += 1;
        }
        inserted > 0
    }

    /// Deletes the selection or the character before the caret.
    pub fn backspace(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.caret == 0 {
            return false;
        }
        let prev = self.caret - 1;
        let b0 = self.byte_index(prev);
        let b1 = self.byte_index(self.caret);
        self.text.replace_range(b0..b1, "");
        self.caret = prev;
        true
    }

    /// Deletes the selection or the character after the caret.
    pub fn delete_fwd(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.caret >= self.char_len() {
            return false;
        }
        let b0 = self.byte_index(self.caret);
        let b1 = self.byte_index(self.caret + 1);
        self.text.replace_range(b0..b1, "");
        true
    }

    /// Copies the selection into `clipboard`.
    pub fn copy(&self, clipboard: &mut String) -> bool {
        let sel = self.selected_text();
        if !sel.is_empty() {
            clipboard.clear();
            clipboard.push_str(sel);
            true
        } else {
            false
        }
    }

    /// Cuts the selection into `clipboard`.
    pub fn cut(&mut self, clipboard: &mut String) -> bool {
        if self.copy(clipboard) {
            self.delete_selection()
        } else {
            false
        }
    }

    /// Pastes `clipboard` at the caret.
    pub fn paste(&mut self, clipboard: &str) -> bool {
        self.insert_str(clipboard)
    }

    /// Handles common text-editing keys. Returns `(handled, text_modified)`.
    pub fn handle_key(&mut self, ev: KeyEvent, clipboard: &mut String) -> (bool, bool) {
        match ev {
            KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                (true, self.insert_char(ch))
            }
            KeyEvent::Tab if self.multiline => (true, self.insert_str("  ")),
            KeyEvent::Enter if self.multiline => (true, self.insert_char('\n')),
            KeyEvent::Backspace => (true, self.backspace()),
            KeyEvent::Delete => (true, self.delete_fwd()),
            KeyEvent::Left => {
                self.move_left(false);
                (true, false)
            }
            KeyEvent::Right => {
                self.move_right(false);
                (true, false)
            }
            KeyEvent::ShiftLeft => {
                self.move_left(true);
                (true, false)
            }
            KeyEvent::ShiftRight => {
                self.move_right(true);
                (true, false)
            }
            KeyEvent::Home => {
                self.move_home(false);
                (true, false)
            }
            KeyEvent::End => {
                self.move_end(false);
                (true, false)
            }
            KeyEvent::ShiftHome => {
                self.move_home(true);
                (true, false)
            }
            KeyEvent::ShiftEnd => {
                self.move_end(true);
                (true, false)
            }
            KeyEvent::CtrlA => {
                self.select_all();
                (true, false)
            }
            KeyEvent::CtrlC => {
                self.copy(clipboard);
                (true, false)
            }
            KeyEvent::CtrlX => (true, self.cut(clipboard)),
            KeyEvent::CtrlV => (true, self.paste(clipboard)),
            _ => (false, false),
        }
    }

    /// Scrolls horizontally so the caret stays inside `max_cols` visible cells.
    pub fn ensure_visible(&mut self, max_cols: usize) {
        let cols = max_cols.max(1);
        if self.caret < self.scroll_chars {
            self.scroll_chars = self.caret;
        } else if self.caret >= self.scroll_chars + cols {
            self.scroll_chars = self.caret - cols + 1;
        }
    }

    /// Renders a single-line input inside `(x, y, w, h)` with selection highlight and caret.
    pub fn draw_single_line(
        &mut self,
        comp: &mut Canvas,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        focused: bool,
        show_caret: bool,
        placeholder: &str,
    ) {
        let pad_x = 8;
        let inner_w = (w - pad_x * 2).max(GLYPH_WIDTH as i32);
        let max_cols = (inner_w as usize) / GLYPH_WIDTH;
        self.ensure_visible(max_cols);

        let text_x = x + pad_x;
        let text_y = y + (h - 16).max(0) / 2;

        if self.text.is_empty() {
            if !placeholder.is_empty() {
                comp.draw_text(text_x, text_y, placeholder, TEXT_DIM, x + w - pad_x);
            }
            if focused && show_caret {
                comp.fill_rounded_rect(text_x, y + 4, 2, (h - 8).max(8), 1, PEARL_TOP, 235);
            }
            return;
        }

        let start_b = self.byte_index(self.scroll_chars);
        let end_char = (self.scroll_chars + max_cols).min(self.char_len());
        let end_b = self.byte_index(end_char);

        if focused && let Some((sa, sb)) = self.selected_range() {
            let va = sa.max(self.scroll_chars).min(end_char);
            let vb = sb.max(self.scroll_chars).min(end_char);
            if vb > va {
                let sx = text_x + ((va - self.scroll_chars) * GLYPH_WIDTH) as i32;
                let sw = ((vb - va) * GLYPH_WIDTH) as i32;
                comp.fill_rounded_rect(sx, y + 3, sw, (h - 6).max(10), 3, SEL_BG, 180);
            }
        }

        comp.draw_text(text_x, text_y, &self.text[start_b..end_b], TEXT_PRIMARY, x + w - pad_x);

        if focused && show_caret {
            let rel = self.caret.saturating_sub(self.scroll_chars).min(max_cols);
            let cx = text_x + (rel * GLYPH_WIDTH) as i32;
            comp.fill_rounded_rect(cx, y + 4, 2, (h - 8).max(8), 1, PEARL_TOP, 235);
        }
    }
}
