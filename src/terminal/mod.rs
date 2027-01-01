//! WezTerm-inspired modular Terminal emulator session (`vt` + `grid` + shell I/O).
//!
//! Layers (mirroring github.com/wezterm/wezterm):
//!   - `vt.rs`   (`vtparse` style)   : byte-stream escape/CSI parser
//!   - `grid.rs` (`termwiz` style)   : cell surface, SGR palette & scrollback ring
//!   - `mod.rs`  (`wezterm-term` style): session state, keyboard codec & shell bridge
//!
//! Connects to `serial::{push_input, read_output}` when `/bin/sh` is running, and
//! falls back cleanly to a built-in interactive command interpreter (`help`, `clear`,
//! `ls`, `cat`, `echo`, `uname`, `mem`) when booted without a FAT32 `/bin/sh`.

pub mod grid;
pub mod vt;

use alloc::format;
use alloc::string::String;

use crate::keyboard::KeyEvent;
use crate::{memory, program, serial, version};

pub use grid::{DEFAULT_BG, DEFAULT_COLS, DEFAULT_FG, DEFAULT_ROWS, Grid};
use vt::{VtAction, VtParser};

pub struct Terminal {
    pub grid: Grid,
    parser: VtParser,
    line_buf: String,
    shell_attached: bool,
    shell_pid: Option<u32>,
    pub tab_title: &'static str,
}

impl Terminal {
    pub fn new(cols: usize, rows: usize) -> Self {
        let mut term = Self {
            grid: Grid::new(cols, rows),
            parser: VtParser::new(),
            line_buf: String::new(),
            shell_attached: false,
            shell_pid: None,
            tab_title: "sh",
        };
        term.print_banner();
        term
    }

    fn print_banner(&mut self) {
        let banner = format!(
            "\x1b[1;33mAllin OS Terminal\x1b[0m \x1b[90m({})  [WezTerm-style grid]\x1b[0m\n\
             \x1b[90mType 'help' for built-in commands.\x1b[0m\n\n",
            version::VERSION_TAG
        );
        self.advance_bytes(banner.as_bytes());
        self.print_prompt();
    }

    fn print_prompt(&mut self) {
        if !self.shell_attached {
            self.advance_bytes(b"\x1b[1;32mrust-os\x1b[0m\x1b[90m>\x1b[0m ");
        }
    }

    /// Tries to attach to `/bin/sh` from the boot FAT32 volume once.
    pub fn try_attach_shell(&mut self) {
        if self.shell_attached || !program::has_boot_volume() {
            return;
        }
        if let Ok(pid) = program::spawn_path_named("sh", "/bin/sh", &["sh"], None) {
            self.shell_attached = true;
            self.shell_pid = Some(pid);
            self.tab_title = "/bin/sh";
            self.advance_bytes(b"\x1b[90m[attached to /bin/sh]\x1b[0m\n");
        }
    }

    /// Advances the VT state machine over a slice of output bytes (like `wezterm_term::Terminal::advance_bytes`).
    pub fn advance_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(action) = self.parser.advance(b) {
                match action {
                    VtAction::Print(ch) => self.grid.put_char(ch),
                    VtAction::Execute(ctrl) => match ctrl {
                        b'\n' => self.grid.newline(),
                        b'\r' => self.grid.cursor_x = 0,
                        0x08 | 0x7F => self.grid.backspace(),
                        b'\t' => self.grid.tab(),
                        _ => {}
                    },
                    VtAction::Csi { params, count, final_byte } => {
                        self.grid.apply_csi(&params, count, final_byte);
                    }
                }
            }
        }
    }

    /// Drains any buffered stdout/stderr from the internal console ring into the grid.
    pub fn poll_output(&mut self) -> bool {
        let mut buf = [0u8; 256];
        let mut changed = false;
        loop {
            let n = serial::read_output(&mut buf);
            if n == 0 {
                break;
            }
            self.advance_bytes(&buf[..n]);
            changed = true;
        }
        changed
    }

    /// True once `/bin/sh` is attached and owns the input/output path.
    pub fn shell_attached(&self) -> bool {
        self.shell_attached
    }

    /// Task id of the attached shell, when one was spawned.
    pub fn shell_pid(&self) -> Option<u32> {
        self.shell_pid
    }

    /// Plain text of the visible grid (used by the terminal self-test).
    #[allow(dead_code)]
    pub fn visible_text(&self) -> String {
        let mut out = String::new();
        for r in 0..self.grid.rows {
            let mut line = String::new();
            for c in 0..self.grid.cols {
                line.push(self.grid.cell(c, r).ch as char);
            }
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }

    /// Pastes plain ASCII text into the active shell or built-in command buffer.
    pub fn paste_str(&mut self, s: &str) {
        if self.shell_attached {
            for b in s.bytes() {
                if b == b'\r' {
                    continue;
                }
                if b == b'\n' || (0x20..=0x7E).contains(&b) || b == b'\t' {
                    // The shell echoes what it reads, so only forward the bytes.
                    serial::push_input(&[b]);
                }
            }
            return;
        }
        for ch in s.chars() {
            if ch == '\n' || ch == '\r' || !ch.is_ascii() || ch.is_ascii_control() {
                continue;
            }
            if self.line_buf.len() < 120 {
                self.line_buf.push(ch);
                self.advance_bytes(&[ch as u8]);
            }
        }
    }

    /// Encodes a keyboard event into shell input (or executes the built-in fallback prompt).
    pub fn handle_key(&mut self, ev: KeyEvent) {
        if self.shell_attached {
            // The ring-3 shell echoes the bytes it reads (including backspace and
            // newline), so the terminal only forwards input and renders its output.
            match ev {
                KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                    serial::push_input(&[ch as u8]);
                }
                KeyEvent::Enter => {
                    serial::push_input(b"\n");
                }
                KeyEvent::Backspace => {
                    serial::push_input(&[0x08]);
                }
                KeyEvent::CtrlC => {
                    serial::push_input(&[0x03]);
                    self.advance_bytes(b"^C\n");
                }
                KeyEvent::CtrlL => {
                    self.grid.clear_all();
                    serial::push_input(&[0x0C]);
                }
                _ => {}
            }
            return;
        }

        match ev {
            KeyEvent::Char(ch) if ch.is_ascii() && !ch.is_ascii_control() => {
                if self.line_buf.len() < 120 {
                    self.line_buf.push(ch);
                    self.advance_bytes(&[ch as u8]);
                }
            }
            KeyEvent::Backspace => {
                if self.line_buf.pop().is_some() {
                    self.grid.backspace();
                }
            }
            KeyEvent::Enter => {
                self.grid.newline();
                let cmd = self.line_buf.clone();
                self.line_buf.clear();
                self.run_builtin(&cmd);
                self.print_prompt();
            }
            KeyEvent::CtrlC => {
                self.line_buf.clear();
                self.advance_bytes(b"^C\n");
                self.print_prompt();
            }
            KeyEvent::CtrlL => {
                self.grid.clear_all();
                self.print_prompt();
            }
            _ => {}
        }
    }

    fn run_builtin(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let (cmd, arg) = match line.split_once(' ') {
            Some((c, a)) => (c, a.trim()),
            None => (line, ""),
        };
        match cmd {
            "help" => {
                self.advance_bytes(
                    b"\x1b[36mCommands:\x1b[0m help, clear, uname, mem, echo <text>, ls [path], cat <path>\n",
                );
            }
            "clear" => self.grid.clear_all(),
            "uname" => {
                let s = format!("{} x86_64\n", version::OS_TITLE);
                self.advance_bytes(s.as_bytes());
            }
            "mem" => {
                let m = memory::stats();
                let free_mib = (m.free_frames * memory::PAGE_SIZE) / (1024 * 1024);
                let total_mib = (m.total_frames * memory::PAGE_SIZE) / (1024 * 1024);
                let s = format!(
                    "RAM: {} MiB free / {} MiB total  |  Heap: {} KiB / {} KiB\n",
                    free_mib,
                    total_mib,
                    m.heap_used / 1024,
                    m.heap_total / 1024
                );
                self.advance_bytes(s.as_bytes());
            }
            "echo" => {
                let s = format!("{}\n", arg);
                self.advance_bytes(s.as_bytes());
            }
            "ls" => {
                let path = if arg.is_empty() { "/" } else { arg };
                match program::list_dir_text(path) {
                    Ok(txt) => self.advance_bytes(txt.as_bytes()),
                    Err(e) => {
                        let s = format!("\x1b[31mls: {}: {}\x1b[0m\n", path, e);
                        self.advance_bytes(s.as_bytes());
                    }
                }
            }
            "cat" => {
                if arg.is_empty() {
                    self.advance_bytes(b"\x1b[31mcat: missing path\x1b[0m\n");
                } else {
                    match program::read_file(arg) {
                        Ok(bytes) => {
                            let limit = bytes.len().min(1024);
                            self.advance_bytes(&bytes[..limit]);
                            if !bytes.ends_with(b"\n") {
                                self.grid.newline();
                            }
                        }
                        Err(e) => {
                            let s = format!("\x1b[31mcat: {}: {}\x1b[0m\n", arg, e);
                            self.advance_bytes(s.as_bytes());
                        }
                    }
                }
            }
            other => {
                let s = format!("\x1b[31munknown command:\x1b[0m {}\n", other);
                self.advance_bytes(s.as_bytes());
            }
        }
    }
}
