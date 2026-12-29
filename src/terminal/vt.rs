//! Minimal VT100/ANSI byte-stream state machine inspired by WezTerm's `vtparse`.
//!
//! Separates low-level lexical parsing from grid/surface mutation so control
//! sequences (`ESC[...`) can be processed incrementally across arbitrary chunks.

pub const MAX_PARAMS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtAction {
    Print(u8),
    Execute(u8),
    Csi {
        params: [u16; MAX_PARAMS],
        count: usize,
        final_byte: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    Escape,
    CsiParam,
}

pub struct VtParser {
    state: State,
    params: [u16; MAX_PARAMS],
    param_count: usize,
    cur_param: u16,
    has_digit: bool,
}

impl VtParser {
    pub const fn new() -> Self {
        Self {
            state: State::Ground,
            params: [0; MAX_PARAMS],
            param_count: 0,
            cur_param: 0,
            has_digit: false,
        }
    }

    fn reset_csi(&mut self) {
        self.params = [0; MAX_PARAMS];
        self.param_count = 0;
        self.cur_param = 0;
        self.has_digit = false;
    }

    fn push_param(&mut self) {
        if self.param_count < MAX_PARAMS {
            self.params[self.param_count] = self.cur_param;
            self.param_count += 1;
        }
        self.cur_param = 0;
        self.has_digit = false;
    }

    /// Feeds one byte into the state machine and emits a `VtAction` when ready.
    pub fn advance(&mut self, byte: u8) -> Option<VtAction> {
        match self.state {
            State::Ground => match byte {
                0x1B => {
                    self.state = State::Escape;
                    None
                }
                0x00..=0x1F | 0x7F => Some(VtAction::Execute(byte)),
                0x20..=0x7E => Some(VtAction::Print(byte)),
                _ => None,
            },
            State::Escape => match byte {
                b'[' => {
                    self.reset_csi();
                    self.state = State::CsiParam;
                    None
                }
                0x1B => None,
                _ => {
                    self.state = State::Ground;
                    None
                }
            },
            State::CsiParam => match byte {
                b'0'..=b'9' => {
                    self.cur_param = self
                        .cur_param
                        .saturating_mul(10)
                        .saturating_add((byte - b'0') as u16);
                    self.has_digit = true;
                    None
                }
                b';' => {
                    self.push_param();
                    None
                }
                b'?' | b' ' | b'>' | b'!' => None,
                0x40..=0x7E => {
                    if self.has_digit || self.param_count > 0 {
                        self.push_param();
                    }
                    self.state = State::Ground;
                    Some(VtAction::Csi {
                        params: self.params,
                        count: self.param_count,
                        final_byte: byte,
                    })
                }
                0x1B => {
                    self.state = State::Escape;
                    None
                }
                _ => {
                    self.state = State::Ground;
                    None
                }
            },
        }
    }
}
