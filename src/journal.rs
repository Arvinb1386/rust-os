//! Write-ahead metadata/data transaction journal for crash-safe filesystem updates.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxState {
    Pending,
    Committed,
    Aborted,
    Replayed,
}

#[derive(Clone, Debug)]
pub struct JournalEntry {
    pub tx_id: u64,
    pub path: String,
    pub byte_len: usize,
    pub state: TxState,
}

pub struct Journal {
    next_tx: u64,
    entries: Vec<JournalEntry>,
}

impl Journal {
    pub const fn new() -> Self {
        Self {
            next_tx: 1,
            entries: Vec::new(),
        }
    }

    pub fn begin(&mut self, path: &str, byte_len: usize) -> u64 {
        let tx_id = self.next_tx;
        self.next_tx += 1;
        self.entries.push(JournalEntry {
            tx_id,
            path: String::from(path),
            byte_len,
            state: TxState::Pending,
        });
        tx_id
    }

    pub fn commit(&mut self, tx_id: u64) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| e.tx_id == tx_id) {
            if e.state == TxState::Pending {
                e.state = TxState::Committed;
                return true;
            }
        }
        false
    }

    pub fn abort(&mut self, tx_id: u64) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| e.tx_id == tx_id) {
            if e.state == TxState::Pending {
                e.state = TxState::Aborted;
                return true;
            }
        }
        false
    }

    /// Replays all committed entries and discards pending/aborted ones after a crash.
    pub fn replay(&mut self) -> usize {
        let mut replayed = 0usize;
        for e in &mut self.entries {
            if e.state == TxState::Committed {
                e.state = TxState::Replayed;
                replayed += 1;
            } else if e.state == TxState::Pending {
                e.state = TxState::Aborted;
            }
        }
        replayed
    }

    #[allow(dead_code)]
    pub fn entry_state(&self, tx_id: u64) -> Option<TxState> {
        self.entries
            .iter()
            .find(|e| e.tx_id == tx_id)
            .map(|e| e.state)
    }
}
