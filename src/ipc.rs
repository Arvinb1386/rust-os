//! Inter-Process Communication: byte-stream Pipes and bounded Message Channels.

use alloc::vec::Vec;

pub const PIPE_CAP: usize = 4096;
pub const MAX_MSG_SIZE: usize = 256;
pub const MAX_QUEUE_MSGS: usize = 16;

/// Unidirectional ring-buffer byte pipe with explicit EOF when writer closes.
pub struct Pipe {
    buf: [u8; PIPE_CAP],
    head: usize,
    tail: usize,
    len: usize,
    writer_open: bool,
    reader_open: bool,
}

impl Pipe {
    pub const fn new() -> Self {
        Self {
            buf: [0; PIPE_CAP],
            head: 0,
            tail: 0,
            len: 0,
            writer_open: true,
            reader_open: true,
        }
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        if !self.reader_open || !self.writer_open {
            return 0;
        }
        let mut written = 0usize;
        for &b in data {
            if self.len == PIPE_CAP {
                break;
            }
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % PIPE_CAP;
            self.len += 1;
            written += 1;
        }
        written
    }

    /// Reads up to `out.len()` bytes. Returns `0` on EOF (writer closed & empty).
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let mut read = 0usize;
        for slot in out.iter_mut() {
            if self.len == 0 {
                break;
            }
            *slot = self.buf[self.head];
            self.head = (self.head + 1) % PIPE_CAP;
            self.len -= 1;
            read += 1;
        }
        read
    }

    #[allow(dead_code)]
    pub fn is_eof(&self) -> bool {
        !self.writer_open && self.len == 0
    }

    pub fn close_writer(&mut self) {
        self.writer_open = false;
    }

    #[allow(dead_code)]
    pub fn close_reader(&mut self) {
        self.reader_open = false;
    }
}

/// Bounded message-passing channel for structured IPC between processes.
pub struct Channel {
    queue: Vec<Vec<u8>>,
}

impl Channel {
    pub const fn new() -> Self {
        Self { queue: Vec::new() }
    }

    pub fn send(&mut self, msg: &[u8]) -> bool {
        if self.queue.len() >= MAX_QUEUE_MSGS || msg.len() > MAX_MSG_SIZE {
            return false;
        }
        self.queue.push(Vec::from(msg));
        true
    }

    pub fn recv(&mut self) -> Option<Vec<u8>> {
        if self.queue.is_empty() {
            None
        } else {
            Some(self.queue.remove(0))
        }
    }

    #[allow(dead_code)]
    pub fn pending(&self) -> usize {
        self.queue.len()
    }
}
