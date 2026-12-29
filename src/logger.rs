//! Standard `log` crate backend routed to Allin OS's COM1-safe serial logger.
//!
//! Uses `spin::Once` so initialization is safe and idempotent without `std`.

use log::{Level, LevelFilter, Log, Metadata, Record};
use spin::Once;

use crate::serial;

struct KernelLogger;

static LOGGER: KernelLogger = KernelLogger;
static INIT_ONCE: Once<()> = Once::new();

impl Log for KernelLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let tag = match record.level() {
            Level::Error => "ERR ",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DBG ",
            Level::Trace => "TRC ",
        };
        serial::_print(format_args!("[{}] {}\n", tag, record.args()));
    }

    fn flush(&self) {}
}

/// Registers the kernel logger with the global `log` facade (idempotent).
pub fn init() {
    INIT_ONCE.call_once(|| {
        let _ = log::set_logger(&LOGGER);
        log::set_max_level(LevelFilter::Info);
    });
}
