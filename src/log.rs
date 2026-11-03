use std::fmt::Arguments;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// Levels are syslog priorities so they can be handed to journald as-is.
pub const ERROR: u8 = 3;
pub const WARN: u8 = 4;
pub const INFO: u8 = 6;
pub const DEBUG: u8 = 7;

static MAX_LEVEL: AtomicU8 = AtomicU8::new(INFO);
static JOURNAL: AtomicBool = AtomicBool::new(false);

pub fn init() {
    let level = match std::env::var("RUSTYTUN_LOG").as_deref() {
        Ok("error") => ERROR,
        Ok("warn") => WARN,
        Ok("debug") => DEBUG,
        _ => INFO,
    };
    MAX_LEVEL.store(level, Ordering::Relaxed);
    JOURNAL.store(stderr_is_journal(), Ordering::Relaxed);
}

pub fn enabled(level: u8) -> bool {
    level <= MAX_LEVEL.load(Ordering::Relaxed)
}

/// Formats the whole line first: stderr is unbuffered, and one `write(2)` per line
/// keeps lines whole and cheap.
pub fn write(level: u8, args: Arguments<'_>) {
    let line = if JOURNAL.load(Ordering::Relaxed) {
        format!("<{level}>{args}\n")
    } else {
        let name = match level {
            ERROR => "error",
            WARN => "warn",
            INFO => "info",
            _ => "debug",
        };
        format!("{name}: {args}\n")
    };
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// systemd exports `JOURNAL_STREAM=dev:inode` when stderr is connected to the journal.
fn stderr_is_journal() -> bool {
    let Some(stream) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let Some((dev, ino)) = stream.to_str().and_then(|value| value.split_once(':')) else {
        return false;
    };
    std::fs::metadata("/proc/self/fd/2")
        .is_ok_and(|meta| dev.parse() == Ok(meta.dev()) && ino.parse() == Ok(meta.ino()))
}

macro_rules! log {
    ($level:expr, $($arg:tt)+) => {
        if $crate::log::enabled($level) {
            $crate::log::write($level, format_args!($($arg)+));
        }
    };
}

macro_rules! error {
    ($($arg:tt)+) => { log!($crate::log::ERROR, $($arg)+) };
}

macro_rules! warn {
    ($($arg:tt)+) => { log!($crate::log::WARN, $($arg)+) };
}

macro_rules! info {
    ($($arg:tt)+) => { log!($crate::log::INFO, $($arg)+) };
}

macro_rules! debug {
    ($($arg:tt)+) => { log!($crate::log::DEBUG, $($arg)+) };
}
