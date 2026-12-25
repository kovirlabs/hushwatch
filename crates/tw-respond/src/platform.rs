//! What only Linux has.

use rustix::time::{ClockId, clock_gettime};

/// Seconds since this machine was started, sleep included. Nobody can set it.
pub fn uptime() -> i64 {
    clock_gettime(ClockId::Boottime).tv_sec
}

/// Another text after every start of the machine.
pub fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
