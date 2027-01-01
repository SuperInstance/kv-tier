//! Minimal RFC 3339 (UTC, `Z`) formatter for `SystemTime`, zero deps.
//!
//! Mirrors the sibling-crate pattern (`eval-seal/src/rfc3339.rs`): days-from-
//! civil arithmetic, no chrono, no locale.

use std::time::{SystemTime, UNIX_EPOCH};

/// Unix epoch milliseconds for `t` (0 if before the epoch).
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Unix epoch milliseconds for now.
pub fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

/// Format unix milliseconds as `YYYY-MM-DDTHH:MM:SSZ` (sub-second dropped).
pub fn rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// RFC 3339 UTC timestamp for now.
pub fn now_rfc3339() -> String {
    rfc3339(now_ms())
}

/// Howard Hinnant's `civil_from_days` (public-domain algorithm): days since
/// 1970-01-01 -> (year, month, day) in the civil calendar.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], Mar-based
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-12-31T23:59:59Z = 1798761599 s (one second before 2027).
        assert_eq!(rfc3339(1_798_761_599_000), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(1_798_761_600_000), "2027-01-01T00:00:00Z");
        // Leap day.
        assert_eq!(rfc3339(1_709_164_800_000), "2024-02-29T00:00:00Z");
    }
}
