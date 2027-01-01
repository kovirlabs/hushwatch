//! What the capture tools say about their own work. They write it at a fixed
//! interval, also when the network is quiet, so it is their sign of life.

use crate::Format;
use crate::util::path;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "of")]
pub enum Capture {
    /// Zeek `stats.log`: packets since the last such line.
    SinceLast { packets: u64, dropped: u64 },
    /// Suricata `stats` events: packets since it was started.
    SinceStart { packets: u64, dropped: u64 },
    /// Zeek `capture_loss.log`: the share of acknowledged data that never came
    /// by, wherever it was lost, also in the switch.
    Missed { percent: f64 },
}

/// Reads one line. `None` for all other lines.
pub fn capture(format: Format, line: &str) -> Option<Capture> {
    // Suricata writes many other events, so look before parsing.
    let may = match format {
        Format::ZeekStats | Format::ZeekCaptureLoss => true,
        Format::SuricataEve => line.contains("\"stats\""),
        _ => false,
    };
    if !may {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let n = |p| path(&v, p).and_then(Value::as_u64);
    match format {
        Format::ZeekStats => Some(Capture::SinceLast {
            packets: n("pkts_proc")?,
            dropped: n("pkts_dropped").unwrap_or(0),
        }),
        Format::ZeekCaptureLoss => Some(Capture::Missed {
            percent: v.get("percent_lost")?.as_f64()?,
        }),
        _ if v.get("event_type")? == "stats" => Some(Capture::SinceStart {
            packets: n("stats.capture.kernel_packets")?,
            dropped: n("stats.capture.kernel_drops").unwrap_or(0),
        }),
        _ => None,
    }
}

/// When a line for which [`capture`] gives something was written.
pub fn capture_time(line: &str) -> Option<i64> {
    let v: Value = serde_json::from_str(line).ok()?;
    match v.get("ts") {
        Some(t) => tw_event::parse_zeek_ts(t),
        None => tw_event::parse_timestamp(v.get("timestamp")?.as_str()?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_line;

    #[test]
    fn signs_of_life_are_read_and_still_counted_as_skipped() {
        for (f, line, want) in [
            (
                Format::ZeekStats,
                r#"{"ts":1.0,"peer":"zeek","mem":266,"pkts_proc":90,"bytes_recv":5,"pkts_dropped":3}"#,
                Capture::SinceLast {
                    packets: 90,
                    dropped: 3,
                },
            ),
            (
                Format::ZeekCaptureLoss,
                r#"{"ts":1.0,"ts_delta":300.0,"peer":"zeek","gaps":1,"acks":8,"percent_lost":12.5}"#,
                Capture::Missed { percent: 12.5 },
            ),
            (
                Format::SuricataEve,
                r#"{"timestamp":"2026-12-01T10:00:05+0000","event_type":"stats","stats":{"uptime":8,"capture":{"kernel_packets":70,"kernel_drops":2}}}"#,
                Capture::SinceStart {
                    packets: 70,
                    dropped: 2,
                },
            ),
        ] {
            assert_eq!(capture(f, line), Some(want));
            let at = capture_time(line);
            assert!(at == Some(1_000_000) || at == Some(1_796_119_205_000_000));
            assert!(
                read_line(f, line)
                    .unwrap_err()
                    .reason()
                    .starts_with("skipped:")
            );
        }
        for (f, line) in [
            (Format::SuricataEve, r#"{"event_type":"dns","x":"stats"}"#),
            (Format::SuricataEve, r#"{"event_type":"stats","stats":{}}"#),
            (Format::ZeekStats, "{}"),
            (Format::ZeekStats, "no"),
            (Format::ZeekConn, "{}"),
        ] {
            assert_eq!(capture(f, line), None, "{line}");
        }
    }
}
