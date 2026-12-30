//! Shared human-friendly table, byte-size, and timestamp formatting helpers
//! for `clu` CLI output.

use chrono::{DateTime, Utc};

/// Renders a clean, dynamically aligned table with `UPPERCASE` column headers.
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    if cols == 0 {
        return String::new();
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            if cell.len() > widths[i] {
                widths[i] = cell.len();
            }
        }
    }

    let mut out = String::new();
    format_row(&mut out, headers.iter().copied(), &widths);
    for row in rows {
        format_row(&mut out, row.iter().map(String::as_str), &widths);
    }
    out
}

/// Prints a dynamically aligned table to stdout.
pub fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    print!("{}", render_table(headers, rows));
}

fn format_row<'a, I>(out: &mut String, cells: I, widths: &[usize])
where
    I: IntoIterator<Item = &'a str>,
{
    use std::fmt::Write as _;

    let collected: Vec<&str> = cells.into_iter().collect();
    for (idx, cell) in collected.iter().enumerate() {
        let is_last = idx + 1 == widths.len();
        if is_last {
            let _ = writeln!(out, "{cell}");
        } else {
            let w = widths.get(idx).copied().unwrap_or(0);
            let _ = write!(out, "{cell:<w$}  ");
        }
    }
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes_binary(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a UTC timestamp cleanly without fractional nanoseconds.
pub fn format_utc_ts(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// Formats an elapsed age relative to `now` (e.g. `3s ago`, `12m ago`, `2d ago`).
pub fn format_relative_age(ts: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - ts).num_seconds();
    if secs < 0 {
        return "in the future".to_string();
    }
    if secs < 5 {
        return "just now".to_string();
    }
    if secs < 60 {
        return format!("{secs}s ago");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 48 {
        return format!("{hours}h ago");
    }
    format!("{}d ago", hours / 24)
}

/// Formats time remaining until `expires_at` (e.g. `6d 22h`, `4m 12s`, `expired`).
pub fn format_remaining(
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> String {
    let secs = (expires_at - now).num_seconds();
    if secs <= 0 {
        return "expired".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem_secs = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem_secs:02}s")
    } else {
        format!("{rem_secs}s")
    }
}

/// Strips trailing `:port` from an IPv4/hostname or `[IPv6]:port` endpoint.
pub fn strip_endpoint_port(ep: &str) -> &str {
    if let Some(rest) = ep.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &ep[..=end + 1];
        }
    }
    ep.rsplit_once(':').map_or(ep, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn renders_dynamically_aligned_table() {
        let out = render_table(
            &["NODE", "ROLE", "IP"],
            &[
                vec!["node1".into(), "controller".into(), "10.175.0.1".into()],
                vec![
                    "worker-long-name".into(),
                    "worker".into(),
                    "10.175.0.10".into(),
                ],
            ],
        );
        assert_eq!(
            out,
            "NODE              ROLE        IP\n\
             node1             controller  10.175.0.1\n\
             worker-long-name  worker      10.175.0.10\n"
        );
    }

    #[test]
    fn formats_binary_sizes_and_relative_times() {
        assert_eq!(format_bytes_binary(512), "512 B");
        assert_eq!(format_bytes_binary(16 * 1024 * 1024), "16 MiB");
        assert_eq!(format_bytes_binary(32 * 1024 * 1024 * 1024), "32.0 GiB");
        assert_eq!(
            format_bytes_binary(2 * 1024 * 1024 * 1024 * 1024),
            "2.0 TiB"
        );

        let now = Utc::now();
        assert_eq!(
            format_relative_age(now - Duration::seconds(2), now),
            "just now"
        );
        assert_eq!(
            format_relative_age(now - Duration::seconds(42), now),
            "42s ago"
        );
        assert_eq!(
            format_relative_age(now - Duration::minutes(15), now),
            "15m ago"
        );
        assert_eq!(
            format_remaining(now + Duration::seconds(252), now),
            "4m 12s"
        );
        assert_eq!(format_remaining(now + Duration::hours(26), now), "1d 2h");
        assert_eq!(
            format_remaining(now - Duration::seconds(1), now),
            "expired"
        );
        assert_eq!(
            strip_endpoint_port("host.example.net:51820"),
            "host.example.net"
        );
        assert_eq!(
            strip_endpoint_port("[2001:db8::1]:51820"),
            "[2001:db8::1]"
        );
    }
}
