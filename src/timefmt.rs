//! Small date helpers, so the agent doesn't need a date/time crate.

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day) -> days since 1970-01-01.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Microseconds since the epoch -> `2026-12-01T21:04:05.123456Z`.
pub fn rfc3339_from_micros(us: i64) -> String {
    let secs = us.div_euclid(1_000_000);
    let micros = us.rem_euclid(1_000_000);
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A classic syslog timestamp (`Dec  1 21:04:05`, local time, no year) ->
/// RFC 3339 in UTC. The year is the current one, or the previous one when the
/// date would be more than a day in the future (December lines read in January).
pub fn bsd_to_rfc3339(stamp: &str, utc_offset_secs: i64, now_us: i64) -> Option<String> {
    let mut parts = stamp.split_whitespace();
    let mon = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == mon)? as u32 + 1;
    let day: u32 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':');
    let (h, mi, s): (i64, i64, i64) = (
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
    );
    if !(1..=31).contains(&day) || h > 23 || mi > 59 || s > 60 {
        return None;
    }

    let now_secs = now_us.div_euclid(1_000_000);
    let (year_now, _, _) = civil_from_days((now_secs + utc_offset_secs).div_euclid(86_400));
    let to_utc = |year: i64| {
        days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + s - utc_offset_secs
    };
    let mut secs = to_utc(year_now);
    if secs > now_secs + 86_400 {
        secs = to_utc(year_now - 1);
    }
    Some(rfc3339_from_micros(secs * 1_000_000))
}

/// `+0100` / `-0530` (as printed by `date +%z`) -> seconds east of UTC.
pub fn parse_utc_offset(s: &str) -> Option<i64> {
    let s = s.trim();
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = rest[..2].parse().ok()?;
    let m: i64 = rest[2..].parse().ok()?;
    Some(sign * (h * 3600 + m * 60))
}

/// The host's current UTC offset, from `date +%z` (fallback: UTC).
pub fn local_utc_offset() -> i64 {
    std::process::Command::new("date")
        .arg("+%z")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| parse_utc_offset(&s))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip() {
        for days in [-1, 0, 59, 365, 10_957, 20_788, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn formats_micros() {
        // 2026-12-01T21:04:05.123456Z
        let us =
            (days_from_civil(2026, 12, 1) * 86_400 + 21 * 3600 + 4 * 60 + 5) * 1_000_000 + 123_456;
        assert_eq!(rfc3339_from_micros(us), "2026-12-01T21:04:05.123456Z");
    }

    #[test]
    fn bsd_timestamps() {
        let now = days_from_civil(2026, 12, 1) * 86_400 * 1_000_000 + 22 * 3_600 * 1_000_000;
        // local time is UTC+1
        assert_eq!(
            bsd_to_rfc3339("Dec  1 21:04:05", 3600, now).as_deref(),
            Some("2026-12-01T20:04:05.000000Z")
        );
        // read in early January: belongs to the previous year
        let jan = days_from_civil(2027, 1, 1) * 86_400 * 1_000_000 + 3_600 * 1_000_000;
        assert_eq!(
            bsd_to_rfc3339("Dec 31 23:59:59", 0, jan).as_deref(),
            Some("2026-12-31T23:59:59.000000Z")
        );
        assert_eq!(bsd_to_rfc3339("Foo  1 21:04:05", 0, now), None);
        assert_eq!(bsd_to_rfc3339("Dec 41 21:04:05", 0, now), None);
    }

    #[test]
    fn utc_offsets() {
        assert_eq!(parse_utc_offset("+0100\n"), Some(3600));
        assert_eq!(parse_utc_offset("-0530"), Some(-(5 * 3600 + 30 * 60)));
        assert_eq!(parse_utc_offset("CET"), None);
    }
}
