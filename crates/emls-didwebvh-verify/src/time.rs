//! The two timestamp forms a log carries: `versionTime`, which the profile
//! fixes as `YYYY-MM-DDTHH:MM:SSZ`, and a proof's `created`, an XML Schema
//! 1.1 `dateTime`.

/// Returns the decimal value of `digits`, or `None` if it holds a
/// non-digit.
fn decimal(digits: &[u8]) -> Option<i64> {
    digits.iter().try_fold(0_i64, |value, &d| {
        d.is_ascii_digit().then(|| value * 10 + i64::from(d - b'0'))
    })
}

/// Returns the number of days in `month` of `year`, in the proleptic
/// Gregorian calendar, or `None` for a month outside 1 to 12.
fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let leap = year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap => Some(29),
        2 => Some(28),
        _ => None,
    }
}

/// Returns whether `text` is a `versionTime` of the profile's form,
/// `YYYY-MM-DDTHH:MM:SSZ`, naming a real UTC instant: a calendar date and
/// a time of day with seconds from 00 to 59. The draft profile refuses a
/// leap second (second 60), which RFC 3339 §5.7 would allow, because
/// common date libraries can neither produce nor parse one.
pub(crate) fn is_version_time(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let fields = (
        decimal(&b[0..4]),
        decimal(&b[5..7]),
        decimal(&b[8..10]),
        decimal(&b[11..13]),
        decimal(&b[14..16]),
        decimal(&b[17..19]),
    );
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = fields
    else {
        return false;
    };
    let Some(last_day) = days_in_month(year, month) else {
        return false;
    };
    (1..=last_day).contains(&day) && hour <= 23 && minute <= 59 && second <= 59
}

/// Returns whether `text` is an XML Schema 1.1 `dateTime` (XSD 1.1 Part 2
/// §3.3.7): `-`? year `-` month `-` day `T` time, with an optional
/// fraction of a second and an optional time zone.
pub(crate) fn is_xsd_date_time(text: &str) -> bool {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.as_bytes()),
        None => (false, text.as_bytes()),
    };
    // yearFrag: four or more digits, a leading zero only in exactly four.
    let year_length = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if year_length < 4 || (year_length > 4 && rest[0] == b'0') || year_length > 18 {
        return false;
    }
    let Some(year) = decimal(&rest[..year_length]) else {
        return false;
    };
    let year = if negative { -year } else { year };
    let b = &rest[year_length..];
    // "-MM-DDThh:mm:ss" is 15 bytes.
    if b.len() < 15 || b[0] != b'-' || b[3] != b'-' || b[6] != b'T' || b[9] != b':' || b[12] != b':'
    {
        return false;
    }
    let fields = (
        decimal(&b[1..3]),
        decimal(&b[4..6]),
        decimal(&b[7..9]),
        decimal(&b[10..12]),
        decimal(&b[13..15]),
    );
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) = fields else {
        return false;
    };
    let Some(last_day) = days_in_month(year, month) else {
        return false;
    };
    let mut tail = &b[15..];
    let mut fraction_is_zero = true;
    if let Some(after_dot) = tail.strip_prefix(b".") {
        let digits = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        fraction_is_zero = after_dot[..digits].iter().all(|&d| d == b'0');
        tail = &after_dot[digits..];
    }
    // endOfDayFrag: 24:00:00 with an all-zero fraction.
    let end_of_day = hour == 24 && minute == 0 && second == 0 && fraction_is_zero;
    let time = (hour <= 23 && minute <= 59 && second <= 59) || end_of_day;
    (1..=last_day).contains(&day) && time && is_time_zone(tail)
}

/// Returns whether `text` is empty or an XSD `timezoneFrag`: `Z`, or a
/// sign and an offset from -14:00 to +14:00.
fn is_time_zone(text: &[u8]) -> bool {
    match text {
        [] | [b'Z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            let (Some(hours), Some(minutes)) = (decimal(&[*h1, *h2]), decimal(&[*m1, *m2])) else {
                return false;
            };
            (hours <= 13 && minutes <= 59) || (hours == 14 && minutes == 0)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The profile's form with a real date and time is a `versionTime`;
    /// other ISO 8601 forms, impossible dates and leap seconds are not.
    #[test]
    fn version_times() {
        for text in [
            "2026-12-09T11:00:00Z",
            "2000-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
        ] {
            assert!(is_version_time(text), "{text}");
        }
        for text in [
            "2026-12-09T11:00:00.5Z",
            "2026-12-09T11:00:00+00:00",
            "2026-12-09T11:00:00",
            "2026-12-09 11:00:00Z",
            "2026-12-09t11:00:00z",
            "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-09T24:00:00Z",
            "2026-12-09T11:60:00Z",
            "2026-12-09T23:59:60Z",
            "2016-12-31T23:59:60Z",
            "2026-12-09T11:00:0aZ",
            "+026-12-09T11:00:00Z",
        ] {
            assert!(!is_version_time(text), "{text}");
        }
    }

    /// XSD `dateTime`s with and without fraction, zone and sign are
    /// accepted; malformed ones are not.
    #[test]
    fn xsd_date_times() {
        for text in [
            "2000-01-01T00:00:00Z",
            "2000-01-01T00:00:00",
            "2000-01-01T00:00:00.123+05:30",
            "-0044-03-15T12:00:00-14:00",
            "12026-01-01T00:00:00Z",
            "2000-01-01T24:00:00.000Z",
            "0000-02-29T00:00:00Z",
        ] {
            assert!(is_xsd_date_time(text), "{text}");
        }
        for text in [
            "",
            "2000-01-01",
            "200-01-01T00:00:00Z",
            "02000-01-01T00:00:00Z",
            "2000-01-01T00:00:00.Z",
            "2000-01-01T24:00:00.1Z",
            "2000-01-01T00:00:00+14:01",
            "2000-01-01T00:00:00+0100",
            "2001-02-29T00:00:00Z",
            "2000-01-01T00:00:60Z",
        ] {
            assert!(!is_xsd_date_time(text), "{text}");
        }
    }
}
