//! The clock with the date that computers have, that Linux reads as it starts. It cannot be set.

use std::time::{SystemTime, UNIX_EPOCH};

pub const CHOOSE: u16 = 0x70;
pub const DATA: u16 = 0x71;

/// What it has in a place, at that time.
fn read(at: u8, now: u64) -> u8 {
    let (year, month, day) = date(now / 86400);
    // The digits by themselves: Linux does not believe that they can be in another way.
    let digits = |n: u64| ((n / 10) << 4) | (n % 10);
    (match at {
        0 => digits(now % 60),
        2 => digits(now / 60 % 60),
        4 => digits(now / 3600 % 24),
        // The first day of all was a Thursday, and it counts from Sunday, that is 1.
        6 => (now / 86400 + 4) % 7 + 1,
        7 => digits(day),
        8 => digits(month),
        9 => digits(year % 100),
        // It goes at the usual speed, and is not changing.
        0xa => 0x26,
        // With 24 hours.
        0xb => 2,
        // It has battery.
        0xd => 0x80,
        0x32 => digits(year / 100),
        _ => 0,
    }) as u8
}

pub fn now(at: u8) -> u8 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    read(at, now.map_or(0, |n| n.as_secs()))
}

/// The year, the month and the day that is so many after the first of 1970.
fn date(mut days: u64) -> (u64, u64, u64) {
    let leap = |y: u64| y.is_multiple_of(4) && !y.is_multiple_of(100) || y.is_multiple_of(400);
    let mut year = 1970;
    while days >= 365 + u64::from(leap(year)) {
        days -= 365 + u64::from(leap(year));
        year += 1;
    }
    let mut month = 1;
    loop {
        let long = match month {
            2 => 28 + u64::from(leap(year)),
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if days < long {
            return (year, month, days + 1);
        }
        days -= long;
        month += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(date(0), (1970, 1, 1));
        assert_eq!(date(11016), (2000, 2, 29));
        assert_eq!(date(20452), (2025, 12, 30));
        // 2025-12-30 14:05:07, that was a Tuesday.
        let all: Vec<u8> = [0, 2, 4, 6, 7, 8, 9, 0x32]
            .iter()
            .map(|at| read(*at, 1_767_103_507))
            .collect();
        assert_eq!(all, [7, 5, 0x14, 3, 0x30, 0x12, 0x25, 0x20]);
    }
}
