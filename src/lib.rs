//! A gate at the way out.
//!
//! The company's data lies in its own database encrypted, and only this program holds the key. An app that needs a
//! value in the open asks here, and the company's own rules decide. What leaves is counted by the gate from what it
//! decrypts itself: nothing the app says about a request can make the answer looser.

pub mod crypto;
pub mod gate;
pub mod journal;
pub mod locked;
pub mod pass;
pub mod rules;
pub mod server;
pub mod state;
pub mod text;

/// Seconds since 1970. All of the gate's clocks are this.
pub type Time = i64;
pub const HOUR: Time = 3600;
pub const DAY: Time = 24 * HOUR;

/// "2027-01-31 09:30:00", in UTC
pub fn when(t: Time) -> String {
    let (days, s) = (t.div_euclid(DAY) + 719_468, t.rem_euclid(DAY));
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates_read_right() {
        assert_eq!(super::when(0), "1970-01-01 00:00:00");
        assert_eq!(super::when(951_782_399), "2000-02-28 23:59:59");
        assert_eq!(super::when(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(super::when(1_798_761_600), "2027-01-01 00:00:00");
    }
}
