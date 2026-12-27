//! Pure-Rust UTC RFC 3339 timestamp formatting and calendar period bounds
//! from Unix epoch milliseconds.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use localshield_core::AuditError;
use serde::{Deserialize, Serialize};

const MS_PER_DAY: u64 = 86_400_000;

/// Formats a Unix epoch timestamp in milliseconds (UTC) as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
///
/// Uses Howard Hinnant's `civil_from_days` algorithm with integer arithmetic only.
pub fn format_utc_ms(timestamp_utc_ms: u64) -> String {
    let total_secs = timestamp_utc_ms / 1_000;
    let millis = timestamp_utc_ms % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Calendar month in UTC (`YYYY-MM`) used as the reporting window for monthly
/// compliance evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompliancePeriod {
    /// Four-digit UTC year (`1970..=9999`).
    pub year: u16,
    /// Calendar month (`1..=12`).
    pub month: u8,
}

impl CompliancePeriod {
    /// Constructs a validated UTC calendar month (`1970..=9999`, `1..=12`).
    pub fn new(year: u16, month: u8) -> Result<Self, AuditError> {
        if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(AuditError::Serialization {
                reason: Cow::Borrowed(
                    "invalid compliance period (expected year 1970..=9999 and month 1..=12)",
                ),
            });
        }
        Ok(Self { year, month })
    }

    /// Validates a deserialized or constructed period.
    pub fn validate(self) -> Result<Self, AuditError> {
        Self::new(self.year, self.month)
    }

    /// Number of calendar days in this month (accounting for Gregorian leap years).
    pub const fn days_in_month(self) -> u8 {
        match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if is_leap_year(self.year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Inclusive UTC start of this month (`YYYY-MM-01T00:00:00.000Z`) in epoch milliseconds.
    pub fn start_utc_ms(self) -> Result<u64, AuditError> {
        self.validate()?;
        let days = days_from_civil(i64::from(self.year), u32::from(self.month), 1);
        let non_neg = u64::try_from(days).map_err(|_| AuditError::Serialization {
            reason: Cow::Borrowed("compliance period precedes Unix epoch"),
        })?;
        non_neg
            .checked_mul(MS_PER_DAY)
            .ok_or(AuditError::Serialization {
                reason: Cow::Borrowed("compliance period start timestamp overflow"),
            })
    }

    /// Exclusive UTC end of this month (start of the next month) in epoch milliseconds.
    pub fn next_month_start_utc_ms(self) -> Result<u64, AuditError> {
        let start = self.start_utc_ms()?;
        let month_ms = u64::from(self.days_in_month())
            .checked_mul(MS_PER_DAY)
            .ok_or(AuditError::Serialization {
                reason: Cow::Borrowed("compliance period duration overflow"),
            })?;
        start
            .checked_add(month_ms)
            .ok_or(AuditError::Serialization {
                reason: Cow::Borrowed("compliance period end timestamp overflow"),
            })
    }

    /// Inclusive UTC end of this month (`YYYY-MM-DDT23:59:59.999Z`) in epoch milliseconds.
    pub fn end_utc_ms(self) -> Result<u64, AuditError> {
        let next = self.next_month_start_utc_ms()?;
        next.checked_sub(1).ok_or(AuditError::Serialization {
            reason: Cow::Borrowed("compliance period end timestamp underflow"),
        })
    }

    /// Returns `true` if `timestamp_utc_ms` falls within `[start_utc_ms, end_utc_ms]`.
    pub fn contains_utc_ms(self, timestamp_utc_ms: u64) -> Result<bool, AuditError> {
        let start = self.start_utc_ms()?;
        let end = self.end_utc_ms()?;
        Ok(timestamp_utc_ms >= start && timestamp_utc_ms <= end)
    }

    /// Canonical `YYYY-MM` label.
    pub fn label(self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }
}

impl fmt::Display for CompliancePeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}", self.year, self.month)
    }
}

impl FromStr for CompliancePeriod {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() != 7 || bytes[4] != b'-' {
            return Err(AuditError::Serialization {
                reason: Cow::Borrowed("invalid compliance period format (expected YYYY-MM)"),
            });
        }
        if !bytes[..4].iter().all(u8::is_ascii_digit) || !bytes[5..].iter().all(u8::is_ascii_digit)
        {
            return Err(AuditError::Serialization {
                reason: Cow::Borrowed("invalid compliance period format (expected YYYY-MM)"),
            });
        }
        let year: u16 = trimmed[..4]
            .parse()
            .map_err(|_| AuditError::Serialization {
                reason: Cow::Borrowed("invalid compliance period year"),
            })?;
        let month: u8 = trimmed[5..]
            .parse()
            .map_err(|_| AuditError::Serialization {
                reason: Cow::Borrowed("invalid compliance period month"),
            })?;
        Self::new(year, month)
    }
}

const fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Howard Hinnant's `days_from_civil` (inverse of `civil_from_days`), returning
/// days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = u64::from(month);
    let d = u64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_instants_and_leap_days() {
        assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc_ms(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(format_utc_ms(1_709_251_199_999), "2024-02-29T23:59:59.999Z");
        assert_eq!(format_utc_ms(1_797_901_832_045), "2026-12-22T01:10:32.045Z");
    }

    #[test]
    fn compliance_period_bounds_handle_leap_and_non_leap_months() {
        let feb_leap: CompliancePeriod = "2024-02".parse().unwrap();
        assert_eq!(feb_leap.days_in_month(), 29);
        assert_eq!(
            format_utc_ms(feb_leap.start_utc_ms().unwrap()),
            "2024-02-01T00:00:00.000Z"
        );
        assert_eq!(
            format_utc_ms(feb_leap.end_utc_ms().unwrap()),
            "2024-02-29T23:59:59.999Z"
        );
        assert_eq!(
            format_utc_ms(feb_leap.next_month_start_utc_ms().unwrap()),
            "2024-03-01T00:00:00.000Z"
        );

        let feb_common = CompliancePeriod::new(2026, 2).unwrap();
        assert_eq!(feb_common.days_in_month(), 28);
        assert_eq!(
            format_utc_ms(feb_common.end_utc_ms().unwrap()),
            "2026-02-28T23:59:59.999Z"
        );

        let dec = CompliancePeriod::new(2026, 12).unwrap();
        assert_eq!(
            format_utc_ms(dec.start_utc_ms().unwrap()),
            "2026-12-01T00:00:00.000Z"
        );
        assert_eq!(
            format_utc_ms(dec.end_utc_ms().unwrap()),
            "2026-12-31T23:59:59.999Z"
        );
        assert!(dec.contains_utc_ms(dec.start_utc_ms().unwrap()).unwrap());
        assert!(dec.contains_utc_ms(dec.end_utc_ms().unwrap()).unwrap());
        assert!(
            !dec.contains_utc_ms(dec.start_utc_ms().unwrap() - 1)
                .unwrap()
        );
        assert!(
            !dec.contains_utc_ms(dec.next_month_start_utc_ms().unwrap())
                .unwrap()
        );
    }

    #[test]
    fn compliance_period_rejects_invalid_inputs() {
        for bad in [
            "",
            "2026",
            "2026-00",
            "2026-13",
            "1969-12",
            "2026/12",
            "2026-1",
            "2026-12-01",
            "abcd-12",
        ] {
            assert!(bad.parse::<CompliancePeriod>().is_err(), "accepted: {bad}");
        }
    }
}
