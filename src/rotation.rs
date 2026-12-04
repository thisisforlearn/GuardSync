//! Key rotation **check** policy: a fixed **183-day** period approximating "6 months".
//!
//! Honesty: this module does **not** rotate keys; it only exposes predicates + epoch.
//! `ROTATION_PERIOD_SECS` = 183 days = `60*60*24*183 = 15_811_200` s. A true calendar 6-month
//! span is 181-184 days; this is a fixed approximation, **not** calendar-month-aware. Boundary
//! is **inclusive**: `age >= PERIOD` (not strictly "older than"). Expiry is safe-direction:
//! `created` in the future => not expired; `saturating`; no overflow. Caller must actually rotate.

/// Seconds in a fixed 183-day rotation period (approximation of 6 months; not calendar months).
pub const ROTATION_PERIOD_SECS: i64 = 60 * 60 * 24 * 183;

/// Returns true if `age >= PERIOD` (key created at `created_unix`, checked at `now_unix`).
/// (Wording: "at or beyond the rotation period", inclusive; not strictly "older than".)
pub fn needs_rotation(created_unix: i64, now_unix: i64) -> bool {
    now_unix.saturating_sub(created_unix) >= ROTATION_PERIOD_SECS
}

/// Returns true if a pairing/secret created at `created_unix` is at/beyond rotation expiry.
/// Alias of `needs_rotation`; pairing may add its own shorter `expires_unix`.
pub fn is_expired(created_unix: i64, now_unix: i64) -> bool {
    needs_rotation(created_unix, now_unix)
}

/// Rotation epoch index; epoch `k` covers `[created+kP, created+(k+1)P)`.
/// `age>=0`, positive divisor, no overflow; `now < created` => `0`. Consistent with `needs_rotation`.
pub fn rotation_epoch(created_unix: i64, now_unix: i64) -> i64 {
    let age = now_unix.saturating_sub(created_unix).max(0);
    age / ROTATION_PERIOD_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_after_six_months() {
        let created = 1_000_000;
        assert!(!needs_rotation(created, created + ROTATION_PERIOD_SECS - 1));
        // inclusive boundary
        assert!(needs_rotation(created, created + ROTATION_PERIOD_SECS));
        assert!(is_expired(created, created + ROTATION_PERIOD_SECS));
        assert_eq!(rotation_epoch(created, created + ROTATION_PERIOD_SECS), 1);
    }

    #[test]
    fn safe_direction_and_no_overflow() {
        assert!(!needs_rotation(1000, 500)); // created in future
        assert!(!needs_rotation(i64::MAX, i64::MIN));
        assert!(needs_rotation(i64::MIN, i64::MAX));
        assert_eq!(rotation_epoch(1000, 500), 0);
        assert_eq!(
            rotation_epoch(i64::MIN, i64::MAX),
            i64::MAX / ROTATION_PERIOD_SECS
        );
    }
}
