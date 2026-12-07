//! Key rotation policy: 183-day period, inclusive boundary, safe-direction
//! (future created not expired), saturating no-overflow, epoch indexing.
//! Note: rotation only *checks*; caller must rotate.

use guardsync::rotation::{ROTATION_PERIOD_SECS, is_expired, needs_rotation, rotation_epoch};

#[test]
fn period_constant_183_days() {
    assert_eq!(ROTATION_PERIOD_SECS, 60 * 60 * 24 * 183);
    assert_eq!(ROTATION_PERIOD_SECS, 15_811_200);
}

#[test]
fn needs_rotation_boundary_inclusive() {
    let created = 1_000_000i64;
    assert!(!needs_rotation(created, created)); // age 0
    assert!(!needs_rotation(created, created + ROTATION_PERIOD_SECS - 1));
    assert!(needs_rotation(created, created + ROTATION_PERIOD_SECS)); // inclusive
    assert!(needs_rotation(created, created + ROTATION_PERIOD_SECS + 1));
    assert!(needs_rotation(created, created + 10 * ROTATION_PERIOD_SECS));
}

#[test]
fn is_expired_alias_of_needs_rotation() {
    let created = 1_000_000i64;
    for now in [
        created - 5,
        created,
        created + 1,
        created + ROTATION_PERIOD_SECS - 1,
        created + ROTATION_PERIOD_SECS,
        created + ROTATION_PERIOD_SECS + 100,
    ] {
        assert_eq!(is_expired(created, now), needs_rotation(created, now));
    }
}

#[test]
fn safe_direction_future_created_not_expired() {
    assert!(!needs_rotation(1000, 500)); // created in future
    assert!(!needs_rotation(1000, 1000));
    assert!(!needs_rotation(i64::MAX, i64::MIN));
    assert!(!needs_rotation(i64::MAX, 0));
    assert!(!is_expired(i64::MAX, i64::MIN));
}

#[test]
fn saturating_no_overflow() {
    // no panic on extremes
    assert!(needs_rotation(i64::MIN, i64::MAX)); // huge age
    assert!(!needs_rotation(i64::MAX, i64::MIN));
    assert_eq!(
        rotation_epoch(i64::MIN, i64::MAX),
        i64::MAX / ROTATION_PERIOD_SECS
    );
    assert!(!needs_rotation(0, i64::MIN)); // future
}

#[test]
fn rotation_epoch_indexing() {
    let created = 1_000_000i64;
    assert_eq!(rotation_epoch(created, created), 0);
    assert_eq!(rotation_epoch(created, created - 100), 0); // future -> 0
    assert_eq!(
        rotation_epoch(created, created + ROTATION_PERIOD_SECS - 1),
        0
    );
    assert_eq!(rotation_epoch(created, created + ROTATION_PERIOD_SECS), 1);
    assert_eq!(
        rotation_epoch(created, created + ROTATION_PERIOD_SECS + 1),
        1
    );
    assert_eq!(
        rotation_epoch(created, created + 2 * ROTATION_PERIOD_SECS),
        2
    );
    assert_eq!(
        rotation_epoch(created, created + 100 * ROTATION_PERIOD_SECS),
        100
    );
}

#[test]
fn epoch_zero_before_creation() {
    assert_eq!(rotation_epoch(1000, 0), 0);
    assert_eq!(rotation_epoch(1000, 999), 0);
}

#[test]
fn consistent_with_needs_rotation() {
    let created = 5_000_000i64;
    // needs_rotation true <=> epoch >= 1
    for k in 0..5i64 {
        let now = created + k * ROTATION_PERIOD_SECS;
        assert_eq!(
            needs_rotation(created, now),
            rotation_epoch(created, now) >= 1
        );
    }
}
