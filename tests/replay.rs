//! Replay protection: `ReplayCache` edge cases + replay enforcement inside
//! `open_pairing_verified`. Adversarial: duplicates, stale/lower counters,
//! u64::MAX, clock skew extremes, sender namespace, bounded memory, fail-closed
//! sender cap, failed calls don't pollute, re-sealed duplicate payloads.

use guardsync::error::Error;
use guardsync::pairing::{RevocationSet, open_pairing_verified, seal_pairing};
use guardsync::replay::ReplayCache;
use guardsync::rotation::ROTATION_PERIOD_SECS;

mod common;

const NOW: i64 = common::NOW;

fn id32(b: u8) -> [u8; 32] {
    [b; 32]
}

// ---------- ReplayCache core ----------

#[test]
fn first_accepts_then_duplicate_id_rejected() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(c.check_and_record(&id32(9), &s, 1, 1000, 1000).is_ok());
    // exact replay (same id, even higher counter) rejected
    assert!(matches!(
        c.check_and_record(&id32(9), &s, 2, 1000, 1000),
        Err(Error::Replay)
    ));
    assert!(matches!(
        c.check_and_record(&id32(9), &s, 1, 1000, 1000),
        Err(Error::Replay)
    ));
}

#[test]
fn first_message_any_counter_including_zero() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(c.check_and_record(&id32(1), &s, 0, 1000, 1000).is_ok());
    // then same/lower counter rejected, higher ok
    assert!(matches!(
        c.check_and_record(&id32(2), &s, 0, 1000, 1000),
        Err(Error::Replay)
    ));
    assert!(c.check_and_record(&id32(3), &s, 1, 1000, 1000).is_ok());
}

#[test]
fn monotonic_counter_per_sender() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(c.check_and_record(&id32(1), &s, 5, 1000, 1000).is_ok());
    // equal rejected
    assert!(matches!(
        c.check_and_record(&id32(2), &s, 5, 1000, 1000),
        Err(Error::Replay)
    ));
    // lower rejected
    assert!(matches!(
        c.check_and_record(&id32(3), &s, 4, 1000, 1000),
        Err(Error::Replay)
    ));
    assert!(matches!(
        c.check_and_record(&id32(4), &s, 0, 1000, 1000),
        Err(Error::Replay)
    ));
    // higher ok
    assert!(c.check_and_record(&id32(5), &s, 6, 1000, 1000).is_ok());
    assert!(c.check_and_record(&id32(6), &s, 100, 1000, 1000).is_ok());
}

#[test]
fn counter_u64_max_rejected() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(matches!(
        c.check_and_record(&id32(1), &s, u64::MAX, 1000, 1000),
        Err(Error::Replay)
    ));
    // and a prior high counter can't be advanced to MAX
    assert!(
        c.check_and_record(&id32(2), &s, u64::MAX - 1, 1000, 1000)
            .is_ok()
    );
    assert!(matches!(
        c.check_and_record(&id32(3), &s, u64::MAX, 1000, 1000),
        Err(Error::Replay)
    ));
    // u64::MAX-1 sender state remains; nothing accepted above it except... nothing
    assert!(matches!(
        c.check_and_record(&id32(4), &s, u64::MAX - 1, 1000, 1000),
        Err(Error::Replay)
    ));
}

#[test]
fn per_sender_namespace_independent() {
    let mut c = ReplayCache::new(100, 30);
    let a = id32(1);
    let b = id32(2);
    assert!(c.check_and_record(&id32(9), &a, 1, 1000, 1000).is_ok());
    // same id different sender ok; per-sender counters independent
    assert!(c.check_and_record(&id32(9), &b, 1, 1000, 1000).is_ok());
    assert!(c.check_and_record(&id32(10), &b, 2, 1000, 1000).is_ok());
    // sender a unaffected by sender b
    assert!(c.check_and_record(&id32(11), &a, 2, 1000, 1000).is_ok());
    assert!(matches!(
        c.check_and_record(&id32(9), &a, 99, 1000, 1000),
        Err(Error::Replay)
    )); // id seen for a
}

// ---------- clock skew ----------

#[test]
fn clock_skew_enforced_both_directions() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    // created too old -> stale timestamp, distinct from replay
    assert!(matches!(
        c.check_and_record(&id32(1), &s, 1, 1000, 1031),
        Err(Error::StaleTimestamp)
    ));
    // created in future beyond skew
    assert!(matches!(
        c.check_and_record(&id32(2), &s, 1, 1031, 1000),
        Err(Error::StaleTimestamp)
    ));
    // within skew ok (both directions)
    assert!(c.check_and_record(&id32(3), &s, 1, 1000, 1030).is_ok());
}

#[test]
fn clock_skew_boundary_inclusive() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    // exactly max_skew allowed
    assert!(c.check_and_record(&id32(1), &s, 1, 1000, 1030).is_ok());
    let mut c2 = ReplayCache::new(100, 30);
    // skew+1 rejected
    assert!(matches!(
        c2.check_and_record(&id32(1), &s, 1, 1000, 1031),
        Err(Error::StaleTimestamp)
    ));
    // future exactly skew allowed (raw cache), +1 rejected
    let mut c3 = ReplayCache::new(100, 30);
    assert!(c3.check_and_record(&id32(1), &s, 1, 1030, 1000).is_ok());
    let mut c4 = ReplayCache::new(100, 30);
    assert!(matches!(
        c4.check_and_record(&id32(1), &s, 1, 1031, 1000),
        Err(Error::StaleTimestamp)
    ));
}

#[test]
fn clock_skew_zero_requires_exact_time() {
    let mut c = ReplayCache::new(100, 0);
    let s = id32(1);
    assert!(c.check_and_record(&id32(1), &s, 1, 1000, 1000).is_ok());
    let mut c2 = ReplayCache::new(100, 0);
    assert!(matches!(
        c2.check_and_record(&id32(1), &s, 1, 1000, 1001),
        Err(Error::StaleTimestamp)
    ));
    let mut c3 = ReplayCache::new(100, 0);
    assert!(matches!(
        c3.check_and_record(&id32(1), &s, 1, 1001, 1000),
        Err(Error::StaleTimestamp)
    ));
}

#[test]
fn negative_skew_clamped_to_zero() {
    let mut c = ReplayCache::new(100, -100);
    let s = id32(1);
    // max_skew clamped to 0 -> requires exact time
    assert!(c.check_and_record(&id32(1), &s, 1, 1000, 1000).is_ok());
    let mut c2 = ReplayCache::new(100, -100);
    assert!(matches!(
        c2.check_and_record(&id32(1), &s, 1, 1000, 1001),
        Err(Error::StaleTimestamp)
    ));
}

#[test]
fn clock_skew_extremes_no_overflow_no_panic() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(matches!(
        c.check_and_record(&id32(1), &s, 1, i64::MIN, 0),
        Err(Error::StaleTimestamp)
    ));
    assert!(matches!(
        c.check_and_record(&id32(2), &s, 1, i64::MAX, i64::MIN),
        Err(Error::StaleTimestamp)
    ));
    assert!(matches!(
        c.check_and_record(&id32(3), &s, 1, 0, i64::MAX),
        Err(Error::StaleTimestamp)
    ));
    // i64::MAX created == i64::MAX now: skew 0, so this is accepted without overflow/panic.
    assert!(
        c.check_and_record(&id32(4), &s, 1, i64::MAX, i64::MAX)
            .is_ok()
    );
}

#[test]
fn huge_max_skew_allows_far_created() {
    let mut c = ReplayCache::new(100, i64::MAX);
    let s = id32(1);
    // max_skew huge -> skew check passes; future created allowed at raw cache level
    assert!(c.check_and_record(&id32(1), &s, 1, i64::MAX, 0).is_ok());
}

// ---------- bounded memory + fail-closed sender cap ----------

#[test]
fn cap_zero_clamped_to_one() {
    let mut c = ReplayCache::new(0, 1_000_000);
    let s = id32(1);
    assert!(c.check_and_record(&id32(1), &s, 1, 1000, 1000).is_ok());
    // cap>=1; new id evicts old; monotonic still prevents replay of old msg
    assert!(c.check_and_record(&id32(2), &s, 2, 1000, 1000).is_ok());
    // replaying evicted exact message: same id + same counter <= highest -> Replay
    assert!(matches!(
        c.check_and_record(&id32(1), &s, 1, 1000, 1000),
        Err(Error::Replay)
    ));
}

#[test]
fn seen_set_bounded_but_monotonic_prevents_replay() {
    let mut c = ReplayCache::new(8, 1_000_000);
    let s = id32(1);
    for i in 1..=100u64 {
        assert!(
            c.check_and_record(&id32((i % 250) as u8 + 1), &s, i, 1000, 1000)
                .is_ok()
        );
    }
    // exact replay of an evicted old message: counter <= highest -> Replay
    assert!(matches!(
        c.check_and_record(&id32(1), &s, 1, 1000, 1000),
        Err(Error::Replay)
    ));
    // replay of most recent still blocked
    assert!(matches!(
        c.check_and_record(&id32(101), &s, 100, 1000, 1000),
        Err(Error::Replay)
    ));
}

#[test]
fn max_senders_fail_closed_and_clamped() {
    let mut c = ReplayCache::new(100, 1_000_000).with_max_senders(2);
    assert!(c.check_and_record(&id32(1), &id32(10), 1, 0, 0).is_ok());
    assert!(c.check_and_record(&id32(2), &id32(11), 1, 0, 0).is_ok());
    // new sender beyond cap -> Replay (fail closed; no eviction reopening)
    assert!(matches!(
        c.check_and_record(&id32(3), &id32(12), 1, 0, 0),
        Err(Error::Replay)
    ));
    // existing senders still work
    assert!(c.check_and_record(&id32(4), &id32(10), 2, 0, 0).is_ok());
    assert!(c.check_and_record(&id32(5), &id32(11), 2, 0, 0).is_ok());
    // rejected sender wasn't added
    assert!(matches!(
        c.check_and_record(&id32(6), &id32(12), 1, 0, 0),
        Err(Error::Replay)
    ));

    // with_max_senders(0) clamped to 1
    let mut c = ReplayCache::new(100, 1_000_000).with_max_senders(0);
    assert!(c.check_and_record(&id32(1), &id32(10), 1, 0, 0).is_ok());
    assert!(matches!(
        c.check_and_record(&id32(2), &id32(11), 1, 0, 0),
        Err(Error::Replay)
    ));
}

// ---------- failed calls do not pollute state ----------

#[test]
fn rejected_calls_are_not_recorded() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    // skewed call with id X rejected...
    assert!(matches!(
        c.check_and_record(&id32(7), &s, 1, 1000, 10_000),
        Err(Error::StaleTimestamp)
    ));
    // ...then same id X with valid time accepted (not recorded by failed call)
    assert!(c.check_and_record(&id32(7), &s, 1, 1000, 1000).is_ok());
    // and then duplicate now rejected
    assert!(matches!(
        c.check_and_record(&id32(7), &s, 1, 1000, 1000),
        Err(Error::Replay)
    ));
}

#[test]
fn rejected_lower_counter_does_not_lower_highest() {
    let mut c = ReplayCache::new(100, 30);
    let s = id32(1);
    assert!(c.check_and_record(&id32(1), &s, 10, 1000, 1000).is_ok());
    assert!(matches!(
        c.check_and_record(&id32(2), &s, 5, 1000, 1000),
        Err(Error::Replay)
    ));
    // highest still 10; 11 ok
    assert!(c.check_and_record(&id32(3), &s, 11, 1000, 1000).is_ok());
}

// ---------- open_pairing_verified replay ----------

struct Fixture {
    sealed: String,
    pid: [u8; 32],
    #[allow(dead_code)]
    signer: [u8; 32],
    created: i64,
}

fn fixture() -> Fixture {
    let id = common::identity();
    let created = NOW;
    let signed = common::make_signed(&id, created, 1);
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt, &pid).unwrap();
    Fixture {
        sealed,
        pid,
        signer: id.public_bytes(),
        created,
    }
}

#[test]
fn open_pairing_verified_rejects_replay() {
    let f = fixture();
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);

    // first ok
    let out = open_pairing_verified(
        &f.sealed,
        common::TEST_SEAL_KEY,
        &f.pid,
        f.created,
        &revoked,
        &mut replay,
    )
    .unwrap();
    assert_eq!(out.counter, 1);
    // exact replay of same sealed blob -> Replay
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
    // replay again -> still Replay
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
}

#[test]
fn open_pairing_verified_replay_id_is_payload_level_resealing_does_not_bypass() {
    let id = common::identity();
    let created = NOW;
    let signed = common::make_signed(&id, created, 1);
    let pid = [0x42u8; 32];
    // seal the SAME signed payload twice with different salts -> different sealed strings
    let s1 = seal_pairing(&signed, common::TEST_SEAL_KEY, &[1u8; 16], &pid).unwrap();
    let s2 = seal_pairing(&signed, common::TEST_SEAL_KEY, &[2u8; 16], &pid).unwrap();
    assert_ne!(s1, s2);

    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(
        open_pairing_verified(
            &s1,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    // re-sealed duplicate of same payload: replay id = sha512(canonical payload) -> Replay
    assert!(matches!(
        open_pairing_verified(
            &s2,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
}

#[test]
fn open_pairing_verified_distinct_messages_from_same_sender_must_be_monotonic() {
    let id = common::identity();
    let created = NOW;
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);

    // counter 5 first
    let s5 = seal_pairing(
        &common::make_signed(&id, created, 5),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    assert!(
        open_pairing_verified(
            &s5,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    // then a DIFFERENT payload from same sender with lower counter 4 -> Replay
    let s4 = seal_pairing(
        &common::make_signed(&id, created, 4),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    assert!(matches!(
        open_pairing_verified(
            &s4,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
    // equal counter different payload -> Replay
    let s5b = seal_pairing(
        &common::make_signed(&id, created, 5),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    assert!(matches!(
        open_pairing_verified(
            &s5b,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
    // higher counter ok
    let s6 = seal_pairing(
        &common::make_signed(&id, created, 6),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    assert!(
        open_pairing_verified(
            &s6,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
}

#[test]
fn open_pairing_verified_sender_namespace_independent() {
    let created = NOW;
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);

    let a = common::identity();
    let b = common::identity();
    let sa = seal_pairing(
        &common::make_signed(&a, created, 1),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    let sb = seal_pairing(
        &common::make_signed(&b, created, 1),
        common::TEST_SEAL_KEY,
        &salt,
        &pid,
    )
    .unwrap();
    assert!(
        open_pairing_verified(
            &sa,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    assert!(
        open_pairing_verified(
            &sb,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    // each sender's own replay blocked
    assert!(matches!(
        open_pairing_verified(
            &sa,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
    assert!(matches!(
        open_pairing_verified(
            &sb,
            common::TEST_SEAL_KEY,
            &pid,
            created,
            &revoked,
            &mut replay
        ),
        Err(Error::Replay)
    ));
}

#[test]
fn open_pairing_verified_clock_skew_window() {
    let f = fixture();
    let revoked = RevocationSet::default();
    // max_skew 0 -> now must equal created (and verify requires created<=now + not expired)
    let mut replay = ReplayCache::new(100, 0);
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );

    // with skew 30: open at created+30 ok on fresh cache...
    let mut replay = ReplayCache::new(100, 30);
    // but verify requires not expired; created+30 < expires. ok.
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created + 30,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    // created+31 on fresh cache -> skew too big -> Replay
    let mut replay = ReplayCache::new(100, 30);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created + 31,
            &revoked,
            &mut replay
        ),
        Err(Error::StaleTimestamp)
    ));
}

#[test]
fn open_pairing_verified_future_created_rejected_before_replay() {
    // A payload created in the future can't even pass `verify`, let alone replay checks.
    let id = common::identity();
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    // Beyond the bounded future skew: `verify` rejects with NotYetValid before replay.
    let signed = common::make_signed(
        &id,
        NOW + guardsync::pairing::PAIRING_MAX_FUTURE_SKEW_SECS + 1,
        1,
    );
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt, &pid).unwrap();
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(matches!(
        open_pairing_verified(
            &sealed,
            common::TEST_SEAL_KEY,
            &pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::NotYetValid)
    ));
}

#[test]
fn open_pairing_verified_expired_rejected() {
    let f = fixture();
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, i64::MAX);
    // opened once ok
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
    // fresh cache but time past expiry -> Expired (not replay)
    let mut replay = ReplayCache::new(100, i64::MAX);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            f.created + ROTATION_PERIOD_SECS,
            &revoked,
            &mut replay
        ),
        Err(Error::Expired)
    ));
}
