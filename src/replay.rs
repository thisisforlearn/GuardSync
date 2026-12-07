//! Replay protection.
//!
//! Tracks (sender, counter, id) and rejects replays, duplicates and stale/future timestamps
//! (the latter as [`crate::error::Error::StaleTimestamp`], distinct from a replay).
//! Bounded memory; rejects non-monotonic counters per sender; no integer overflow/panic.
//! `counter == u64::MAX` is rejected (no valid next); first message accepts any counter incl. 0.

use std::collections::{HashMap, HashSet, VecDeque};

/// Key for `seen`: (sender, id). `id`/`sender` are fixed 32 bytes.
type SeenKey = ([u8; 32], [u8; 32]);

/// Replay cache.
pub struct ReplayCache {
    /// per-sender highest accepted counter (no sentinel; absent => first message)
    highest: HashMap<[u8; 32], u64>,
    /// seen (sender, id), bounded
    seen: HashSet<SeenKey>,
    order: VecDeque<SeenKey>,
    /// max number of remembered ids
    cap: usize,
    /// max number of distinct senders remembered (fail-closed, no memory DoS, no replay reopen)
    max_senders: usize,
    /// max allowed clock skew (seconds) for `created` timestamps
    max_skew_secs: i64,
}

impl ReplayCache {
    /// New cache; `cap` bounded ids; `max_skew_secs` allowed clock skew (clamped >= 0).
    pub fn new(cap: usize, max_skew_secs: i64) -> Self {
        ReplayCache {
            highest: HashMap::new(),
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
            max_senders: cap.max(1).max(1024),
            max_skew_secs: max_skew_secs.max(0),
        }
    }

    /// Set max distinct senders (fail-closed at cap).
    pub fn with_max_senders(mut self, max_senders: usize) -> Self {
        self.max_senders = max_senders.max(1);
        self
    }

    /// Highest accepted counter for `sender`, if any (e.g. to persist a high-water mark).
    pub fn highest_counter(&self, sender: &[u8; 32]) -> Option<u64> {
        self.highest.get(sender).copied()
    }

    /// Restore a per-sender high-water mark from persisted state **without** accepting a
    /// message. A later message must have a strictly greater counter. `highest == u64::MAX`
    /// is rejected (reserved). Idempotent when the mark is already at/above `highest`.
    ///
    /// `now_unix` is accepted for API stability but is **not used**: a bare counter mark
    /// carries no timestamp, so freshness/rollback cannot be checked here. Callers MUST
    /// integrity-protect the persisted state they load (the desktop layer stores it next to
    /// the local identity and authenticates courier replay state).
    pub fn seed_high_water(
        &mut self,
        sender: &[u8; 32],
        highest: u64,
        _now_unix: i64,
    ) -> crate::error::Result<()> {
        if highest == u64::MAX {
            return Err(crate::error::Error::Malformed);
        }
        match self.highest.get(sender) {
            Some(&current) if current >= highest => Ok(()),
            Some(&current) => {
                debug_assert!(highest > current);
                // Raising a mark is safe (rejects more); never lower it.
                self.highest.insert(*sender, highest);
                Ok(())
            }
            None => {
                if self.highest.len() >= self.max_senders {
                    return Err(crate::error::Error::Replay);
                }
                self.highest.insert(*sender, highest);
                Ok(())
            }
        }
    }

    /// Check + record. Returns `Err(Replay)` for replays/duplicates/non-monotonic counters and
    /// `Err(StaleTimestamp)` when the timestamp is outside the allowed skew window.
    ///
    /// `id` = unique message id; `sender` = sender key; `counter` = per-sender monotonic counter;
    /// `created_unix` = sender timestamp; `now_unix` = local time.
    pub fn check_and_record(
        &mut self,
        id: &[u8; 32],
        sender: &[u8; 32],
        counter: u64,
        created_unix: i64,
        now_unix: i64,
    ) -> crate::error::Result<()> {
        // reserve u64::MAX so no sender can be permanently locked; can't advance past it anyway.
        if counter == u64::MAX {
            return Err(crate::error::Error::Replay);
        }

        // clock skew WITHOUT integer overflow (i128 widening; sender-controlled created_unix)
        let delta = (now_unix as i128) - (created_unix as i128);
        let skew = delta.unsigned_abs();
        if skew > self.max_skew_secs as u128 {
            // Distinct from a replay: the timestamp is stale/ahead, not a duplicate.
            return Err(crate::error::Error::StaleTimestamp);
        }

        // duplicate (sender, id)
        let seen_key: SeenKey = (*sender, *id);
        if self.seen.contains(&seen_key) {
            return Err(crate::error::Error::Replay);
        }

        // per-sender monotonic; FIRST message accepts any counter incl 0
        if let Some(&h) = self.highest.get(sender)
            && counter <= h
        {
            return Err(crate::error::Error::Replay);
        }

        // bound distinct senders; fail-closed (do NOT evict `highest`, which would reopen replay)
        if !self.highest.contains_key(sender) && self.highest.len() >= self.max_senders {
            return Err(crate::error::Error::Replay);
        }

        // record
        self.highest.insert(*sender, counter);
        self.seen.insert(seen_key);
        self.order.push_back(seen_key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    fn id(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn accepts_first_rejects_replay() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        assert!(c.check_and_record(&id(9), &sender, 1, 1000, 1000).is_ok());
        assert!(matches!(
            c.check_and_record(&id(9), &sender, 2, 1000, 1000),
            Err(Error::Replay)
        ));
    }

    #[test]
    fn first_message_counter_zero_accepted() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        assert!(c.check_and_record(&id(1), &sender, 0, 1000, 1000).is_ok());
        assert!(matches!(
            c.check_and_record(&id(2), &sender, 0, 1000, 1000),
            Err(Error::Replay)
        ));
    }

    #[test]
    fn rejects_stale_counter() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        assert!(c.check_and_record(&id(1), &sender, 5, 1000, 1000).is_ok());
        assert!(matches!(
            c.check_and_record(&id(2), &sender, 5, 1000, 1000),
            Err(Error::Replay)
        ));
        assert!(matches!(
            c.check_and_record(&id(3), &sender, 4, 1000, 1000),
            Err(Error::Replay)
        ));
        assert!(c.check_and_record(&id(4), &sender, 6, 1000, 1000).is_ok());
    }

    #[test]
    fn rejects_u64_max() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        assert!(matches!(
            c.check_and_record(&id(1), &sender, u64::MAX, 1000, 1000),
            Err(Error::Replay)
        ));
    }

    #[test]
    fn rejects_clock_skew_no_overflow() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        assert!(matches!(
            c.check_and_record(&id(1), &sender, 1, 0, 10_000),
            Err(Error::StaleTimestamp)
        ));
        // extreme created must not panic nor bypass
        assert!(matches!(
            c.check_and_record(&id(2), &sender, 1, i64::MIN, 0),
            Err(Error::StaleTimestamp)
        ));
        assert!(matches!(
            c.check_and_record(&id(3), &sender, 1, i64::MAX, i64::MIN),
            Err(Error::StaleTimestamp)
        ));
    }

    #[test]
    fn seed_high_water_rejects_lower_and_is_idempotent() {
        let mut c = ReplayCache::new(100, 30);
        let sender = id(1);
        c.seed_high_water(&sender, 5, 0).unwrap();
        c.seed_high_water(&sender, 5, 0).unwrap();
        // a message at/below the seeded mark is a replay
        assert!(matches!(
            c.check_and_record(&id(2), &sender, 5, 0, 0),
            Err(Error::Replay)
        ));
        // a higher mark is accepted; a lower one can never lower it
        c.seed_high_water(&sender, 7, 0).unwrap();
        assert_eq!(c.highest_counter(&sender), Some(7));
        assert!(matches!(
            c.check_and_record(&id(3), &sender, 6, 0, 0),
            Err(Error::Replay)
        ));
        assert!(c.check_and_record(&id(4), &sender, 8, 0, 0).is_ok());
        // u64::MAX is reserved
        assert!(c.seed_high_water(&id(9), u64::MAX, 0).is_err());
    }

    #[test]
    fn bounded_memory_and_senders() {
        let mut c = ReplayCache::new(8, 1_000_000);
        let sender = id(1);
        for i in 1..=100u64 {
            assert!(
                c.check_and_record(&id((i % 250) as u8 + 1), &sender, i, 1000, 1000)
                    .is_ok()
            );
        }
        assert!(c.seen.len() <= 8);
        assert!(c.highest.len() <= 1);
    }

    #[test]
    fn per_sender_id_namespace() {
        let mut c = ReplayCache::new(100, 30);
        let a = id(1);
        let b = id(2);
        assert!(c.check_and_record(&id(9), &a, 1, 1000, 1000).is_ok());
        // same id, different sender is OK (per-sender namespace); monotonic per sender independent
        assert!(c.check_and_record(&id(9), &b, 1, 1000, 1000).is_ok());
    }

    #[test]
    fn max_senders_fail_closed() {
        let mut c = ReplayCache::new(100, 1_000_000).with_max_senders(2);
        assert!(c.check_and_record(&id(1), &id(10), 1, 0, 0).is_ok());
        assert!(c.check_and_record(&id(2), &id(11), 1, 0, 0).is_ok());
        assert!(matches!(
            c.check_and_record(&id(3), &id(12), 1, 0, 0),
            Err(Error::Replay)
        ));
        // existing sender still works
        assert!(c.check_and_record(&id(4), &id(10), 2, 0, 0).is_ok());
    }
}
