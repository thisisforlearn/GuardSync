//! Transport layer (public API): fallback chain ordering, high-privacy,
//! no-overflow backoff, reconnect policy, serde. (Transport itself implements
//! no crypto/TLS; these assert the published reliability/ordering contract.)

use guardsync::transport::{Reconnect, Transport, backoff_ms, fallback_chain};

#[test]
fn fallback_chain_order_and_contents() {
    let c = fallback_chain(false);
    assert_eq!(
        c,
        vec![
            Transport::DirectQuic,
            Transport::DirectTcp,
            Transport::Lan,
            Transport::Ipv6,
            Transport::Ipv4,
            Transport::SelfHostedRelay,
            Transport::ManualAddress,
            Transport::CommunityDiscovery,
            Transport::CommunityRelay,
        ]
    );
    assert!(c.len() >= 8);
    // preferred direct first
    assert_eq!(c[0], Transport::DirectQuic);
    assert_eq!(c[1], Transport::DirectTcp);
    // self-hosted before community
    let pos = |t: Transport| c.iter().position(|x| *x == t).unwrap();
    assert!(pos(Transport::SelfHostedRelay) < pos(Transport::CommunityRelay));
    assert!(pos(Transport::SelfHostedRelay) < pos(Transport::CommunityDiscovery));
    // manual (no third party) before community
    assert!(pos(Transport::ManualAddress) < pos(Transport::CommunityRelay));
    assert!(pos(Transport::ManualAddress) < pos(Transport::CommunityDiscovery));
    // community discovery listed (when not high privacy)
    assert!(c.contains(&Transport::CommunityDiscovery));
}

#[test]
fn high_privacy_drops_community_only() {
    let hp = fallback_chain(true);
    assert!(!hp.contains(&Transport::CommunityRelay));
    assert!(!hp.contains(&Transport::CommunityDiscovery));
    // everything else retained
    assert!(hp.contains(&Transport::DirectQuic));
    assert!(hp.contains(&Transport::DirectTcp));
    assert!(hp.contains(&Transport::Lan));
    assert!(hp.contains(&Transport::Ipv6));
    assert!(hp.contains(&Transport::Ipv4));
    assert!(hp.contains(&Transport::SelfHostedRelay));
    assert!(hp.contains(&Transport::ManualAddress));
    assert!(!hp.contains(&Transport::SelfHostedDiscovery)); // discovery is configured separately
    assert_eq!(hp.len(), fallback_chain(false).len() - 2);
}

#[test]
fn transport_enum_traits_and_serde() {
    let t = Transport::DirectQuic;
    let copy = t; // Copy
    assert_eq!(t, copy);
    assert_eq!(format!("{t:?}"), "DirectQuic"); // Debug
    // serde roundtrip
    let json = serde_json::to_string(&t).unwrap();
    let back: Transport = serde_json::from_str(&json).unwrap();
    assert_eq!(t, back);
    // all variants serde roundtrip
    for v in [
        Transport::DirectQuic,
        Transport::DirectTcp,
        Transport::Lan,
        Transport::Ipv6,
        Transport::Ipv4,
        Transport::SelfHostedRelay,
        Transport::SelfHostedDiscovery,
        Transport::ManualAddress,
        Transport::CommunityRelay,
        Transport::CommunityDiscovery,
    ] {
        let j = serde_json::to_string(&v).unwrap();
        assert_eq!(serde_json::from_str::<Transport>(&j).unwrap(), v);
    }
}

// ---------- backoff ----------

#[test]
fn backoff_exponential_capped() {
    assert_eq!(backoff_ms(0, 250, 30_000), 250);
    assert_eq!(backoff_ms(1, 250, 30_000), 500);
    assert_eq!(backoff_ms(2, 250, 30_000), 1000);
    assert_eq!(backoff_ms(3, 250, 30_000), 2000);
    assert!(backoff_ms(0, 250, 30_000) < backoff_ms(3, 250, 30_000));
    // cap
    assert_eq!(backoff_ms(100, 250, 30_000), 30_000);
    assert_eq!(backoff_ms(100, 250, 1000), 1000);
    // monotonic non-decreasing up to cap
    let mut prev = 0;
    for attempt in 0..64u32 {
        let v = backoff_ms(attempt, 250, 30_000);
        assert!(v >= prev);
        prev = v;
    }
}

#[test]
fn backoff_no_overflow_no_panic() {
    // shift clamped to 63; saturating_mul; min(cap)
    assert_eq!(backoff_ms(u32::MAX, 1, u64::MAX), 1u64 << 63);
    assert_eq!(backoff_ms(100, 1, u64::MAX), 1u64 << 63);
    assert_eq!(backoff_ms(100, u64::MAX, u64::MAX), u64::MAX);
    assert_eq!(backoff_ms(u32::MAX, u64::MAX, u64::MAX), u64::MAX);
    assert_eq!(backoff_ms(u32::MAX, u64::MAX, 1000), 1000); // cap wins
    // base 0
    assert_eq!(backoff_ms(10, 0, 30_000), 0);
    // cap 0
    assert_eq!(backoff_ms(10, 250, 0), 0);
    // shift exactly 63 vs 64
    assert_eq!(backoff_ms(63, 1, u64::MAX), 1u64 << 63);
    assert_eq!(backoff_ms(64, 1, u64::MAX), 1u64 << 63); // clamped
    // huge attempt no panic
    let _ = backoff_ms(u32::MAX, u64::MAX, u64::MAX);
}

#[test]
fn reconnect_policy() {
    let r = Reconnect {
        max_attempts: 3,
        base_ms: 100,
        cap_ms: 1000,
    };
    assert!(r.should_retry(0));
    assert!(r.should_retry(2));
    assert!(!r.should_retry(3));
    assert!(!r.should_retry(100));
    assert_eq!(r.next_delay_ms(0), 100);
    assert_eq!(r.next_delay_ms(1), 200);
    assert_eq!(r.next_delay_ms(100), 1000); // capped
    // max_attempts = 0 -> never retry
    let r0 = Reconnect {
        max_attempts: 0,
        base_ms: 100,
        cap_ms: 1000,
    };
    assert!(!r0.should_retry(0));
    // u32::MAX forever
    let rmax = Reconnect {
        max_attempts: u32::MAX,
        base_ms: 100,
        cap_ms: 1000,
    };
    assert!(rmax.should_retry(u32::MAX - 1));
}

#[test]
fn reconnect_default() {
    let r = Reconnect::default();
    assert_eq!(r.max_attempts, u32::MAX);
    assert_eq!(r.base_ms, 250);
    assert_eq!(r.cap_ms, 30_000);
    assert!(r.should_retry(1_000_000));
    assert_eq!(r.next_delay_ms(0), 250);
    assert_eq!(r.next_delay_ms(u32::MAX), 30_000);
}
