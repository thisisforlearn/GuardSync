//! Layered transport fallbacks + reliability.
//!
//! **Honesty (not overclaiming stock Syncthing):** Syncthing does TLS + device-ID pinning +
//! NAT traversal + relays + LAN discovery; **discovery** (learn addresses: LAN + global) and
//! **relay** (carry traffic when direct fails) are *orthogonal layers*, not sequential data
//! transports. GuardSync adds **ordering**, self-hosted options, offline QR pairing, reconnect
//! backoff, offline queue, duplicate suppression, integrity re-check, safe resume, and AES-256
//! of **our added payloads**. This module does **not** implement encryption/TLS/pinning itself.
//!
//! Community servers (discovery + relays) are a fallback; **no secret is sent to them**; community
//! discovery sends **device ID + address** (TLS to server, not end-to-end); community relays see
//! **device IDs + connection metadata**, not payloads; `high_privacy` removes community from this
//! chain (caller must also disable stock Syncthing community); self-hosted/disable removes leakage.

/// Transport options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Transport {
    /// Direct QUIC (preferred).
    DirectQuic,
    /// Direct TCP.
    DirectTcp,
    /// Local-network discovery / LAN.
    Lan,
    /// IPv6.
    Ipv6,
    /// IPv4.
    Ipv4,
    /// User self-hosted relay.
    SelfHostedRelay,
    /// User self-hosted discovery.
    SelfHostedDiscovery,
    /// Manual address entry (no server; most private; works offline if address known).
    ManualAddress,
    /// Community relay (fallback).
    CommunityRelay,
    /// Community discovery (fallback; device ID + address to community server).
    CommunityDiscovery,
}

/// Ordered **data-transport** fallback chain. `high_privacy` removes community servers.
/// `ManualAddress` (no third party) comes **before** community. Discovery is a separate concern
/// (see `SelfHostedDiscovery` + `CommunityDiscovery`, configured on the Syncthing side).
pub fn fallback_chain(high_privacy: bool) -> Vec<Transport> {
    let mut chain = vec![
        Transport::DirectQuic,
        Transport::DirectTcp,
        Transport::Lan,
        Transport::Ipv6,
        Transport::Ipv4,
        Transport::SelfHostedRelay,
        Transport::ManualAddress,
    ];
    if !high_privacy {
        chain.push(Transport::CommunityDiscovery);
        chain.push(Transport::CommunityRelay);
    }
    chain
}

/// Exponential backoff (reliability). Capped. `attempt` 0-based. No panic, no overflow.
///
/// `shift = attempt.min(63)`; `1u64 << shift` safe; `saturating_mul`; `.min(cap_ms)`.
pub fn backoff_ms(attempt: u32, base_ms: u64, cap_ms: u64) -> u64 {
    let shift = attempt.min(63);
    let v = base_ms.saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX));
    v.min(cap_ms)
}

/// Reconnect policy.
#[derive(Debug, Clone, Copy)]
pub struct Reconnect {
    /// Max attempts before giving up. `u32::MAX` means effectively unlimited, but it is
    /// still a finite bound: [`Reconnect::should_retry`] returns false once `attempt`
    /// reaches `u32::MAX`.
    pub max_attempts: u32,
    /// Base backoff ms.
    pub base_ms: u64,
    /// Cap backoff ms.
    pub cap_ms: u64,
}

impl Reconnect {
    /// Whether `attempt` (0-based completed attempts) may be retried.
    pub fn should_retry(&self, attempt: u32) -> bool {
        attempt < self.max_attempts
    }

    /// Backoff before `attempt` (0-based).
    pub fn next_delay_ms(&self, attempt: u32) -> u64 {
        backoff_ms(attempt, self.base_ms, self.cap_ms)
    }
}

impl Default for Reconnect {
    fn default() -> Self {
        Reconnect {
            max_attempts: u32::MAX,
            base_ms: 250,
            cap_ms: 30_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_privacy_drops_community() {
        let c = fallback_chain(true);
        assert!(!c.contains(&Transport::CommunityRelay));
        assert!(!c.contains(&Transport::CommunityDiscovery));
        assert!(c.contains(&Transport::SelfHostedRelay));
        assert!(c.contains(&Transport::ManualAddress));
    }

    #[test]
    fn fallback_includes_everything() {
        let c = fallback_chain(false);
        assert!(c.contains(&Transport::DirectQuic));
        assert!(c.contains(&Transport::CommunityRelay));
        assert!(c.contains(&Transport::ManualAddress));
        assert!(c.len() >= 8);
    }

    #[test]
    fn manual_before_community() {
        let c = fallback_chain(false);
        let m = c
            .iter()
            .position(|t| *t == Transport::ManualAddress)
            .unwrap();
        let comm = c
            .iter()
            .position(|t| *t == Transport::CommunityRelay)
            .unwrap();
        assert!(m < comm);
    }

    #[test]
    fn backoff_grows_capped_no_overflow() {
        assert!(backoff_ms(0, 250, 30_000) < backoff_ms(3, 250, 30_000));
        assert_eq!(backoff_ms(100, 250, 30_000), 30_000);
        // no overflow / no shift panic; shift clamped to 63; saturating_mul; min(cap)
        assert_eq!(backoff_ms(u32::MAX, 1, u64::MAX), 1u64 << 63);
        assert!(backoff_ms(100, u64::MAX, u64::MAX) == u64::MAX);
        assert_eq!(backoff_ms(100, 1, u64::MAX), 1u64 << 63);
    }

    #[test]
    fn reconnect_policy() {
        let r = Reconnect {
            max_attempts: 3,
            base_ms: 100,
            cap_ms: 1000,
        };
        assert!(r.should_retry(0) && r.should_retry(2) && !r.should_retry(3));
        assert_eq!(r.next_delay_ms(0), 100);
    }
}
