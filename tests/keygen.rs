//! Keygen: 128-char CSPRNG secrets, URL-safe alphabet, rejection sampling
//! (no modulo bias, statistical sanity), uniqueness, constants, no panic.

use guardsync::keygen::{
    self, ALPHABET, OUTPUT_BITS, SECRET_ENTROPY_BITS, SECRET_LEN, SECURITY_BITS, generate_secret,
};
use guardsync::pairing::new_pairing_secret;

#[test]
fn constants() {
    assert_eq!(SECRET_LEN, 128);
    assert_eq!(ALPHABET.len(), 64);
    assert_eq!(OUTPUT_BITS, 768);
    assert_eq!(SECURITY_BITS, 256);
    assert_eq!(SECRET_ENTROPY_BITS, 256);
    assert_eq!(keygen::entropy_bits(), 256);
    assert_eq!(keygen::output_bits(), 768);
    assert!(keygen::entropy_bits() <= keygen::output_bits());
    // alphabet is the 64-char URL-safe set, no ambiguous extras
    let mut sorted = ALPHABET.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 64, "alphabet has 64 distinct bytes");
    assert!(
        ALPHABET
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
    );
}

#[test]
fn length_alphabet_and_uniqueness() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let s = generate_secret().unwrap();
        assert_eq!(s.len(), SECRET_LEN);
        assert!(s.is_ascii(), "ASCII only");
        assert!(
            s.bytes().all(|b| ALPHABET.contains(&b)),
            "url-safe alphabet only"
        );
        assert!(seen.insert(s), "no repeats");
    }
}

#[test]
fn not_trivially_repeating_or_patterned() {
    let s = generate_secret().unwrap();
    assert_eq!(s.len(), 128);
    // no single char fills everything
    assert!(!s.bytes().all(|b| b == s.as_bytes()[0]));
    // not a repeating short block
    let half = &s[..64];
    assert_ne!(half, &s[64..]);
    // NOTE: a max-run bound is deliberately not asserted here: it is probabilistic for a
    // uniform CSPRNG output and would flake. Bias is covered by the chi-square test below.
}

#[test]
fn roughly_uniform_distribution_no_modulo_bias() {
    // rejection sampling -> each of 64 symbols ~equally likely.
    let trials = 64 * 800;
    let mut counts = [0usize; 64];
    for _ in 0..trials {
        let s = generate_secret().unwrap();
        for &b in s.as_bytes() {
            let idx = ALPHABET.iter().position(|&x| x == b).unwrap();
            counts[idx] += 1;
        }
    }
    let total: usize = counts.iter().sum();
    assert_eq!(total, trials * SECRET_LEN);
    let expected = total as f64 / 64.0;
    let mut chi2 = 0.0;
    for c in counts {
        chi2 += (c as f64 - expected).powi(2) / expected;
    }
    // chi-square with 63 dof: generous bound to avoid flakiness while still able to fail.
    assert!(chi2 < 160.0, "chi-square {chi2} too high -> bias");
    // no bucket wildly off
    for c in counts {
        let dev = (c as f64 - expected).abs() / expected;
        assert!(dev < 0.10, "bucket deviation {dev}");
    }
}

#[test]
fn no_two_secrets_equal_across_many() {
    let mut set = std::collections::HashSet::new();
    for _ in 0..1000 {
        assert!(set.insert(generate_secret().unwrap()));
    }
    assert_eq!(set.len(), 1000);
}

#[test]
fn pairing_secret_uses_keygen() {
    let s = new_pairing_secret().unwrap();
    assert_eq!(s.len(), SECRET_LEN);
    assert!(s.bytes().all(|b| ALPHABET.contains(&b)));
    assert_ne!(s, new_pairing_secret().unwrap());
}
