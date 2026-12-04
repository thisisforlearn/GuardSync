//! Safety number / fingerprint for anti-MITM verification.
//!
//! A short human-comparable number derived from both ends' long-term identity keys.
//! Sorted so order doesn't matter; SHA-512; rendered as groups of digits.
//! Rejection sampling is used when turning 32-bit words into digits (no gross modulo bias).

use sha2::{Digest, Sha512};

/// Length of the printable safety number in digits.
pub const SAFETY_DIGITS: usize = 60;
/// Group size.
pub const GROUP: usize = 5;
/// Reject 32-bit words `>= REJECT` to keep digit mapping unbiased.
const REJECT: u32 = 4_000_000_000;

/// Compute a stable safety number for a pair of 32-byte identity public keys.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };

    let mut digits = String::with_capacity(SAFETY_DIGITS + SAFETY_DIGITS / GROUP);
    let mut counter: u32 = 0;
    while digits.len() < SAFETY_DIGITS {
        let mut h = Sha512::new();
        h.update(b"guardsync-safety");
        h.update(lo);
        h.update(hi);
        h.update(counter.to_be_bytes());
        let d = h.finalize();
        for chunk in d.as_chunks::<4>().0 {
            let v = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            if v < REJECT {
                digits.push(char::from_digit(v % 10, 10).unwrap());
                if digits.len() == SAFETY_DIGITS {
                    break;
                }
            }
        }
        counter = counter.wrapping_add(1);
    }

    let mut out = String::new();
    for (idx, ch) in digits.chars().enumerate() {
        if idx % GROUP == 0 && idx != 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_symmetric() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        assert_eq!(safety_number(&a, &b), safety_number(&a, &b));
    }

    #[test]
    fn shape() {
        let s = safety_number(&[7u8; 32], &[9u8; 32]);
        let digits: usize = s.chars().filter(|c| c.is_ascii_digit()).count();
        assert_eq!(digits, SAFETY_DIGITS);
        assert!(s.contains(' '));
    }

    #[test]
    fn differs_for_different_pairs() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
    }
}
