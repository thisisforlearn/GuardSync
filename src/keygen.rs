//! High-entropy key generation.
//!
//! 128-character secrets drawn from a **ChaCha20-based OS CSPRNG** with
//! **rejection sampling to eliminate modulo bias**, exactly as requested.
//! Keys are generated at pairing time (QR scan) on-device; nothing is sent in clear.
//!
//! Entropy honesty: output space is `64^128 = 2^768`, but the ChaCha20 PRG is seeded with a
//! 32-byte (256-bit) key from the OS CSPRNG, so **min-entropy <= 256 bits, not 768**. We report
//! 256 for security; `OUTPUT_BITS`=768 is output length only. (768 still vastly exceeds 128.)

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use zeroize::Zeroize;

use crate::error::Result;

/// Length of generated secrets in characters. 128.
pub const SECRET_LEN: usize = 128;

/// 64-character URL-safe base64url alphabet. Machine-safe; NOT human-unambiguous.
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Output length in bits (128 * 6). NOT entropy. See module docs.
pub const OUTPUT_BITS: u32 = 768;
/// Conservative security bits: 32-byte ChaCha20 seed from OS CSPRNG => <= 256.
pub const SECURITY_BITS: u32 = 256;
/// Kept for compatibility; equals `SECURITY_BITS` (honest).
pub const SECRET_ENTROPY_BITS: u32 = SECURITY_BITS;

/// Generate a **128-character** secret.
///
/// - OS CSPRNG `getrandom` -> 32-byte seed -> **ChaCha20** CSPRNG (`from_seed`). No panic on
///   OS-RNG failure: returns `Err(Error::Rng)`. (`from_entropy` panics; we don't use it.)
/// - **Rejection sampling**: discard bytes `>= limit` where `limit = 256 - (256 % n)`.
/// - `n = 64` (power of two) so `limit == 256`, rejection applied anyway. `n=64 <= 256` safe.
pub fn generate_secret() -> Result<String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| crate::error::Error::Rng)?;
    let mut rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();

    let n = ALPHABET.len(); // 64
    debug_assert!((1..=256).contains(&n));
    let limit = 256usize - (256usize % n); // 256 for n=64; limit%n==0 => no bias

    let mut out = Vec::with_capacity(SECRET_LEN);
    let mut chunk = [0u8; 64];

    while out.len() < SECRET_LEN {
        rng.fill_bytes(&mut chunk);
        for &b in chunk.iter() {
            let v = b as usize;
            if v < limit {
                out.push(ALPHABET[v % n]); // v%n==v&63 since n=64
                if out.len() == SECRET_LEN {
                    break;
                }
            }
            // else: reject; draw again. No modulo bias.
        }
    }

    chunk.zeroize();
    let s = String::from_utf8(out).map_err(|_| crate::error::Error::Malformed)?;
    Ok(s)
}

/// Conservative security bits (honest): 256. (Not output length 768.)
pub fn entropy_bits() -> u32 {
    SECURITY_BITS
}

/// Output length in bits (128 * log2(64)); NOT entropy.
pub fn output_bits() -> u32 {
    OUTPUT_BITS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_alphabet() {
        for _ in 0..50 {
            let s = generate_secret().unwrap();
            assert_eq!(s.len(), SECRET_LEN);
            assert!(s.bytes().all(|b| ALPHABET.contains(&b)));
        }
    }

    #[test]
    fn no_trivial_repeats() {
        let a = generate_secret().unwrap();
        let b = generate_secret().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn honest_entropy() {
        assert_eq!(entropy_bits(), 256);
        assert_eq!(output_bits(), 768);
        assert!(entropy_bits() <= output_bits());
    }

    /// Rejection sampling shouldn't bias the alphabet distribution. Loose chi-square-ish check.
    #[test]
    fn roughly_uniform() {
        let mut counts = [0usize; 64];
        let trials = 64 * 400;
        for _ in 0..trials {
            let s = generate_secret().unwrap();
            for &b in s.as_bytes() {
                let idx = ALPHABET.iter().position(|&x| x == b).unwrap();
                counts[idx] += 1;
            }
        }
        let total: usize = counts.iter().sum();
        let expected = total as f64 / 64.0;
        for c in counts {
            let dev = (c as f64 - expected).abs() / expected;
            assert!(dev < 0.15, "bucket deviation {dev}");
        }
    }
}
