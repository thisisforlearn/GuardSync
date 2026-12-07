//! High-entropy key generation.
//!
//! 128-character secrets drawn **directly from the OS CSPRNG** (`getrandom`) with
//! **rejection sampling to eliminate modulo bias**. No seeded PRNG state is kept in
//! memory: each output byte comes from the operating system and the scratch buffer is
//! zeroized after use. Keys are generated at pairing time (QR scan) on-device; nothing is
//! sent in clear.
//!
//! Entropy honesty: output space is `64^128 = 2^768`, but the underlying OS CSPRNG is
//! seeded with at most 256 bits of entropy, so **min-entropy <= 256 bits, not 768**. We
//! report 256 for security; `OUTPUT_BITS`=768 is output length only. (768 still vastly
//! exceeds 128.)

use zeroize::{Zeroize, Zeroizing};

use crate::error::Result;

/// Length of generated secrets in characters. 128.
pub const SECRET_LEN: usize = 128;

/// 64-character URL-safe base64url alphabet. Machine-safe; NOT human-unambiguous.
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Output length in bits (128 * 6). NOT entropy. See module docs.
pub const OUTPUT_BITS: u32 = 768;
/// Conservative security bits: OS CSPRNG entropy behind the 128 chars => <= 256.
pub const SECURITY_BITS: u32 = 256;
/// Kept for compatibility; equals `SECURITY_BITS` (honest).
pub const SECRET_ENTROPY_BITS: u32 = SECURITY_BITS;

/// Generate a **128-character** secret.
///
/// - Bytes come directly from the OS CSPRNG (`getrandom`); no seeded PRNG state is
///   retained. No panic on OS-RNG failure: returns `Err(Error::Rng)`.
/// - **Rejection sampling**: discard bytes `>= limit` where `limit = 256 - (256 % n)`.
/// - `n = 64` (power of two) so `limit == 256`, rejection applied anyway. `n=64 <= 256` safe.
/// - The scratch buffer and the byte buffer on error are zeroized.
///
/// **Caller obligation:** the returned `String` is a plain container for a secret (kept for
/// API compatibility). Wrap it in [`Zeroizing`] or zeroize it when done;
/// [`generate_secret_zeroizing`] does that for you.
pub fn generate_secret() -> Result<String> {
    let n = ALPHABET.len(); // 64
    debug_assert!((1..=256).contains(&n));
    let limit = 256usize - (256usize % n); // 256 for n=64; limit%n==0 => no bias

    // Both buffers are zeroized on every exit path (including OS-RNG errors).
    let mut out = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
    let mut chunk = Zeroizing::new([0u8; 64]);

    while out.len() < SECRET_LEN {
        getrandom::getrandom(chunk.as_mut()).map_err(|_| crate::error::Error::Rng)?;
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

    match String::from_utf8(std::mem::take(&mut *out)) {
        Ok(secret) => Ok(secret),
        Err(e) => {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            Err(crate::error::Error::Malformed)
        }
    }
}

/// Like [`generate_secret`] but returns a self-zeroizing container.
pub fn generate_secret_zeroizing() -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(generate_secret()?))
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
