//! Block entropy map (idea: archaeologist `--entropy`; improved by adding a
//! chi-square uniformity test, which entropy alone cannot provide).
//!
//! Shannon entropy  H = -sum_i p_i log2 p_i  (bits/byte, 0..8) says HOW
//! random a block looks, but deflate/JPEG data and AES output both score
//! H ~ 7.9-8.0 on 4 KiB blocks. Pearson's chi-square against a uniform byte
//! distribution separates them: chi2 = sum_i (O_i - E)^2 / E with E = n/256,
//! 255 degrees of freedom. Ciphertext follows chi2(255) (mean 255, sd 22.6);
//! compressor output has small structural biases that push chi2 far above.
//! We convert chi2 to a z-score with the Wilson-Hilferty cube-root
//! approximation  z = ((chi2/k)^(1/3) - (1 - 2/(9k))) / sqrt(2/(9k)).
use crate::disk::Disk;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Class {
    Zero,
    Low,        // H < 3: sparse, padding, simple bitmaps
    Structured, // 3 <= H < 6: text, code, tables, executables
    Dense,      // 6 <= H < 7.5: mixed / weakly compressed
    Compressed, // H >= 7.5 and NOT uniform by chi-square
    Random,     // H >= 7.5 and uniform by chi-square: encrypted, or random
}
impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Zero => "zero",
            Class::Low => "low",
            Class::Structured => "structured",
            Class::Dense => "dense",
            Class::Compressed => "compressed",
            Class::Random => "random-like",
        }
    }
}

pub struct Stat {
    pub h: f64,
    pub chi2: f64,
    pub z: f64,
    pub class: Class,
}

/// z threshold: one-sided p = 0.001 for a true chi2(255) sample.
pub const Z_RANDOM: f64 = 3.09;

pub fn stat(b: &[u8]) -> Stat {
    let n = b.len() as f64;
    let mut c = [0u64; 256];
    for &x in b {
        c[x as usize] += 1;
    }
    if b.is_empty() || c[0] as usize == b.len() {
        return Stat { h: 0.0, chi2: 0.0, z: 0.0, class: Class::Zero };
    }
    let mut h = 0.0;
    let e = n / 256.0;
    let mut chi2 = 0.0;
    for &k in &c {
        if k > 0 {
            let p = k as f64 / n;
            h -= p * p.log2();
        }
        let d = k as f64 - e;
        chi2 += d * d / e;
    }
    let k = 255.0f64;
    let z = ((chi2 / k).cbrt() - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();
    let class = if h < 3.0 {
        Class::Low
    } else if h < 6.0 {
        Class::Structured
    } else if h < 7.5 {
        Class::Dense
    } else if z < Z_RANDOM {
        Class::Random
    } else {
        Class::Compressed
    };
    Stat { h, chi2, z, class }
}

pub fn map(d: &Disk, block: usize, mut each: impl FnMut(u64, &Stat)) {
    let mut off = 0u64;
    let mut buf = vec![0u8; block];
    while off < d.size {
        let n = d.read_at(off, &mut buf);
        if n == 0 {
            break;
        }
        each(off, &stat(&buf[..n]));
        off += n as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // xorshift64*: deterministic stand-in for ciphertext in unit tests
    fn rnd(n: usize, mut s: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                s ^= s >> 12;
                s ^= s << 25;
                s ^= s >> 27;
                (s.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8
            })
            .collect()
    }
    #[test]
    fn extremes() {
        assert_eq!(stat(&[0u8; 4096]).class, Class::Zero);
        let all: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        let s = stat(&all);
        assert!((s.h - 8.0).abs() < 1e-9); // perfectly flat histogram: H = 8 exactly
        assert!(s.chi2.abs() < 1e-9); // and chi2 = 0 (too uniform: z very negative)
        assert_eq!(s.class, Class::Random);
    }
    #[test]
    fn random_blocks_are_random_like_at_expected_rate() {
        let mut rnd_like = 0;
        for i in 0..1000 {
            if stat(&rnd(4096, 0x9E3779B97F4A7C15 ^ i)).class == Class::Random {
                rnd_like += 1;
            }
        }
        // one-sided p = 0.001 => ~1 in 1000 true-random blocks is flagged "compressed"
        assert!(rnd_like >= 990, "{rnd_like}");
    }
    #[test]
    fn text_is_structured() {
        let t = b"The quick brown fox jumps over the lazy dog. 0123456789\n".repeat(80);
        assert_eq!(stat(&t[..4096]).class, Class::Structured);
    }
}
