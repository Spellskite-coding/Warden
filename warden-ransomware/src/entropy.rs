/// Shannon entropy of a byte slice, in bits per byte (0.0 .. 8.0).
///
/// Encrypted or compressed data looks close to uniformly random, so it sits
/// near 7.9-8.0. Plain text sits around 3.5-5.5, most structured binary
/// formats (office docs, images, video) somewhere in between depending on
/// their own internal compression.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }

    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Size of the sub-blocks examined by `random_block_fraction`.
pub const SUB_BLOCK: usize = 256;

/// A 256-byte block of uniformly random bytes holds ~162 distinct byte
/// values on average (standard deviation ~5); English/French text holds
/// 30-60, typical structured data well under 120. 140 is ~4 standard
/// deviations below random, so ciphertext essentially always passes and
/// ordinary content essentially never does.
pub const RANDOM_BLOCK_MIN_DISTINCT: usize = 140;

/// Fraction (0.0 ..= 1.0) of the 256-byte sub-blocks of `data` that look
/// like random bytes (see `RANDOM_BLOCK_MIN_DISTINCT`). Catches what a
/// whole-chunk entropy figure averages away: intermittent encryption
/// (BlackCat/Play-style "encrypt every other block") leaves each sampled
/// chunk half plaintext, half ciphertext, and its overall entropy lands
/// below the threshold - a measured, complete bypass (200 files out of 200
/// destroyed undetected) before this check existed. Trailing bytes that
/// don't fill a whole sub-block are ignored.
pub fn random_block_fraction(data: &[u8]) -> f64 {
    let blocks = data.len() / SUB_BLOCK;
    if blocks == 0 {
        return 0.0;
    }
    let mut random = 0usize;
    let (whole_blocks, _remainder) = data.as_chunks::<SUB_BLOCK>();
    for block in whole_blocks {
        let mut seen = [false; 256];
        let mut distinct = 0usize;
        for &b in block {
            if !seen[b as usize] {
                seen[b as usize] = true;
                distinct += 1;
            }
        }
        if distinct >= RANDOM_BLOCK_MIN_DISTINCT {
            random += 1;
        }
    }
    random as f64 / blocks as f64
}

/// Share of random-looking sub-blocks above which a rewrite counts as
/// encrypted even though no sampled chunk crossed the entropy threshold.
pub const RANDOM_BLOCK_FRACTION_THRESHOLD: f64 = 0.25;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeros_have_zero_entropy() {
        let data = vec![0u8; 4096];
        assert_eq!(shannon_entropy(&data), 0.0);
    }

    #[test]
    fn uniform_random_bytes_are_near_max_entropy() {
        let mut state: u64 = 0x243F6A8885A308D3;
        let mut data = vec![0u8; 65536];
        for b in data.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        let e = shannon_entropy(&data);
        assert!(e > 7.9, "expected near-max entropy, got {e}");
    }

    fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xFF) as u8
            })
            .collect()
    }

    #[test]
    fn intermittent_encryption_is_visible_to_the_block_check_but_not_to_entropy() {
        let text = "quarterly report, plain text, nothing unusual here. ".repeat(400).into_bytes();
        let mut data = text[..16384].to_vec();
        let noise = pseudo_random(16384, 0x9E3779B97F4A7C15);
        let mut off = 1024;
        while off + 1024 <= data.len() {
            data[off..off + 1024].copy_from_slice(&noise[off..off + 1024]);
            off += 2048;
        }
        let sample = &data[0..2730];
        assert!(shannon_entropy(sample) < 7.5, "this is exactly the case whole-chunk entropy misses");
        assert!(random_block_fraction(sample) >= RANDOM_BLOCK_FRACTION_THRESHOLD);
    }

    #[test]
    fn plain_text_has_no_random_blocks() {
        let text = "Bonjour, ceci est un document ordinaire avec des accents: é à ç ù. ".repeat(100);
        assert_eq!(random_block_fraction(text.as_bytes()), 0.0);
    }

    #[test]
    fn random_data_is_all_random_blocks() {
        assert!(random_block_fraction(&pseudo_random(8192, 42)) > 0.95);
    }

    #[test]
    fn ascii_text_has_moderate_entropy() {
        let data = "the quick brown fox jumps over the lazy dog ".repeat(200);
        let e = shannon_entropy(data.as_bytes());
        assert!(e > 3.0 && e < 4.5, "expected moderate entropy, got {e}");
    }
}
