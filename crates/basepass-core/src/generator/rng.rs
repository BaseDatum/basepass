// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unbiased CSPRNG primitives for secret generation.
//!
//! Uses `getrandom` (OS CSPRNG on native targets, Web Crypto `getRandomValues`
//! on `wasm32`) with modulo-bias-free rejection sampling and unbiased
//! Fisher-Yates shuffling.

use crate::generator::GeneratorError;

/// Source of cryptographically secure random bytes.
pub(crate) trait RandomBytes {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), GeneratorError>;
}

/// System CSPRNG backed by `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OsRng;

impl RandomBytes for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), GeneratorError> {
        getrandom::fill(dest).map_err(|_| GeneratorError::EntropyUnavailable)
    }
}

/// Sample a uniformly distributed index in `0..bound` without modulo bias.
///
/// Uses rejection sampling over the full 32-bit unsigned range `0..2^32`.
/// Any sample `x >= limit` where `limit = 2^32 - (2^32 % bound)` is discarded
/// so every value in `0..bound` occurs with exact probability `1 / bound`.
pub(crate) fn uniform_index<R: RandomBytes>(
    bound: usize,
    rng: &mut R,
) -> Result<usize, GeneratorError> {
    if bound == 0 {
        return Err(GeneratorError::EmptyPool);
    }
    if bound == 1 {
        return Ok(0);
    }

    let bound_u32 =
        u32::try_from(bound).map_err(|_| GeneratorError::PoolTooLarge { size: bound })?;
    let bound_u64 = u64::from(bound_u32);

    // 2^32 fits cleanly in u64 without overflow.
    const SPACE: u64 = 1_u64 << 32;
    let limit = SPACE - (SPACE % bound_u64);

    let mut bytes = [0_u8; 4];
    loop {
        rng.fill_bytes(&mut bytes)?;
        let sample = u64::from(u32::from_le_bytes(bytes));
        if sample < limit {
            return Ok((sample % bound_u64) as usize);
        }
    }
}

/// Unbiased in-place Fisher-Yates (Knuth) shuffle.
pub(crate) fn shuffle<T, R: RandomBytes>(
    slice: &mut [T],
    rng: &mut R,
) -> Result<(), GeneratorError> {
    if slice.len() <= 1 {
        return Ok(());
    }
    for i in (1..slice.len()).rev() {
        let j = uniform_index(i + 1, rng)?;
        slice.swap(i, j);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SequenceRng {
        bytes: Vec<u8>,
        cursor: usize,
    }

    impl SequenceRng {
        fn from_u32s(values: &[u32]) -> Self {
            let mut bytes = Vec::with_capacity(values.len() * 4);
            for &v in values {
                bytes.extend_from_slice(&v.to_le_bytes());
            }
            Self { bytes, cursor: 0 }
        }
    }

    impl RandomBytes for SequenceRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), GeneratorError> {
            if self.cursor + dest.len() > self.bytes.len() {
                return Err(GeneratorError::EntropyUnavailable);
            }
            dest.copy_from_slice(&self.bytes[self.cursor..self.cursor + dest.len()]);
            self.cursor += dest.len();
            Ok(())
        }
    }

    #[test]
    fn rejection_sampling_discards_biased_tail() {
        // For bound = 3: 2^32 = 4_294_967_296, 2^32 % 3 = 1, so limit = 4_294_967_295 (u32::MAX).
        // Therefore u32::MAX (0xFFFF_FFFF) MUST be rejected, and the next value (5) accepted -> 5 % 3 = 2.
        let mut rng = SequenceRng::from_u32s(&[u32::MAX, 5]);
        let idx = uniform_index(3, &mut rng).expect("should accept second sample");
        assert_eq!(idx, 2);
        assert_eq!(rng.cursor, 8);
    }

    #[test]
    fn rejection_sampling_discards_full_tail_for_non_power_of_two() {
        // For bound = 10: 2^32 % 10 = 6, so limit = 2^32 - 6 = 4_294_967_290.
        // Values 4_294_967_290..=u32::MAX must all be rejected; 4_294_967_289 is accepted -> 9.
        let mut rng = SequenceRng::from_u32s(&[u32::MAX, 4_294_967_290, 4_294_967_289]);
        let idx = uniform_index(10, &mut rng).expect("should accept third sample");
        assert_eq!(idx, 9);
        assert_eq!(rng.cursor, 12);
    }

    #[test]
    fn uniform_index_handles_zero_and_one() {
        let mut rng = OsRng;
        assert_eq!(uniform_index(0, &mut rng), Err(GeneratorError::EmptyPool));
        assert_eq!(uniform_index(1, &mut rng), Ok(0));
    }

    #[test]
    fn shuffle_preserves_elements() {
        let mut items: Vec<usize> = (0..32).collect();
        let mut rng = OsRng;
        shuffle(&mut items, &mut rng).expect("shuffle succeeds");
        items.sort_unstable();
        assert_eq!(items, (0..32).collect::<Vec<_>>());
    }
}
