// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The two sums of BIP457: the hashes of the coins spent, and the hashes of the outputs that the
//! hints say were spent. After the last block they are equal, or something was wrong.
//!
//! A hash is read as a number of 256 bits, little-endian, and the sum keeps its lowest 256 bits.
//! It is a sum and not an exclusive or: with the latter, a coin that never existed and is spent
//! twice would cancel out.

use crate::coin_hash::{CoinDigest, DIGEST_SIZE_BYTES};

/// Bytes of one limb of a sum, and how many limbs it has.
const LIMB_SIZE_BYTES: usize = 8;
const LIMB_COUNT: usize = DIGEST_SIZE_BYTES / LIMB_SIZE_BYTES;

/// A sum of hashes, modulo 2^256.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aggregate {
    /// Least significant limb first.
    limbs: [u64; LIMB_COUNT],
}

impl Aggregate {
    /// The sum of nothing.
    pub const ZERO: Aggregate = Aggregate {
        limbs: [0; LIMB_COUNT],
    };

    /// Adds the hash of a coin.
    pub fn add(&mut self, digest: &CoinDigest) {
        self.limbs = sum_of(self.limbs, limbs_of(digest));
    }

    /// The sum of both.
    #[must_use]
    pub fn combined_with(self, other: Aggregate) -> Aggregate {
        Aggregate {
            limbs: sum_of(self.limbs, other.limbs),
        }
    }

    /// What is left without `other`, which was added before.
    #[must_use]
    pub fn without(self, other: Aggregate) -> Aggregate {
        Aggregate {
            limbs: sum_of(self.limbs, negation_of(other.limbs)),
        }
    }

    /// Whether the sum is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        *self == Aggregate::ZERO
    }

    /// The sum in 32 bytes, the least significant first: to send it to another machine that has the same secret, or to
    /// keep it. It says nothing of what was added to whoever does not have the secret.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; DIGEST_SIZE_BYTES] {
        let mut bytes = [0; DIGEST_SIZE_BYTES];
        let (chunks, _) = bytes.as_chunks_mut::<LIMB_SIZE_BYTES>();
        for (chunk, limb) in chunks.iter_mut().zip(self.limbs) {
            *chunk = limb.to_le_bytes();
        }
        bytes
    }

    /// The sum that [`Aggregate::to_bytes`] gave.
    #[must_use]
    pub fn from_bytes(bytes: [u8; DIGEST_SIZE_BYTES]) -> Aggregate {
        Aggregate {
            limbs: limbs_of(&CoinDigest(bytes)),
        }
    }
}

/// The two sums, of a block or of many.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aggregates {
    /// Every coin that an input spends.
    pub inputs: Aggregate,
    /// Every output that the hints say was spent.
    pub outputs: Aggregate,
}

impl Aggregates {
    /// Both sums, before any block.
    pub const ZERO: Aggregates = Aggregates {
        inputs: Aggregate::ZERO,
        outputs: Aggregate::ZERO,
    };

    /// Adds a coin that an input spends.
    pub fn add_input(&mut self, digest: &CoinDigest) {
        self.inputs.add(digest);
    }

    /// Adds an output that the hints say was spent.
    pub fn add_output(&mut self, digest: &CoinDigest) {
        self.outputs.add(digest);
    }

    /// The sums of two parts of the chain together, in any order.
    #[must_use]
    pub fn combined_with(self, other: Aggregates) -> Aggregates {
        Aggregates {
            inputs: self.inputs.combined_with(other.inputs),
            outputs: self.outputs.combined_with(other.outputs),
        }
    }

    /// What is left without `other`, which was added before.
    #[must_use]
    pub fn without(self, other: Aggregates) -> Aggregates {
        Aggregates {
            inputs: self.inputs.without(other.inputs),
            outputs: self.outputs.without(other.outputs),
        }
    }

    /// Whether the two sums are equal, as they must be after the last block.
    #[must_use]
    pub fn are_equal(&self) -> bool {
        self.inputs == self.outputs
    }
}

fn limbs_of(digest: &CoinDigest) -> [u64; LIMB_COUNT] {
    let mut limbs = [0_u64; LIMB_COUNT];
    let (chunks, _) = digest.0.as_chunks::<LIMB_SIZE_BYTES>();
    for (limb, chunk) in limbs.iter_mut().zip(chunks) {
        *limb = u64::from_le_bytes(*chunk);
    }
    limbs
}

/// `left + right` modulo 2^256.
fn sum_of(left: [u64; LIMB_COUNT], right: [u64; LIMB_COUNT]) -> [u64; LIMB_COUNT] {
    let mut sum = [0_u64; LIMB_COUNT];
    let mut has_carry = false;
    for ((sum_limb, left_limb), right_limb) in sum.iter_mut().zip(left).zip(right) {
        let (partial, first_overflow) = left_limb.overflowing_add(right_limb);
        let (with_carry, second_overflow) = partial.overflowing_add(u64::from(has_carry));
        *sum_limb = with_carry;
        has_carry = first_overflow || second_overflow;
    }
    sum
}

/// `-value` modulo 2^256: every bit inverted, plus one.
fn negation_of(value: [u64; LIMB_COUNT]) -> [u64; LIMB_COUNT] {
    let inverted = value.map(|limb| !limb);
    let mut one = [0_u64; LIMB_COUNT];
    if let Some(lowest_limb) = one.first_mut() {
        *lowest_limb = 1;
    }
    sum_of(inverted, one)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_utxo_store::{Coin, OutPoint};

    use super::*;
    use crate::coin_hash::{CoinHasher, SALT_SIZE_BYTES, Salt};

    fn digest(txid_byte: u8) -> CoinDigest {
        let outpoint = OutPoint {
            txid: [txid_byte; 32],
            output_index: 0,
        };
        let coin = Coin {
            height: 10,
            is_coinbase: false,
            amount_sats: 5_000,
            script_pubkey: vec![0x51].into(),
        };
        let hasher = CoinHasher::new(&Salt::from_bytes([7; SALT_SIZE_BYTES]));
        hasher.digest_of(&outpoint, &coin).unwrap()
    }

    fn sum(digests: &[CoinDigest]) -> Aggregate {
        let mut aggregate = Aggregate::ZERO;
        for digest in digests {
            aggregate.add(digest);
        }
        aggregate
    }

    #[test]
    fn passing_a_coin_created_then_spent_leaves_equal_sums() {
        let mut aggregates = Aggregates::ZERO;

        aggregates.add_output(&digest(1));
        assert!(!aggregates.are_equal());
        aggregates.add_input(&digest(1));

        assert!(aggregates.are_equal());
        assert!(!aggregates.inputs.is_zero());
    }

    #[test]
    fn breaking_a_coin_spent_twice_never_balances() {
        let mut aggregates = Aggregates::ZERO;

        aggregates.add_output(&digest(1));
        aggregates.add_input(&digest(1));
        aggregates.add_input(&digest(1));

        assert!(!aggregates.are_equal());
    }

    /// With an exclusive or, the two spends would cancel out.
    #[test]
    fn breaking_a_coin_never_created_and_spent_twice_is_not_zero() {
        let mut aggregates = Aggregates::ZERO;

        aggregates.add_input(&digest(2));
        aggregates.add_input(&digest(2));

        assert!(!aggregates.are_equal());
        assert!(!aggregates.inputs.is_zero());
    }

    #[test]
    fn neutral_the_order_of_the_coins_does_not_matter() {
        let mut digests: Vec<CoinDigest> = (0..5).map(digest).collect();
        let forward = sum(&digests);
        digests.reverse();
        let backward = sum(&digests);
        digests.swap(1, 3);

        assert_eq!(forward, backward);
        assert_eq!(forward, sum(&digests));
    }

    #[test]
    fn inverse_without_undoes_combined_with() {
        let first = Aggregates {
            inputs: sum(&[digest(3)]),
            outputs: sum(&[digest(4), digest(5)]),
        };
        let second = Aggregates {
            inputs: sum(&[digest(6)]),
            outputs: sum(&[digest(7)]),
        };

        let combined = first.combined_with(second);

        assert_ne!(combined, first);
        assert_eq!(combined.without(second), first);
        assert_eq!(combined.without(first), second);
    }

    /// All ones plus one is zero modulo 2^256.
    #[test]
    fn derived_the_carry_crosses_every_limb() {
        let mut one = [0_u8; DIGEST_SIZE_BYTES];
        one[0] = 1;

        let total = sum(&[CoinDigest([0xff; DIGEST_SIZE_BYTES]), CoinDigest(one)]);

        assert!(total.is_zero());
    }

    /// Taking the outputs out of the inputs leaves zero, exactly when the sums are equal.
    #[test]
    fn derived_the_difference_is_zero_when_the_sums_are_equal() {
        let outputs = sum(&[digest(1), digest(2)]);

        assert!(outputs.without(sum(&[digest(2), digest(1)])).is_zero());
        assert!(!outputs.without(sum(&[digest(1)])).is_zero());
    }
}
