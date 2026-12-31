// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `bitcoin2050-swiftsync` beside `hintsfile`, the other crate that reads and writes the files of
//! BIP456: the same bytes (`tests/`), and the time each takes (`cargo run --release`). And the sum of
//! a list, beside the same one written by hand with `sha2`.

use std::io;

use bitcoin2050_swiftsync::{
    Aggregate, HintsfileError, HintsfileIndex, HintsfileWriter, ListHasher, UnspentIndices,
};
use hintsfile::{BuilderError, EliasFano, Hintsfile, HintsfileBuilder, ReadError};
use sha2::{Digest as _, Sha256};

/// Bytes of a sum, and of the numbers it is added up by.
const SUM_SIZE_BYTES: usize = 32;
const LIMB_SIZE_BYTES: usize = size_of::<u64>();
const LIMB_COUNT: usize = SUM_SIZE_BYTES / LIMB_SIZE_BYTES;

/// The sum of a list, with this crate.
#[must_use]
pub fn sum_with_ours<Line: AsRef<[u8]>>(hasher: &ListHasher, lines: &[Line]) -> Aggregate {
    hasher.sum_of(lines)
}

/// The same sum, as one writes it with `sha2`: `after_secret` has received the secret.
#[must_use]
pub fn sum_by_hand<Line: AsRef<[u8]>>(
    after_secret: &Sha256,
    lines: &[Line],
) -> [u8; SUM_SIZE_BYTES] {
    let mut limbs = [0_u64; LIMB_COUNT];
    for line in lines {
        let digest = after_secret.clone().chain_update(line).finalize();
        let (addends, _) = digest.as_chunks::<LIMB_SIZE_BYTES>();
        let mut carry = false;
        for (limb, addend) in limbs.iter_mut().zip(addends) {
            let (partial, first_carry) = limb.overflowing_add(u64::from_le_bytes(*addend));
            let (total, second_carry) = partial.overflowing_add(u64::from(carry));
            *limb = total;
            carry = first_carry || second_carry;
        }
    }
    let mut sum = [0; SUM_SIZE_BYTES];
    let (places, _) = sum.as_chunks_mut::<LIMB_SIZE_BYTES>();
    for (place, limb) in places.iter_mut().zip(limbs) {
        *place = limb.to_le_bytes();
    }
    sum
}

/// The indices of `block_count` blocks of up to 6,000 outputs, of which one in about twenty-five is
/// still unspent; the same on every run.
#[must_use]
pub fn drawn_lists(block_count: u32) -> Vec<Vec<u32>> {
    let mut state = 0x2050_u64;
    let mut below = |bound: u64| {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound
    };
    (0..block_count)
        .map(|_| {
            let output_count = below(6_000);
            let is_unspent = |_: &u64| below(25) == 0;
            let unspent = (0..output_count).filter(is_unspent);
            unspent
                .filter_map(|index| u32::try_from(index).ok())
                .collect()
        })
        .collect()
}

/// Writes a hints file with this crate.
///
/// # Errors
///
/// None for lists that increase.
pub fn write_with_ours(lists: &[UnspentIndices]) -> Result<Vec<u8>, HintsfileError> {
    let mut writer = HintsfileWriter::new(u32::try_from(lists.len()).unwrap_or(u32::MAX));
    for list in lists {
        writer.add_block(list)?;
    }
    writer.finish()
}

/// Writes a hints file with `hintsfile`.
///
/// # Errors
///
/// None in memory.
pub fn write_with_theirs(lists: &[Vec<u32>]) -> Result<Vec<u8>, BuilderError> {
    let mut file = Vec::new();
    let target_height = u32::try_from(lists.len()).unwrap_or(u32::MAX);
    let mut builder = HintsfileBuilder::new(&mut file).initialize(target_height)?;
    for list in lists {
        builder.append(EliasFano::compress(list))?;
    }
    builder.finish()?;
    Ok(file)
}

/// Reads a hints file with this crate, and shows the list of each block to `take`.
///
/// # Errors
///
/// The file is refused.
pub fn read_with_ours(file: &[u8], mut take: impl FnMut(&[u32])) -> Result<(), HintsfileError> {
    let index = HintsfileIndex::of_file(file)?;
    for height in 1..=index.target_height() {
        take(index.unspent_indices(file, height)?.as_slice());
    }
    Ok(())
}

/// Reads a hints file with `hintsfile`, and shows the list of each block to `take`.
///
/// # Errors
///
/// The file is refused.
pub fn read_with_theirs(mut file: &[u8], mut take: impl FnMut(&[u32])) -> Result<(), ReadError> {
    let hintsfile = Hintsfile::from_reader(&mut file)?;
    for height in 1..=hintsfile.stop_height() {
        let list = hintsfile
            .indices_at_height(height)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        take(&list);
    }
    Ok(())
}
