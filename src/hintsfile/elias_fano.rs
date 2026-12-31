// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The indices of one block, in Elias-Fano: how many there are (N), the highest one (M), the low
//! bits of each, then the high bits as the gaps between them, in unary.
//!
//! Every list has one form only: what BIP456 says a writer does (`CompactSize` in its shortest
//! form, the last index equal to M, unused bits zero) is checked when reading.

use bitcoin2050_primitives::{ByteReader, write_compact_size};

use super::MAX_HINTED_INDEX;
use super::bits::{BitReader, BitWriter};
use super::error::{HintsfileError, IndicesError};

/// The whole form of an empty list.
const EMPTY_LIST_BYTE: u8 = 0x00;

/// The outputs of a block that are still unspent at the height of the hints, by their position
/// among the outputs of the block that can be spent: strictly increasing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnspentIndices(Vec<u32>);

impl UnspentIndices {
    /// The list `indices`.
    ///
    /// # Errors
    ///
    /// [`IndicesError::NotIncreasing`] or [`IndicesError::IndexAboveLimit`].
    pub fn new(indices: Vec<u32>) -> Result<UnspentIndices, IndicesError> {
        for pair in indices.windows(2) {
            if let [previous, index] = *pair {
                check_increasing(previous, index)?;
            }
        }
        if let Some(max_index) = indices.last() {
            check_max_index(*max_index)?;
        }
        Ok(UnspentIndices(indices))
    }

    /// The indices, increasing.
    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        &self.0
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether every output of the block was spent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The highest index.
    #[must_use]
    pub fn last(&self) -> Option<u32> {
        self.0.last().copied()
    }

    /// Whether the output at `position` is still unspent.
    #[must_use]
    pub fn contains(&self, position: usize) -> bool {
        u32::try_from(position).is_ok_and(|index| self.0.binary_search(&index).is_ok())
    }
}

fn check_increasing(previous: u32, index: u32) -> Result<(), IndicesError> {
    if index <= previous {
        return Err(IndicesError::NotIncreasing { previous, index });
    }
    Ok(())
}

fn check_max_index(max_index: u32) -> Result<(), IndicesError> {
    if max_index > MAX_HINTED_INDEX {
        return Err(IndicesError::IndexAboveLimit { max_index });
    }
    Ok(())
}

/// How many bits of each index are written apart: `⌊log2((M + 1) / N)⌋`, for N at least one and at
/// most M + 1. The floor of a logarithm is that of the whole part of its number.
fn low_bit_count(max_index: u32, index_count: u32) -> u32 {
    let position_count = u64::from(max_index) + 1;
    let positions_per_index = position_count / u64::from(index_count.max(1));
    positions_per_index.max(1).ilog2()
}

/// Appends the form of `indices` to `file`.
pub(super) fn write_indices(indices: &UnspentIndices, file: &mut Vec<u8>) {
    let Some(max_index) = indices.last() else {
        file.push(EMPTY_LIST_BYTE);
        return;
    };
    // At most `MAX_HINTED_INDEX` plus one: the indices increase.
    let index_count = u32::try_from(indices.len()).unwrap_or(u32::MAX);
    let low_bits = low_bit_count(max_index, index_count);
    let mut low_part = BitWriter::default();
    let mut high_part = BitWriter::default();
    let mut previous_high = 0;
    for index in indices.as_slice() {
        low_part.push_bits(*index, low_bits);
        let high = index >> low_bits;
        high_part.push_zeros(high - previous_high);
        high_part.push_bits(1, 1);
        previous_high = high;
    }
    write_compact_size(file, u64::from(index_count));
    write_compact_size(file, u64::from(max_index));
    file.extend_from_slice(&low_part.into_bytes());
    file.extend_from_slice(&high_part.into_bytes());
}

/// Reads one list.
pub(super) fn read_indices(reader: &mut ByteReader<'_>) -> Result<UnspentIndices, HintsfileError> {
    let position_bytes = reader.consumed_bytes();
    let refused = |error| HintsfileError::Indices {
        position_bytes,
        error,
    };
    let index_count = as_32_bits(reader.read_compact_size()?).map_err(refused)?;
    if index_count == 0 {
        return Ok(UnspentIndices::default());
    }
    let max_index = as_32_bits(reader.read_compact_size()?).map_err(refused)?;
    let shape = ListShape::new(index_count, max_index).map_err(refused)?;
    let low_part = reader.read_bytes(shape.low_bit_total().div_ceil(8))?;
    let high_part = reader.read_bytes(shape.high_bit_total().div_ceil(8))?;
    shape.decode(low_part, high_part).map_err(refused)
}

fn as_32_bits(value: u64) -> Result<u32, IndicesError> {
    u32::try_from(value).map_err(|_| IndicesError::ValueAbove32Bits { value })
}

/// What N and M say of the two strings of bits after them.
struct ListShape {
    index_count: u32,
    max_index: u32,
    low_bits: u32,
}

impl ListShape {
    /// Once accepted, neither string is longer than 28 KB: M is an output of a block, and N is at
    /// most M + 1.
    fn new(index_count: u32, max_index: u32) -> Result<ListShape, IndicesError> {
        check_max_index(max_index)?;
        if index_count > max_index + 1 {
            return Err(IndicesError::MoreIndicesThanPositions {
                index_count,
                max_index,
            });
        }
        Ok(ListShape {
            index_count,
            max_index,
            low_bits: low_bit_count(max_index, index_count),
        })
    }

    fn low_bit_total(&self) -> usize {
        self.index_count as usize * self.low_bits as usize
    }

    fn high_bit_total(&self) -> usize {
        self.index_count as usize + (self.max_index >> self.low_bits) as usize
    }

    fn decode(&self, low_part: &[u8], high_part: &[u8]) -> Result<UnspentIndices, IndicesError> {
        let mut low_reader = BitReader::new(low_part);
        let mut high_reader = BitReader::new(high_part);
        let high_end = self.high_bit_total();
        let mut indices: Vec<u32> = Vec::with_capacity(self.index_count as usize);
        let mut high = 0;
        for _ in 0..self.index_count {
            let gap = high_reader
                .skip_past_next_one(high_end)
                .ok_or(IndicesError::HighBitsExhausted)?;
            high += gap;
            // Below twice `MAX_HINTED_INDEX`, whatever the bits: `high` counts bits of a string no
            // longer than N plus M shifted right by `low_bits`.
            let index = (high << self.low_bits) | low_reader.read_bits(self.low_bits);
            if let Some(previous) = indices.last() {
                check_increasing(*previous, index)?;
            }
            indices.push(index);
        }
        let decoded = indices.last().copied().unwrap_or(0);
        if decoded != self.max_index {
            return Err(IndicesError::LastIndexMismatch {
                announced: self.max_index,
                decoded,
            });
        }
        if !low_reader.is_rest_zero() || !high_reader.is_rest_zero() {
            return Err(IndicesError::UnusedBitsSet);
        }
        Ok(UnspentIndices(indices))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::constants::{
        MAX_BLOCK_WEIGHT_UNITS, MIN_OUTPUT_SIZE_BYTES, WITNESS_SCALE_FACTOR,
    };
    use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};

    use super::*;

    /// The worked example of BIP456: the list 3, 7, 12.
    const WORKED_EXAMPLE: [u8; 4] = [0x03, 0x0c, 0x0f, 0x25];

    /// The vectors of BIP456 (`bip-0456/test_vectors/elias_fano.json`): three lists and their
    /// bytes.
    fn vectors_of_the_bip() -> Vec<(Vec<u32>, &'static [u8])> {
        vec![
            (
                (13..=40).step_by(3).collect(),
                &[0x0a, 0x28, 0xb1, 0xb1, 0x01, 0x68, 0xb5, 0x0a],
            ),
            (
                (5..=117).step_by(7).collect(),
                &[
                    0x11, 0x75, 0xb1, 0xb1, 0xb1, 0xb1, 0x01, 0x52, 0x92, 0x92, 0x94, 0xa4, 0x24,
                ],
            ),
            (
                (17..=164).step_by(3).collect(),
                &[
                    0x32, 0xa4, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x01, 0x00, 0x29, 0xa5, 0x94,
                    0x52, 0x4a, 0x29, 0xa5, 0x94, 0x52, 0x4a, 0x29, 0xa5, 0x94, 0x52, 0x4a, 0x09,
                ],
            ),
            (vec![3, 7, 12], &WORKED_EXAMPLE),
        ]
    }

    fn written(indices: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_indices(&UnspentIndices::new(indices.to_vec()).unwrap(), &mut bytes);
        bytes
    }

    fn read(bytes: &[u8]) -> Result<UnspentIndices, HintsfileError> {
        read_indices(&mut ByteReader::new(bytes))
    }

    fn refusal(error: IndicesError) -> Result<UnspentIndices, HintsfileError> {
        Err(HintsfileError::Indices {
            position_bytes: 0,
            error,
        })
    }

    #[test]
    fn passing_every_vector_of_the_bip_is_written_byte_for_byte() {
        for (indices, expected) in vectors_of_the_bip() {
            assert_eq!(written(&indices), expected, "{indices:?}");
        }
        assert_eq!(low_bit_count(12, 3), 2);
    }

    #[test]
    fn inverse_every_vector_of_the_bip_reads_back_to_its_indices() {
        for (indices, bytes) in vectors_of_the_bip() {
            assert_eq!(read(bytes).unwrap().as_slice(), indices);
        }
    }

    /// Lists of every density, up to the last output a block can have.
    #[test]
    fn inverse_lists_of_every_density_read_back() {
        for step in [1, 2, 3, 5, 64, 999, 50_000] {
            for last in [0, 1, 20, 252, 253, 65_535, 65_536, MAX_HINTED_INDEX] {
                let indices: Vec<u32> = (0..=last).rev().step_by(step).collect();
                let indices: Vec<u32> = indices.into_iter().rev().collect();
                let bytes = written(&indices);
                let mut reader = ByteReader::new(&bytes);
                assert_eq!(read_indices(&mut reader).unwrap().as_slice(), indices);
                assert_eq!(reader.unread_byte_count(), 0, "step {step} to {last}");
            }
        }
    }

    #[test]
    fn neutral_an_empty_list_is_one_byte_and_holds_no_index() {
        assert_eq!(written(&[]), [EMPTY_LIST_BYTE]);
        assert_eq!(read(&[EMPTY_LIST_BYTE]), Ok(UnspentIndices::default()));
    }

    /// Two writers that count one position apart would write two files: here, 8 positions for one
    /// index, 16 for four, then one position less.
    #[test]
    fn derived_the_position_zero_counts_in_the_low_bits() {
        assert_eq!(low_bit_count(7, 1), 3);
        assert_eq!(low_bit_count(6, 1), 2);
        assert_eq!(low_bit_count(15, 4), 2);
        assert_eq!(low_bit_count(14, 4), 1);
    }

    #[test]
    fn neutral_a_list_of_every_position_has_no_low_bits() {
        let every_position: Vec<u32> = (0..=20).collect();

        assert_eq!(low_bit_count(20, 21), 0);
        assert_eq!(
            read(&written(&every_position)).unwrap().as_slice(),
            every_position
        );
    }

    #[test]
    fn breaking_indices_out_of_order_or_too_high_are_refused_before_writing() {
        assert_eq!(
            UnspentIndices::new(vec![1, 4, 4]),
            Err(IndicesError::NotIncreasing {
                previous: 4,
                index: 4
            })
        );
        assert_eq!(
            UnspentIndices::new(vec![1, MAX_HINTED_INDEX + 1]),
            Err(IndicesError::IndexAboveLimit {
                max_index: MAX_HINTED_INDEX + 1
            })
        );
    }

    #[test]
    fn breaking_a_count_not_in_its_shortest_form_is_refused() {
        assert_eq!(
            read(&[0xfd, 0x03, 0x00, 0x0c, 0x0f, 0x25]),
            Err(HintsfileError::Decode(DecodeError {
                kind: DecodeErrorKind::NonCanonicalCompactSize { value: 3 },
                position_bytes: 0,
            }))
        );
    }

    #[test]
    fn breaking_a_count_above_32_bits_is_refused() {
        let mut bytes = vec![0xff];
        bytes.extend_from_slice(&(1_u64 << 32).to_le_bytes());

        let expected = IndicesError::ValueAbove32Bits { value: 1 << 32 };
        assert_eq!(read(&bytes), refusal(expected));
    }

    #[test]
    fn breaking_more_indices_than_positions_are_refused() {
        let expected = IndicesError::MoreIndicesThanPositions {
            index_count: 5,
            max_index: 2,
        };
        assert_eq!(read(&[0x05, 0x02, 0x00]), refusal(expected));
    }

    #[test]
    fn breaking_an_index_above_what_a_block_holds_is_refused() {
        let mut bytes = vec![0x01];
        write_compact_size(&mut bytes, u64::from(MAX_HINTED_INDEX) + 1);

        let expected = IndicesError::IndexAboveLimit {
            max_index: MAX_HINTED_INDEX + 1,
        };
        assert_eq!(read(&bytes), refusal(expected));
    }

    #[test]
    fn breaking_a_set_unused_low_bit_is_refused() {
        assert_eq!(
            read(&[0x03, 0x0c, 0x4f, 0x25]),
            refusal(IndicesError::UnusedBitsSet)
        );
    }

    #[test]
    fn breaking_a_set_unused_high_bit_is_refused() {
        assert_eq!(
            read(&[0x03, 0x0c, 0x0f, 0xa5]),
            refusal(IndicesError::UnusedBitsSet)
        );
    }

    #[test]
    fn breaking_a_last_index_other_than_the_highest_announced_is_refused() {
        let expected = IndicesError::LastIndexMismatch {
            announced: 13,
            decoded: 12,
        };
        assert_eq!(read(&[0x03, 0x0d, 0x0f, 0x25]), refusal(expected));
    }

    #[test]
    fn breaking_a_repeated_index_is_refused() {
        let expected = IndicesError::NotIncreasing {
            previous: 1,
            index: 1,
        };
        assert_eq!(read(&[0x02, 0x01, 0x06]), refusal(expected));
    }

    #[test]
    fn breaking_high_bits_without_enough_ones_are_refused() {
        assert_eq!(
            read(&[0x02, 0x01, 0x00]),
            refusal(IndicesError::HighBitsExhausted)
        );
    }

    #[test]
    fn derived_the_highest_index_comes_from_the_block_weight() {
        let most_outputs =
            MAX_BLOCK_WEIGHT_UNITS / (WITNESS_SCALE_FACTOR * MIN_OUTPUT_SIZE_BYTES as u64);

        assert_eq!(u64::from(MAX_HINTED_INDEX), most_outputs - 1);
        assert_eq!(MAX_HINTED_INDEX, 111_110);
    }

    #[test]
    fn derived_an_output_is_unspent_exactly_when_its_index_is_listed() {
        let indices = UnspentIndices::new(vec![0, 3, 9]).unwrap();

        let unspent: Vec<usize> = (0..12)
            .filter(|position| indices.contains(*position))
            .collect();

        assert_eq!(unspent, [0, 3, 9]);
        assert!(!indices.contains(usize::MAX));
    }
}
