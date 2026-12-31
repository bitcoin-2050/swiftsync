// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hints file of BIP456, version 0: for each block from height 1 to the height of the file, the
//! outputs still unspent at that height.
//!
//! ```text
//! "UTXO" | version (1) | height (4, little-endian) | one list for each block, from height 1
//! ```
//!
//! The first block of the chain has no list: its output cannot be spent.
//!
//! The file may come from anyone. A wrong hint only makes the final check fail; a malformed file
//! is refused as soon as it is read, and nothing is allocated from a size it announces. Where
//! BIP456 is silent this reader is strict, so that a file has one form only: a number in its
//! shortest form, unused bits at zero, nothing after the last list.

mod bits;
mod elias_fano;
mod error;

use bitcoin2050_primitives::ByteReader;
use bitcoin2050_primitives::constants::{
    MAX_BLOCK_WEIGHT_UNITS, MIN_OUTPUT_SIZE_BYTES, WITNESS_SCALE_FACTOR,
};

pub use elias_fano::UnspentIndices;
use elias_fano::{read_indices, write_indices};
pub use error::{HintsfileError, IndicesError};

use crate::sizes::size_as_u64;

/// The first bytes of a hints file.
const HINTSFILE_MAGIC: [u8; 4] = *b"UTXO";
const HINTSFILE_VERSION: u8 = 0;
/// The height of the first block with a list.
pub(crate) const FIRST_HINTED_HEIGHT: u32 = 1;
/// The most outputs a block can have, from its weight.
const MAX_OUTPUTS_PER_BLOCK: u64 =
    MAX_BLOCK_WEIGHT_UNITS / (WITNESS_SCALE_FACTOR * MIN_OUTPUT_SIZE_BYTES as u64);
#[expect(
    clippy::cast_possible_truncation,
    reason = "a block has 111,111 outputs at most, as a test checks"
)]
const MAX_HINTED_INDEX: u32 = MAX_OUTPUTS_PER_BLOCK as u32 - 1;

/// Where the list of each block starts, in a hints file read whole and found correct. The bytes
/// stay yours; it holds eight for each block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintsfileIndex {
    target_height: u32,
    /// From height 1.
    list_positions: Vec<usize>,
}

impl HintsfileIndex {
    /// Checks the whole file, whatever its height.
    ///
    /// # Errors
    ///
    /// [`HintsfileError`]: the first thing wrong.
    pub fn of_file(bytes: &[u8]) -> Result<HintsfileIndex, HintsfileError> {
        let mut reader = ByteReader::new(bytes);
        let target_height = read_header(&mut reader)?;
        HintsfileIndex::of_lists(reader, target_height)
    }

    /// Checks a file that must be for `expected_height`.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::ForAnotherHeight`] before anything else is read, or the first thing wrong.
    pub fn of_file_for_height(
        bytes: &[u8],
        expected_height: u32,
    ) -> Result<HintsfileIndex, HintsfileError> {
        let mut reader = ByteReader::new(bytes);
        let target_height = read_header(&mut reader)?;
        if target_height != expected_height {
            return Err(HintsfileError::ForAnotherHeight {
                expected: expected_height,
                found: target_height,
            });
        }
        HintsfileIndex::of_lists(reader, target_height)
    }

    fn of_lists(
        mut reader: ByteReader<'_>,
        target_height: u32,
    ) -> Result<HintsfileIndex, HintsfileError> {
        // A list takes one byte at least: no more of them than bytes are reserved.
        let list_count = usize::try_from(target_height).unwrap_or(usize::MAX);
        let mut list_positions = Vec::with_capacity(list_count.min(reader.unread_byte_count()));
        for _ in FIRST_HINTED_HEIGHT..=target_height {
            list_positions.push(reader.consumed_bytes());
            read_indices(&mut reader)?;
        }
        let unread_bytes = reader.unread_byte_count();
        if unread_bytes != 0 {
            return Err(HintsfileError::TrailingBytes { unread_bytes });
        }
        Ok(HintsfileIndex {
            target_height,
            list_positions,
        })
    }

    /// The height of the file: its hints say what is unspent after this block.
    #[must_use]
    pub fn target_height(&self) -> u32 {
        self.target_height
    }

    /// The outputs of the block at `height` that are still unspent. Give the `bytes` this index was
    /// made from.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::BlockNotHinted`] for height 0, or after the height of the file. With the bytes of another file, any error,
    /// or a list that is not that of this block: the index does not look whether they are the ones that it was made from.
    pub fn unspent_indices(
        &self,
        bytes: &[u8],
        height: u32,
    ) -> Result<UnspentIndices, HintsfileError> {
        let position = height
            .checked_sub(FIRST_HINTED_HEIGHT)
            .and_then(|offset| self.list_positions.get(usize::try_from(offset).ok()?))
            .ok_or(HintsfileError::BlockNotHinted { height })?;
        let list_bytes = bytes.get(*position..).unwrap_or_default();
        read_indices(&mut ByteReader::new(list_bytes))
    }
}

/// A hints file in memory, read whole and found correct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hintsfile<'bytes> {
    bytes: &'bytes [u8],
    index: HintsfileIndex,
}

impl<'bytes> Hintsfile<'bytes> {
    /// Checks the whole file, whatever its height.
    ///
    /// # Errors
    ///
    /// [`HintsfileError`]: the first thing wrong.
    pub fn parse(bytes: &'bytes [u8]) -> Result<Hintsfile<'bytes>, HintsfileError> {
        let index = HintsfileIndex::of_file(bytes)?;
        Ok(Hintsfile { bytes, index })
    }

    /// Checks a file that must be for `expected_height`.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::ForAnotherHeight`] before anything else is read, or the first thing wrong.
    pub fn parse_for_height(
        bytes: &'bytes [u8],
        expected_height: u32,
    ) -> Result<Hintsfile<'bytes>, HintsfileError> {
        let index = HintsfileIndex::of_file_for_height(bytes, expected_height)?;
        Ok(Hintsfile { bytes, index })
    }

    /// The height of the file: its hints say what is unspent after this block.
    #[must_use]
    pub fn target_height(&self) -> u32 {
        self.index.target_height()
    }

    /// The outputs of the block at `height` that are still unspent.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::BlockNotHinted`] for height 0, or after the height of the file.
    pub fn block_unspent_indices(&self, height: u32) -> Result<UnspentIndices, HintsfileError> {
        self.index.unspent_indices(self.bytes, height)
    }

    /// How many coins the whole file says are unspent.
    ///
    /// # Errors
    ///
    /// None: the file was found correct.
    pub fn unspent_output_count(&self) -> Result<u64, HintsfileError> {
        let mut unspent_output_count = 0;
        for height in FIRST_HINTED_HEIGHT..=self.target_height() {
            unspent_output_count += size_as_u64(self.block_unspent_indices(height)?.len());
        }
        Ok(unspent_output_count)
    }
}

/// The height the header announces.
fn read_header(reader: &mut ByteReader<'_>) -> Result<u32, HintsfileError> {
    let magic: [u8; 4] = reader.read_array()?;
    if magic != HINTSFILE_MAGIC {
        return Err(HintsfileError::UnknownMagic { found: magic });
    }
    let version = reader.read_u8()?;
    if version != HINTSFILE_VERSION {
        return Err(HintsfileError::UnsupportedVersion { found: version });
    }
    Ok(reader.read_u32_le()?)
}

/// Writes a hints file, one block after the other from height 1.
#[derive(Debug)]
pub struct HintsfileWriter {
    target_height: u32,
    written_blocks: u32,
    bytes: Vec<u8>,
}

impl HintsfileWriter {
    /// A file for `target_height`.
    #[must_use]
    pub fn new(target_height: u32) -> HintsfileWriter {
        let mut bytes = HINTSFILE_MAGIC.to_vec();
        bytes.push(HINTSFILE_VERSION);
        bytes.extend_from_slice(&target_height.to_le_bytes());
        HintsfileWriter {
            target_height,
            written_blocks: 0,
            bytes,
        }
    }

    /// Adds the list of the next block.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::BlockCountMismatch`] after the height of the file.
    pub fn add_block(&mut self, indices: &UnspentIndices) -> Result<(), HintsfileError> {
        let written_blocks = self.written_blocks.saturating_add(1);
        if self.written_blocks >= self.target_height {
            return Err(HintsfileError::BlockCountMismatch {
                target_height: self.target_height,
                written_blocks,
            });
        }
        write_indices(indices, &mut self.bytes);
        self.written_blocks = written_blocks;
        Ok(())
    }

    /// The bytes of the file.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::BlockCountMismatch`] when blocks are missing.
    pub fn finish(self) -> Result<Vec<u8>, HintsfileError> {
        if self.written_blocks != self.target_height {
            return Err(HintsfileError::BlockCountMismatch {
                target_height: self.target_height,
                written_blocks: self.written_blocks,
            });
        }
        Ok(self.bytes)
    }
}
