// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Makes a hints file from a chain already validated, and the set of its unspent coins.
//!
//! Nobody has to trust who makes it: a wrong hint only makes the final check fail.

use std::collections::HashSet;
use std::fmt;
use std::hash::BuildHasher;

use bitcoin2050_utxo_store::{ApplyError, BlockChanges, OutPoint, UtxoStore};

use crate::block_step::CoinbaseOutputs;
use crate::hintsfile::{
    FIRST_HINTED_HEIGHT, HintsfileError, HintsfileWriter, IndicesError, UnspentIndices,
};
use crate::sizes::size_as_u64;

/// The unspent coins at the height of the hints file.
pub trait UnspentAtTarget {
    /// Whether the output at `outpoint` is one of them.
    ///
    /// # Errors
    ///
    /// The set cannot be read.
    fn is_unspent_at_target(&self, outpoint: &OutPoint) -> Result<bool, ApplyError>;
}

impl<Hasher: BuildHasher> UnspentAtTarget for HashSet<OutPoint, Hasher> {
    fn is_unspent_at_target(&self, outpoint: &OutPoint) -> Result<bool, ApplyError> {
        Ok(self.contains(outpoint))
    }
}

/// A store whose last block is the one of the hints file.
pub struct StoreAtTarget<'store>(pub &'store dyn UtxoStore);

impl fmt::Debug for StoreAtTarget<'_> {
    /// Without the store: it may hold the coins of the whole network.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoreAtTarget")
            .finish_non_exhaustive()
    }
}

impl UnspentAtTarget for StoreAtTarget<'_> {
    fn is_unspent_at_target(&self, outpoint: &OutPoint) -> Result<bool, ApplyError> {
        Ok(self.0.coin(outpoint)?.is_some())
    }
}

/// Why a hints file cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerationError {
    /// The set of coins cannot be read.
    Set(ApplyError),
    /// A block given in the wrong order.
    BlockOutOfOrder {
        /// The height expected.
        expected: u32,
        /// The height given.
        given: u32,
    },
    /// A block with more outputs than any can have.
    Indices(IndicesError),
    /// Too many blocks, or too few.
    Hintsfile(HintsfileError),
}

impl fmt::Display for GenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenerationError::Set(error) => write!(formatter, "the set of coins: {error}"),
            GenerationError::BlockOutOfOrder { expected, given } => {
                write!(formatter, "block {given} given, {expected} expected")
            }
            GenerationError::Indices(error) => write!(formatter, "{error}"),
            GenerationError::Hintsfile(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for GenerationError {}

/// A hints file, and what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedHintsfile {
    /// The file.
    pub bytes: Vec<u8>,
    /// How many outputs have a hint.
    pub hinted_output_count: u64,
    /// How many of them are unspent: the size of the set, for a valid chain.
    pub unspent_output_count: u64,
}

/// Makes a hints file, from the block at height 1 to the last.
pub struct HintsfileGenerator<'target> {
    writer: HintsfileWriter,
    unspent_at_target: &'target dyn UnspentAtTarget,
    next_height: u32,
    hinted_output_count: u64,
    unspent_output_count: u64,
}

impl fmt::Debug for HintsfileGenerator<'_> {
    /// Without the hints so far.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HintsfileGenerator")
            .field("next_height", &self.next_height)
            .field("hinted_output_count", &self.hinted_output_count)
            .field("unspent_output_count", &self.unspent_output_count)
            .finish_non_exhaustive()
    }
}

impl<'target> HintsfileGenerator<'target> {
    /// A hints file for `target_height`, whose unspent coins are `unspent_at_target`.
    #[must_use]
    pub fn new(
        target_height: u32,
        unspent_at_target: &'target dyn UnspentAtTarget,
    ) -> HintsfileGenerator<'target> {
        HintsfileGenerator {
            writer: HintsfileWriter::new(target_height),
            unspent_at_target,
            next_height: FIRST_HINTED_HEIGHT,
            hinted_output_count: 0,
            unspent_output_count: 0,
        }
    }

    /// Adds the block at `height`: what it spends and creates. The outputs that nobody can spend are left
    /// out, as [`apply_hints`](crate::apply_hints) does.
    ///
    /// # Errors
    ///
    /// [`GenerationError`]: the block is not the next one, or the set cannot be read.
    pub fn add_block(
        &mut self,
        height: u32,
        changes: &BlockChanges,
        coinbase_outputs: CoinbaseOutputs,
    ) -> Result<(), GenerationError> {
        if height != self.next_height {
            return Err(GenerationError::BlockOutOfOrder {
                expected: self.next_height,
                given: height,
            });
        }
        let mut unspent = Vec::new();
        for (position, creation) in (0_u32..).zip(coinbase_outputs.hinted_creations(changes)) {
            self.hinted_output_count += 1;
            let is_unspent = self
                .unspent_at_target
                .is_unspent_at_target(&creation.outpoint)
                .map_err(GenerationError::Set)?;
            if is_unspent {
                unspent.push(position);
            }
        }
        let indices = UnspentIndices::new(unspent).map_err(GenerationError::Indices)?;
        self.writer
            .add_block(&indices)
            .map_err(GenerationError::Hintsfile)?;
        self.unspent_output_count += size_as_u64(indices.len());
        self.next_height = self.next_height.saturating_add(1);
        Ok(())
    }

    /// The file.
    ///
    /// # Errors
    ///
    /// [`GenerationError::Hintsfile`] when blocks are missing.
    pub fn finish(self) -> Result<GeneratedHintsfile, GenerationError> {
        let bytes = self.writer.finish().map_err(GenerationError::Hintsfile)?;
        Ok(GeneratedHintsfile {
            bytes,
            hinted_output_count: self.hinted_output_count,
            unspent_output_count: self.unspent_output_count,
        })
    }
}
