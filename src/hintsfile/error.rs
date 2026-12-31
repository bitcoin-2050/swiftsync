// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a hints file is refused.

use std::fmt;

use bitcoin2050_primitives::DecodeError;

use super::MAX_HINTED_INDEX;
use crate::sizes::counted;

/// Why the indices of one block are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndicesError {
    /// The count of the indices, or the highest one, does not fit 32 bits.
    ValueAbove32Bits {
        /// The value.
        value: u64,
    },
    /// No block has that many outputs.
    IndexAboveLimit {
        /// The highest index.
        max_index: u32,
    },
    /// There are more indices than numbers up to the highest one.
    MoreIndicesThanPositions {
        /// How many indices.
        index_count: u32,
        /// The highest one.
        max_index: u32,
    },
    /// An index is not above the one before it.
    NotIncreasing {
        /// The index before.
        previous: u32,
        /// This one.
        index: u32,
    },
    /// The last index is not the highest one announced.
    LastIndexMismatch {
        /// The highest one announced.
        announced: u32,
        /// The last one read.
        decoded: u32,
    },
    /// The bits end before the last index.
    HighBitsExhausted,
    /// A bit after the last one used is set.
    UnusedBitsSet,
}

impl fmt::Display for IndicesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndicesError::ValueAbove32Bits { value } => {
                write!(formatter, "{value} does not fit 32 bits")
            }
            IndicesError::IndexAboveLimit { max_index } => write!(
                formatter,
                "output {max_index}, and no block has one above {MAX_HINTED_INDEX}"
            ),
            IndicesError::MoreIndicesThanPositions {
                index_count,
                max_index,
            } => write!(formatter, "{index_count} indices from 0 to {max_index}"),
            IndicesError::NotIncreasing { previous, index } => {
                write!(formatter, "index {index} after {previous}")
            }
            IndicesError::LastIndexMismatch { announced, decoded } => {
                write!(formatter, "the last index is {decoded}, not {announced}")
            }
            IndicesError::HighBitsExhausted => {
                formatter.write_str("the bits end before the last index")
            }
            IndicesError::UnusedBitsSet => formatter.write_str("unused bits are set"),
        }
    }
}

impl std::error::Error for IndicesError {}

/// Why a hints file is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintsfileError {
    /// The file ends early, or a `CompactSize` is not in its shortest form.
    Decode(DecodeError),
    /// The file does not start with `UTXO`.
    UnknownMagic {
        /// Its first four bytes.
        found: [u8; 4],
    },
    /// The version is not 0, the only one there is.
    UnsupportedVersion {
        /// The version.
        found: u8,
    },
    /// The file is for another height than yours.
    ForAnotherHeight {
        /// Your height.
        expected: u32,
        /// The height of the file.
        found: u32,
    },
    /// The indices of a block are refused.
    Indices {
        /// Where they start in the file.
        position_bytes: usize,
        /// Why.
        error: IndicesError,
    },
    /// Bytes follow the last block.
    TrailingBytes {
        /// How many.
        unread_bytes: usize,
    },
    /// The file says nothing of this block: it is the first one of the chain, or it is after the
    /// height of the file.
    BlockNotHinted {
        /// The height asked for.
        height: u32,
    },
    /// A file was finished with fewer blocks than its height, or given more.
    BlockCountMismatch {
        /// The height of the file.
        target_height: u32,
        /// The blocks given.
        written_blocks: u32,
    },
}

impl fmt::Display for HintsfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HintsfileError::Decode(error) => write!(formatter, "hints file: {error}"),
            HintsfileError::UnknownMagic { found } => {
                write!(formatter, "not a hints file: it starts with {found:02x?}")
            }
            HintsfileError::UnsupportedVersion { found } => {
                write!(formatter, "hints file of version {found}, not 0")
            }
            HintsfileError::ForAnotherHeight { expected, found } => write!(
                formatter,
                "hints file for height {found}, not for {expected}"
            ),
            HintsfileError::Indices {
                position_bytes,
                error,
            } => write!(formatter, "hints file, byte {position_bytes}: {error}"),
            HintsfileError::TrailingBytes { unread_bytes } => write!(
                formatter,
                "hints file: {} after the last block",
                counted(*unread_bytes, "byte")
            ),
            HintsfileError::BlockNotHinted { height } => {
                write!(formatter, "the hints file says nothing of block {height}")
            }
            HintsfileError::BlockCountMismatch {
                target_height,
                written_blocks,
            } => write!(
                formatter,
                "{} in a hints file for height {target_height}",
                counted(*written_blocks, "block")
            ),
        }
    }
}

impl std::error::Error for HintsfileError {}

impl From<DecodeError> for HintsfileError {
    fn from(error: DecodeError) -> HintsfileError {
        HintsfileError::Decode(error)
    }
}
