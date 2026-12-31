// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why an undo record is refused.

use std::fmt;

use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};

use super::{MAX_INPUTS_PER_BLOCK, MAX_TRANSACTIONS_PER_BLOCK};

/// Why an undo record is refused. Positions count bytes from the start of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoDecodeError {
    /// The record ends inside a value.
    EndsEarly {
        /// Where the value starts.
        position_bytes: usize,
    },
    /// A count is not in its shortest form, or bytes follow the last coin.
    Decode(DecodeError),
    /// More transactions than a block can hold.
    TransactionCountAboveBound {
        /// The count announced.
        transaction_count: u64,
    },
    /// More coins than a block can spend.
    InputCountAboveBound {
        /// How many were announced so far.
        input_count: u64,
    },
    /// A height or the size of a script above 32 bits, or an amount above 64.
    NumberTooLarge {
        /// Where the number starts.
        position_bytes: usize,
    },
    /// The number after the height, a version that nodes no longer keep, is not 0.
    NonZeroVersion {
        /// Where it starts.
        position_bytes: usize,
    },
    /// The compressed amount stands for more than 21 million coins, or for more than 64 bits hold.
    AmountOutOfRange {
        /// Where it starts.
        position_bytes: usize,
        /// The compressed amount.
        compressed: u64,
    },
    /// A script longer than 10,000 bytes: its coin could not have been spent.
    ScriptTooLong {
        /// Where the size of the script is.
        position_bytes: usize,
        /// The size announced.
        size_bytes: u64,
    },
    /// The x coordinate kept for a public key is that of no point of the curve.
    KeyNotOnCurve {
        /// Where the script starts.
        position_bytes: usize,
    },
    /// A script written whole, which nodes write in a short form.
    NonCanonicalScript {
        /// Where the script starts.
        position_bytes: usize,
    },
}

impl fmt::Display for UndoDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("undo record, ")?;
        match self {
            UndoDecodeError::EndsEarly { position_bytes } => {
                write!(formatter, "byte {position_bytes}: it ends inside a value")
            }
            UndoDecodeError::Decode(error) => write!(formatter, "{error}"),
            UndoDecodeError::TransactionCountAboveBound { transaction_count } => write!(
                formatter,
                "{transaction_count} transactions, and a block holds {MAX_TRANSACTIONS_PER_BLOCK}"
            ),
            UndoDecodeError::InputCountAboveBound { input_count } => write!(
                formatter,
                "{input_count} coins, and a block spends {MAX_INPUTS_PER_BLOCK}"
            ),
            UndoDecodeError::NumberTooLarge { position_bytes } => {
                write!(formatter, "byte {position_bytes}: a number too large")
            }
            UndoDecodeError::NonZeroVersion { position_bytes } => {
                write!(formatter, "byte {position_bytes}: a version that is not 0")
            }
            UndoDecodeError::AmountOutOfRange {
                position_bytes,
                compressed,
            } => write!(
                formatter,
                "byte {position_bytes}: an amount above 21 million coins (compressed: {compressed})"
            ),
            UndoDecodeError::ScriptTooLong {
                position_bytes,
                size_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: a script of {size_bytes} bytes"
            ),
            UndoDecodeError::KeyNotOnCurve { position_bytes } => {
                write!(
                    formatter,
                    "byte {position_bytes}: a key on no point of the curve"
                )
            }
            UndoDecodeError::NonCanonicalScript { position_bytes } => write!(
                formatter,
                "byte {position_bytes}: a script written whole, that has a short form"
            ),
        }
    }
}

impl std::error::Error for UndoDecodeError {}

impl From<DecodeError> for UndoDecodeError {
    fn from(error: DecodeError) -> UndoDecodeError {
        if let DecodeErrorKind::UnexpectedEnd { .. } = error.kind {
            return UndoDecodeError::EndsEarly {
                position_bytes: error.position_bytes,
            };
        }
        UndoDecodeError::Decode(error)
    }
}
