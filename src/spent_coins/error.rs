// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a message is refused.

use std::fmt;

use bitcoin2050_compact_encoding::PayloadSizeMismatch;
use bitcoin2050_primitives::DecodeError;

use super::MAX_SPENT_COINS_PER_BLOCK;
use super::script_form::ScriptForm;
use crate::writable_coin::CoinEncodeError;

/// Why a message is refused. Positions count bytes from the start of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpentCoinsError {
    /// The message ends early, a `CompactSize` is not in its shortest form, or bytes follow the
    /// last coin.
    Decode(DecodeError),
    /// A form of script that BIP455 does not define.
    UnknownScriptPrefix {
        /// The byte that names it.
        prefix: u8,
        /// Where it is.
        position_bytes: usize,
    },
    /// The hash or the key of a script has not the size of its form.
    Script(PayloadSizeMismatch),
    /// A script sent whole that has a short form.
    NonCanonicalScript {
        /// Its short form.
        form: ScriptForm,
        /// Where the script starts.
        position_bytes: usize,
    },
    /// A script longer than 10,000 bytes: its coin could not have been spent.
    ScriptTooLong {
        /// The size announced.
        size_bytes: u64,
        /// Where the size is.
        position_bytes: usize,
    },
    /// The compressed amount stands for more than 21 million coins, or for more than 64 bits hold.
    AmountOutOfRange {
        /// The compressed amount.
        compressed: u64,
        /// Where it is.
        position_bytes: usize,
    },
    /// More coins than a block can spend.
    CoinCountAboveLimit {
        /// The count announced.
        coin_count: u64,
    },
    /// A coin for an input that no block has.
    InputIndexAboveLimit {
        /// The input.
        input_index: u32,
        /// Where its number is.
        position_bytes: usize,
    },
    /// The input of a coin is not after that of the coin before.
    InputIndexNotIncreasing {
        /// The input of the coin before.
        previous_index: u32,
        /// The input of this one.
        input_index: u32,
        /// Where its number is.
        position_bytes: usize,
    },
}

impl fmt::Display for SpentCoinsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("spent coins, ")?;
        match self {
            SpentCoinsError::Decode(error) => write!(formatter, "{error}"),
            SpentCoinsError::UnknownScriptPrefix {
                prefix,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: no form of script is named {prefix:#04x}"
            ),
            SpentCoinsError::Script(error) => write!(formatter, "{error}"),
            SpentCoinsError::NonCanonicalScript {
                form,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: a script sent whole, that has the form {form:?}"
            ),
            SpentCoinsError::ScriptTooLong {
                size_bytes,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: a script of {size_bytes} bytes"
            ),
            SpentCoinsError::AmountOutOfRange {
                compressed,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: an amount above 21 million coins (compressed: {compressed})"
            ),
            SpentCoinsError::CoinCountAboveLimit { coin_count } => write!(
                formatter,
                "{coin_count} coins, and a block spends {MAX_SPENT_COINS_PER_BLOCK}"
            ),
            SpentCoinsError::InputIndexAboveLimit {
                input_index,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: input {input_index}, which no block has"
            ),
            SpentCoinsError::InputIndexNotIncreasing {
                previous_index,
                input_index,
                position_bytes,
            } => write!(
                formatter,
                "byte {position_bytes}: input {input_index} after {previous_index}"
            ),
        }
    }
}

impl std::error::Error for SpentCoinsError {}

impl From<DecodeError> for SpentCoinsError {
    fn from(error: DecodeError) -> SpentCoinsError {
        SpentCoinsError::Decode(error)
    }
}

/// Why an answer cannot be written: nobody could read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpentCoinsEncodeError {
    /// A coin that no node holds.
    Coin(CoinEncodeError),
    /// A coin for an input that no block has.
    InputIndexAboveLimit {
        /// The input.
        input_index: u32,
    },
    /// The input of a coin is not after that of the coin before.
    InputIndexNotIncreasing {
        /// The input of the coin before.
        previous_index: u32,
        /// The input of this one.
        input_index: u32,
    },
}

impl fmt::Display for SpentCoinsEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpentCoinsEncodeError::Coin(error) => write!(formatter, "{error}"),
            SpentCoinsEncodeError::InputIndexAboveLimit { input_index } => {
                write!(
                    formatter,
                    "a coin for input {input_index}, which no block has"
                )
            }
            SpentCoinsEncodeError::InputIndexNotIncreasing {
                previous_index,
                input_index,
            } => write!(
                formatter,
                "a coin for input {input_index} after the one for input {previous_index}"
            ),
        }
    }
}

impl std::error::Error for SpentCoinsEncodeError {}

impl From<CoinEncodeError> for SpentCoinsEncodeError {
    fn from(error: CoinEncodeError) -> SpentCoinsEncodeError {
        SpentCoinsEncodeError::Coin(error)
    }
}

/// What is wrong with the input of a coin, whether the message is read or written.
pub(super) enum InputIndexFault {
    AboveLimit,
    NotAfter { previous_index: u32 },
}

impl InputIndexFault {
    pub(super) fn when_read(self, input_index: u32, position_bytes: usize) -> SpentCoinsError {
        match self {
            InputIndexFault::AboveLimit => SpentCoinsError::InputIndexAboveLimit {
                input_index,
                position_bytes,
            },
            InputIndexFault::NotAfter { previous_index } => {
                SpentCoinsError::InputIndexNotIncreasing {
                    previous_index,
                    input_index,
                    position_bytes,
                }
            }
        }
    }

    pub(super) fn when_written(self, input_index: u32) -> SpentCoinsEncodeError {
        match self {
            InputIndexFault::AboveLimit => {
                SpentCoinsEncodeError::InputIndexAboveLimit { input_index }
            }
            InputIndexFault::NotAfter { previous_index } => {
                SpentCoinsEncodeError::InputIndexNotIncreasing {
                    previous_index,
                    input_index,
                }
            }
        }
    }
}
