// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a block stops the validation.

use std::fmt;

use crate::sizes::counted;

/// Why a block stops the validation. It does not say that the block is invalid: the coins or the
/// hints may be the ones that lie. Validate the chain in the usual way, block after block, to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepFault {
    /// The first transaction spends outputs. A coinbase spends none, and no coin is given for the
    /// first transaction: what it spends would be in neither sum.
    FirstTransactionSpends {
        /// The height of the block.
        height: u32,
        /// How many outputs it spends.
        spent_count: usize,
    },
    /// The changes were made for another height than that of the block: a coin could be spent before it exists, and nothing
    /// would say it.
    ChangesOfAnotherHeight {
        /// The height of the block.
        height: u32,
        /// The height that its changes were made for.
        changes_height: u32,
    },
    /// There is not one coin for each input of the block.
    SpentCoinsDoNotFit {
        /// The height of the block.
        height: u32,
        /// The first transaction that has not its coins, or how many transactions there are when
        /// whole transactions are missing or added.
        transaction_position: usize,
    },
    /// The hints name an output that the block does not have.
    HintsDoNotFit {
        /// The height of the block.
        height: u32,
        /// How many outputs the hints speak of, at least.
        hinted_outputs: usize,
        /// How many outputs of the block have a hint.
        spendable_outputs: usize,
    },
    /// The coin given for an input would come from a later block.
    CoinFromTheFuture {
        /// The height of the block.
        height: u32,
        /// The spending transaction.
        transaction_position: usize,
        /// Its input.
        input_index: usize,
        /// The height of the coin.
        coin_height: u32,
    },
    /// The coin given for an input would come from this very block, and no transaction before the
    /// spending one creates it.
    SpentBeforeCreation {
        /// The height of the block.
        height: u32,
        /// The spending transaction.
        transaction_position: usize,
        /// Its input.
        input_index: usize,
    },
    /// The height of a coin does not fit 31 bits.
    HeightBeyondCode {
        /// The height of the block.
        height: u32,
        /// The height of the coin.
        coin_height: u32,
    },
}

impl StepFault {
    /// The height of the block.
    #[must_use]
    pub fn height(&self) -> u32 {
        match self {
            StepFault::FirstTransactionSpends { height, .. }
            | StepFault::ChangesOfAnotherHeight { height, .. }
            | StepFault::SpentCoinsDoNotFit { height, .. }
            | StepFault::HintsDoNotFit { height, .. }
            | StepFault::CoinFromTheFuture { height, .. }
            | StepFault::SpentBeforeCreation { height, .. }
            | StepFault::HeightBeyondCode { height, .. } => *height,
        }
    }
}

impl fmt::Display for StepFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "block {}: ", self.height())?;
        match self {
            StepFault::FirstTransactionSpends { spent_count, .. } => write!(
                formatter,
                "its first transaction spends {}, and a coinbase spends none",
                counted(*spent_count, "output")
            ),
            StepFault::ChangesOfAnotherHeight { changes_height, .. } => {
                write!(
                    formatter,
                    "its changes were made for block {changes_height}"
                )
            }
            StepFault::SpentCoinsDoNotFit {
                transaction_position,
                ..
            } => write!(
                formatter,
                "the coins given do not fit transaction {transaction_position}"
            ),
            StepFault::HintsDoNotFit {
                hinted_outputs,
                spendable_outputs,
                ..
            } => write!(
                formatter,
                "hints for {}, and it has {spendable_outputs}",
                counted(*hinted_outputs, "output")
            ),
            StepFault::CoinFromTheFuture {
                transaction_position,
                input_index,
                coin_height,
                ..
            } => write!(
                formatter,
                "input {input_index} of transaction {transaction_position} spends a coin of block {coin_height}"
            ),
            StepFault::SpentBeforeCreation {
                transaction_position,
                input_index,
                ..
            } => write!(
                formatter,
                "input {input_index} of transaction {transaction_position} spends a coin that no transaction before it creates"
            ),
            StepFault::HeightBeyondCode { coin_height, .. } => {
                write!(formatter, "a coin of height {coin_height}")
            }
        }
    }
}

impl std::error::Error for StepFault {}
