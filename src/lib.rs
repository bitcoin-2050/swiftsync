// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `SwiftSync`: validates the blocks of Bitcoin in any order, without a set of coins, and checks at
//! the end that everything held together.
//!
//! In the usual way, each input is looked up in the set of unspent coins, block after block. Here a
//! peer gives the coins that a block spends, and a file of hints says which outputs are still
//! unspent at the end. Neither is trusted: every coin that comes and goes is added to one of two
//! sums, and one lie, in a coin or in a hint, leaves them different.
//!
//! - BIP455, the messages: [`GetSpentCoins`] and [`SpentCoinsMessage`].
//! - BIP456, the hints: [`Hintsfile`] and [`HintsfileIndex`] read a file, [`HintsfileGenerator`] and
//!   [`HintsfileWriter`] make one.
//! - BIP457, the protocol: [`apply_hints`] does one block, [`Aggregates`] holds the two sums and
//!   [`first_repeated_coinbase`] is the last check.
//! - [`decode_block_undo`] reads the coins a block spent from the files of a node, to serve them.
//!
//! The three BIPs are drafts: this crate follows them as they were on 7 December 2026
//! (`bitcoin/bips`, pull request 2152, commit `73d7c70`). A later version may change the bytes.
//!
//! # What it does not see
//!
//! A chain is accepted when the two sums are equal and no two coinbases have the same txid. That
//! says that every coin given was the right one, and was spent once. The other rules are yours to
//! check, on each block, with the coins of [`HintedOutcome::spent`]: scripts, amounts, maturity,
//! and that the blocks follow each other with their work.
//!
//! # The feature `insecure-fixed-secrets`
//!
//! For tests only: it lets the caller choose the salt, to get the same result twice. Never turn it on
//! in a program: whoever knows the salt can make a false set of coins that passes.

#![warn(missing_debug_implementations)]

mod aggregate;
mod block_step;
mod coin_code;
mod coin_hash;
mod generator;
mod hintsfile;
mod sizes;
mod spent_coins;
mod undo_record;
mod writable_coin;

pub use aggregate::{Aggregate, Aggregates};
/// The coin and its place, from `bitcoin2050-utxo-store`: all that [`CoinHasher`] needs to add up a list of your own.
pub use bitcoin2050_utxo_store::{Coin, OutPoint};
pub use block_step::{
    BlockHints, CoinbaseEntry, CoinbaseOutputs, HintedBlock, HintedOutcome, StepFault, apply_hints,
    first_repeated_coinbase,
};
pub use coin_code::HeightBeyondCode;
pub use coin_hash::{
    CoinDigest, CoinHasher, ListHasher, SALT_SIZE_BYTES, Salt, SaltError, SharedSecret,
};
pub use generator::{
    GeneratedHintsfile, GenerationError, HintsfileGenerator, StoreAtTarget, UnspentAtTarget,
};
pub use hintsfile::{
    Hintsfile, HintsfileError, HintsfileIndex, HintsfileWriter, IndicesError, UnspentIndices,
};
pub use spent_coins::{
    Cutoff, GET_SPENT_COINS_COMMAND, GET_SPENT_COINS_MESSAGE_TYPE, GetSpentCoins,
    MAX_SPENT_COINS_PER_BLOCK, SPENT_COINS_COMMAND, SPENT_COINS_FEATURE_DATA,
    SPENT_COINS_FEATURE_ID, SPENT_COINS_MESSAGE_TYPE, ScriptForm, SpentCoin, SpentCoinsEncodeError,
    SpentCoinsError, SpentCoinsMessage,
};
pub use undo_record::{BlockUndo, UndoDecodeError, decode_block_undo, encode_block_undo};
pub use writable_coin::CoinEncodeError;

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
