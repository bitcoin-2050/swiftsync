// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What is done of one block, in place of looking its inputs up in a set of coins (BIP457).
//!
//! - The coin of each input is given, by anyone: its hash goes to the sum of the inputs.
//! - Each output takes its hint: still unspent at the end, it is kept; spent, its hash goes to the
//!   sum of the outputs.
//!
//! The two sums do not see everything. These rules are checked here, on the block alone:
//!
//! - the first transaction spends nothing: no coin is given for it;
//! - a coin does not come from a later block;
//! - a coin of the same block comes from a transaction before the one that spends it.
//!
//! And one needs the whole chain: no two coinbases have the same txid (BIP30). [`apply_hints`]
//! gives a [`CoinbaseEntry`] for each block, and [`first_repeated_coinbase`] looks at all of them
//! once the last block is done.
//!
//! # Why the coinbases are enough
//!
//! BIP30 forbids a block to create an outpoint that is still unspent. Say that the two sums are
//! equal and that no two coinbases share a txid, and take the first outpoint that the chain creates
//! for the second time. Its two transactions share a txid, so they are the same bytes, and they are
//! not coinbases: they spend the same coins, each spent twice. For the sums to be equal, each of
//! those coins was created twice as well, before its second spend: an outpoint created for the
//! second time even earlier, which cannot be.

mod fault;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, OutPoint, SpentCoins, is_unspendable,
};

pub use fault::StepFault;

use crate::aggregate::Aggregates;
use crate::coin_hash::{CoinHasher, CoinSum};
use crate::hintsfile::UnspentIndices;
use crate::undo_record::BlockUndo;

/// The two blocks of mainnet whose coinbase was repeated by a later one, 91,842 and 91,880, before
/// its outputs were spent: they can no longer be spent, and count for nothing.
const REPLACED_COINBASES: [(u32, &str); 2] = [
    (
        91_722,
        "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e",
    ),
    (
        91_812,
        "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f",
    ),
];

/// Whether the outputs of the coinbase of a block count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinbaseOutputs {
    /// They do, in every block but two.
    Spendable,
    /// They were replaced by those of a later coinbase with the same txid: they have no hint, and
    /// are neither kept nor summed. Blocks 91,722 and 91,812 of mainnet only.
    Replaced,
}

impl CoinbaseOutputs {
    /// Those of the block `block_hash`, at `height` of `network`. The height and the hash must both
    /// match one of the two blocks.
    #[must_use]
    pub fn of_block(network: Network, height: u32, block_hash: &BlockHash) -> CoinbaseOutputs {
        let is_replaced = network == Network::Mainnet
            && REPLACED_COINBASES
                .iter()
                .any(|(replaced_height, replaced_hash)| {
                    *replaced_height == height && block_hash.to_string() == *replaced_hash
                });
        if is_replaced {
            CoinbaseOutputs::Replaced
        } else {
            CoinbaseOutputs::Spendable
        }
    }

    /// The outputs of the block that have a hint, in block order: the position of each is what the
    /// hints name. Those that nobody can spend have none, and would never be found spent.
    pub(crate) fn hinted_creations(
        self,
        changes: &BlockChanges,
    ) -> impl Iterator<Item = &CoinCreation> {
        let skipped_transactions = usize::from(self == CoinbaseOutputs::Replaced);
        changes
            .transactions
            .iter()
            .skip(skipped_transactions)
            .flat_map(|transaction| &transaction.created)
            .filter(|creation| !is_unspendable(&creation.coin.script_pubkey))
    }
}

/// What says which outputs of a block are still unspent at the end: [`UnspentIndices`], read from a
/// hints file, or a format of your own.
pub trait BlockHints {
    /// How many outputs the hints speak of, at least: they are refused when the block has fewer.
    fn hinted_output_count(&self) -> usize;

    /// Whether the output at `position` is still unspent at the end.
    fn is_unspent(&self, position: usize) -> bool;
}

impl BlockHints for UnspentIndices {
    fn hinted_output_count(&self) -> usize {
        self.last().map_or(0, |last| last as usize + 1)
    }

    fn is_unspent(&self, position: usize) -> bool {
        self.contains(position)
    }
}

/// A block, and what is needed to validate it without a set of coins.
#[derive(Clone, Copy)]
pub struct HintedBlock<'block> {
    /// Its height.
    pub height: u32,
    /// What it spends and creates, made for this same height. The outputs that nobody can spend
    /// ([`is_unspendable`](bitcoin2050_utxo_store::is_unspendable)) may be there or not: they are left
    /// out. The first transaction is the coinbase, and spends nothing.
    pub changes: &'block BlockChanges,
    /// The coins its inputs spend, as someone says.
    pub spent_coins: &'block BlockUndo,
    /// The hints for its outputs.
    pub hints: &'block dyn BlockHints,
    /// Whether the outputs of its coinbase count.
    pub coinbase_outputs: CoinbaseOutputs,
}

impl fmt::Debug for HintedBlock<'_> {
    /// Without its coins and its hints: a block has thousands.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HintedBlock")
            .field("height", &self.height)
            .field("transactions", &self.changes.transactions.len())
            .field("coinbase_outputs", &self.coinbase_outputs)
            .finish_non_exhaustive()
    }
}

/// What a block gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintedOutcome {
    /// The coin of each input, in order: check the block with them (scripts, amounts, maturity), as
    /// with coins found in a set.
    pub spent: SpentCoins,
    /// The outputs still unspent at the end: they make the final set.
    pub survivors: Vec<CoinCreation>,
    /// The part of the block in the two sums.
    pub aggregates: Aggregates,
    /// For [`first_repeated_coinbase`]; `None` when no output of the coinbase counts.
    pub coinbase: Option<CoinbaseEntry>,
}

/// The txid of a coinbase, and the height of its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoinbaseEntry {
    /// The txid, in its internal byte order.
    pub txid: [u8; 32],
    /// The height.
    pub height: u32,
}

/// The heights of two blocks whose coinbases have the same txid, the lower first. When several txids come back, it is the smallest
/// txid that is told, not the lowest height. It sorts the entries. Look before you accept a chain: the two sums do not see it.
///
/// BIP30 lets a txid come back once all the outputs of the first transaction are spent, and this
/// does not: a chain where a coinbase came back that way would be refused. Mainnet has none, and
/// since BIP34 a coinbase holds its height.
#[must_use]
pub fn first_repeated_coinbase(coinbases: &mut [CoinbaseEntry]) -> Option<(u32, u32)> {
    coinbases.sort_unstable();
    coinbases.windows(2).find_map(|pair| match pair {
        [first, second] if first.txid == second.txid => Some((first.height, second.height)),
        _ => None,
    })
}

/// Pairs each input of a block with the coin given for it, keeps the outputs still unspent at the
/// end, and sums the hashes of the coins and of the other outputs.
///
/// Blocks can be done in any order, on any thread. Nothing is proven before the last one: see
/// [`Aggregates::are_equal`].
///
/// # Errors
///
/// [`StepFault`]: the coins or the hints do not fit the block, or a coin comes too late.
pub fn apply_hints(
    block: &HintedBlock<'_>,
    hasher: &CoinHasher,
) -> Result<HintedOutcome, StepFault> {
    check_first_transaction_spends_nothing(block)?;
    check_spent_coins_fit(block)?;
    check_outputs_and_hints_fit(block)?;
    let mut aggregates = Aggregates::ZERO;
    let spent = spend_inputs(block, hasher, &mut aggregates)?;
    let survivors = keep_or_sum_outputs(block, hasher, &mut aggregates)?;
    Ok(HintedOutcome {
        spent,
        survivors,
        aggregates,
        coinbase: coinbase_entry(block),
    })
}

/// What the first transaction spends has no coin, and would go unseen.
fn check_first_transaction_spends_nothing(block: &HintedBlock<'_>) -> Result<(), StepFault> {
    let first_transaction = block.changes.transactions.first();
    let spent_count = first_transaction.map_or(0, |transaction| transaction.spent.len());
    if spent_count != 0 {
        return Err(StepFault::FirstTransactionSpends {
            height: block.height,
            spent_count,
        });
    }
    Ok(())
}

/// One list of coins for each transaction but the coinbase, one coin for each input.
fn check_spent_coins_fit(block: &HintedBlock<'_>) -> Result<(), StepFault> {
    let transactions = &block.changes.transactions;
    let spending_transactions = transactions.get(1..).unwrap_or_default();
    let coin_lists = &block.spent_coins.transactions;
    let does_not_fit = |transaction_position| StepFault::SpentCoinsDoNotFit {
        height: block.height,
        transaction_position,
    };
    if coin_lists.len() != spending_transactions.len() {
        return Err(does_not_fit(transactions.len()));
    }
    let first_unfit = spending_transactions
        .iter()
        .zip(coin_lists)
        .position(|(transaction, coins)| transaction.spent.len() != coins.len());
    match first_unfit {
        Some(index) => Err(does_not_fit(index + 1)),
        None => Ok(()),
    }
}

/// Each coin that the block makes carries its height, and there are as many as the hints speak of. A coin that said another height
/// would pass for one of before, and a transaction could spend it before the one that makes it.
fn check_outputs_and_hints_fit(block: &HintedBlock<'_>) -> Result<(), StepFault> {
    let mut spendable_outputs = 0;
    for creation in block.coinbase_outputs.hinted_creations(block.changes) {
        if creation.coin.height != block.height {
            return Err(StepFault::ChangesOfAnotherHeight {
                height: block.height,
                changes_height: creation.coin.height,
            });
        }
        spendable_outputs += 1;
    }
    let hinted_outputs = block.hints.hinted_output_count();
    if hinted_outputs > spendable_outputs {
        return Err(StepFault::HintsDoNotFit {
            height: block.height,
            hinted_outputs,
            spendable_outputs,
        });
    }
    Ok(())
}

fn coinbase_entry(block: &HintedBlock<'_>) -> Option<CoinbaseEntry> {
    if block.coinbase_outputs == CoinbaseOutputs::Replaced {
        return None;
    }
    let first_creation = block.changes.transactions.first()?.created.first()?;
    Some(CoinbaseEntry {
        txid: first_creation.outpoint.txid,
        height: block.height,
    })
}

fn add_to(
    sum: &mut CoinSum<'_>,
    block: &HintedBlock<'_>,
    outpoint: &OutPoint,
    coin: &Coin,
) -> Result<(), StepFault> {
    sum.add(outpoint, coin)
        .map_err(|error| StepFault::HeightBeyondCode {
            height: block.height,
            coin_height: error.height,
        })
}

/// Where an input is in its block.
#[derive(Clone, Copy)]
struct InputPlace {
    transaction_position: usize,
    input_index: usize,
}

fn spend_inputs(
    block: &HintedBlock<'_>,
    hasher: &CoinHasher,
    aggregates: &mut Aggregates,
) -> Result<SpentCoins, StepFault> {
    let creating_positions = creating_positions_if_needed(block);
    let spending_transactions = block.changes.transactions.iter().enumerate().skip(1);
    let mut spent = Vec::new();
    let mut sum = CoinSum::new(hasher);
    for ((transaction_position, transaction), coins) in
        spending_transactions.zip(&block.spent_coins.transactions)
    {
        for (input_index, (outpoint, coin)) in transaction.spent.iter().zip(coins).enumerate() {
            let place = InputPlace {
                transaction_position,
                input_index,
            };
            let creating_position = creating_positions.get(outpoint).copied();
            check_coin_comes_before(block.height, place, coin, creating_position)?;
            add_to(&mut sum, block, outpoint, coin)?;
            spent.push((*outpoint, coin.clone()));
        }
    }
    aggregates.inputs = aggregates.inputs.combined_with(sum.total());
    Ok(SpentCoins {
        spent,
        replaced: Vec::new(),
    })
}

/// The transaction that creates each output of the block, when a coin given for it says that it
/// comes from this block; nothing for most blocks.
fn creating_positions_if_needed(block: &HintedBlock<'_>) -> HashMap<OutPoint, usize> {
    let mut coins = block.spent_coins.transactions.iter().flatten();
    let is_needed = coins.any(|coin| coin.height == block.height);
    let mut creating_positions = HashMap::new();
    if !is_needed {
        return creating_positions;
    }
    for (position, transaction) in block.changes.transactions.iter().enumerate() {
        for creation in &transaction.created {
            creating_positions.insert(creation.outpoint, position);
        }
    }
    creating_positions
}

/// A coin comes from an earlier block, or from an earlier transaction of this one.
fn check_coin_comes_before(
    height: u32,
    place: InputPlace,
    coin: &Coin,
    creating_position: Option<usize>,
) -> Result<(), StepFault> {
    let InputPlace {
        transaction_position,
        input_index,
    } = place;
    if coin.height > height {
        return Err(StepFault::CoinFromTheFuture {
            height,
            transaction_position,
            input_index,
            coin_height: coin.height,
        });
    }
    let is_created_before =
        creating_position.is_some_and(|position| position < transaction_position);
    if coin.height == height && !is_created_before {
        return Err(StepFault::SpentBeforeCreation {
            height,
            transaction_position,
            input_index,
        });
    }
    Ok(())
}

fn keep_or_sum_outputs(
    block: &HintedBlock<'_>,
    hasher: &CoinHasher,
    aggregates: &mut Aggregates,
) -> Result<Vec<CoinCreation>, StepFault> {
    let creations = block.coinbase_outputs.hinted_creations(block.changes);
    let mut survivors = Vec::new();
    let mut sum = CoinSum::new(hasher);
    for (position, creation) in creations.enumerate() {
        if block.hints.is_unspent(position) {
            survivors.push(creation.clone());
        } else {
            add_to(&mut sum, block, &creation.outpoint, &creation.coin)?;
        }
    }
    aggregates.outputs = aggregates.outputs.combined_with(sum.total());
    Ok(survivors)
}
