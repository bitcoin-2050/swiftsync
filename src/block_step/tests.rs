// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One block at a time: what is kept, what is summed, and each refusal.

use bitcoin2050_primitives::Hash256;
use bitcoin2050_utxo_store::{CreationRule, TransactionChanges};

use super::*;
use crate::coin_hash::{SALT_SIZE_BYTES, Salt};

const HEIGHT: u32 = 50;
const OP_RETURN_SCRIPT: [u8; 2] = [0x6a, 0x00];

fn hasher() -> CoinHasher {
    CoinHasher::new(&Salt::from_bytes([1; SALT_SIZE_BYTES]))
}

fn outpoint(txid_byte: u8, output_index: u32) -> OutPoint {
    OutPoint {
        txid: [txid_byte; 32],
        output_index,
    }
}

fn coin(height: u32, script: &[u8]) -> Coin {
    Coin {
        height,
        is_coinbase: false,
        amount_sats: 1_000,
        script_pubkey: script.to_vec().into(),
    }
}

fn creation(txid_byte: u8, output_index: u32) -> CoinCreation {
    CoinCreation {
        outpoint: outpoint(txid_byte, output_index),
        coin: coin(HEIGHT, &[0x51]),
        rule: CreationRule::MustBeNew,
    }
}

/// A block of transactions, each with what it spends and creates; the first is the coinbase.
fn block_of(transactions: Vec<(Vec<OutPoint>, Vec<CoinCreation>)>) -> BlockChanges {
    BlockChanges {
        transactions: transactions
            .into_iter()
            .map(|(spent, created)| TransactionChanges { spent, created })
            .collect(),
    }
}

fn undo_of(transactions: Vec<Vec<Coin>>) -> BlockUndo {
    BlockUndo { transactions }
}

fn unspent(indices: &[u32]) -> UnspentIndices {
    UnspentIndices::new(indices.to_vec()).unwrap()
}

fn apply(
    changes: &BlockChanges,
    spent_coins: &BlockUndo,
    unspent_indices: &[u32],
) -> Result<HintedOutcome, StepFault> {
    apply_with(
        changes,
        spent_coins,
        unspent_indices,
        CoinbaseOutputs::Spendable,
    )
}

fn apply_with(
    changes: &BlockChanges,
    spent_coins: &BlockUndo,
    unspent_indices: &[u32],
    coinbase_outputs: CoinbaseOutputs,
) -> Result<HintedOutcome, StepFault> {
    let block = HintedBlock {
        height: HEIGHT,
        changes,
        spent_coins,
        hints: &unspent(unspent_indices),
        coinbase_outputs,
    };
    apply_hints(&block, &hasher())
}

/// A coinbase of two outputs, and a transaction that spends an old coin into one output.
fn coinbase_and_spend() -> (BlockChanges, BlockUndo) {
    let changes = block_of(vec![
        (vec![], vec![creation(1, 0), creation(1, 1)]),
        (vec![outpoint(9, 0)], vec![creation(2, 0)]),
    ]);
    (changes, undo_of(vec![vec![coin(10, &[0x51])]]))
}

#[test]
fn passing_each_output_is_kept_or_summed_as_its_hint_says() {
    let (changes, spent_coins) = coinbase_and_spend();

    let outcome = apply(&changes, &spent_coins, &[0, 2]).unwrap();

    assert_eq!(outcome.survivors, [creation(1, 0), creation(2, 0)]);
    assert_eq!(outcome.spent.spent, [(outpoint(9, 0), coin(10, &[0x51]))]);
    assert_eq!(outcome.spent.replaced, []);
    let mut expected = Aggregates::ZERO;
    let digest = |outpoint, coin| hasher().digest_of(&outpoint, &coin).unwrap();
    expected.add_input(&digest(outpoint(9, 0), coin(10, &[0x51])));
    expected.add_output(&digest(outpoint(1, 1), coin(HEIGHT, &[0x51])));
    assert_eq!(outcome.aggregates, expected);
    let coinbase = CoinbaseEntry {
        txid: [1; 32],
        height: HEIGHT,
    };
    assert_eq!(outcome.coinbase, Some(coinbase));
}

/// The two sums of the block alone are then equal.
#[test]
fn passing_a_coin_created_and_spent_in_order_within_a_block_balances() {
    let changes = block_of(vec![
        (vec![], vec![creation(3, 0)]),
        (vec![outpoint(3, 0)], vec![]),
    ]);
    let spent_coins = undo_of(vec![vec![coin(HEIGHT, &[0x51])]]);

    let outcome = apply(&changes, &spent_coins, &[]).unwrap();

    assert!(outcome.aggregates.are_equal());
    assert!(!outcome.aggregates.inputs.is_zero());
    assert_eq!(outcome.survivors, []);
}

/// The coinbases that replaced the outputs of an earlier one are ordinary here: BIP457 leaves out
/// the coinbases they replaced.
#[test]
fn neutral_a_coinbase_that_may_replace_a_coin_is_ordinary() {
    let (changes, spent_coins) = coinbase_and_spend();
    let mut replacing = changes.clone();
    for creation in &mut replacing.transactions[0].created {
        creation.rule = CreationRule::MayReplaceExisting;
    }

    let ordinary = apply(&changes, &spent_coins, &[1]).unwrap();
    let outcome = apply(&replacing, &spent_coins, &[1]).unwrap();

    assert_eq!(outcome.aggregates, ordinary.aggregates);
    assert_eq!(outcome.coinbase, ordinary.coinbase);
    assert_eq!(outcome.survivors.len(), 1);
}

#[test]
fn inverse_the_outputs_of_a_replaced_coinbase_have_no_hint_and_count_for_nothing() {
    let (changes, spent_coins) = coinbase_and_spend();
    let replaced = CoinbaseOutputs::Replaced;

    let outcome = apply_with(&changes, &spent_coins, &[0], replaced).unwrap();

    assert_eq!(outcome.survivors, [creation(2, 0)]);
    assert_eq!(outcome.coinbase, None);
    assert!(outcome.aggregates.outputs.is_zero());
    assert_eq!(replaced.hinted_creations(&changes).count(), 1);
    let spendable = CoinbaseOutputs::Spendable;
    assert_eq!(spendable.hinted_creations(&changes).count(), 3);
}

#[test]
fn neutral_the_replaced_coinbases_are_two_blocks_of_mainnet_by_height_and_hash() {
    let hash_of = |display_hex: &str| {
        let mut bytes: Vec<u8> = (0..display_hex.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&display_hex[start..start + 2], 16).unwrap())
            .collect();
        bytes.reverse();
        BlockHash::from_hash(Hash256::from_bytes(bytes.try_into().unwrap()))
    };
    let first = hash_of("00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e");
    let second = hash_of("00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f");
    let cases = [
        (Network::Mainnet, 91_722, first, CoinbaseOutputs::Replaced),
        (Network::Mainnet, 91_812, second, CoinbaseOutputs::Replaced),
        (Network::Mainnet, 91_812, first, CoinbaseOutputs::Spendable),
        (Network::Mainnet, 91_842, second, CoinbaseOutputs::Spendable),
        (Network::Testnet4, 91_722, first, CoinbaseOutputs::Spendable),
        (Network::Regtest, 91_722, first, CoinbaseOutputs::Spendable),
    ];
    for (network, height, block_hash, expected) in cases {
        let outputs = CoinbaseOutputs::of_block(network, height, &block_hash);
        assert_eq!(outputs, expected, "block {height} of {network:?}");
    }
}

#[test]
fn breaking_a_hint_for_an_output_the_block_does_not_have_is_refused() {
    let (changes, spent_coins) = coinbase_and_spend();

    assert_eq!(
        apply(&changes, &spent_coins, &[3]),
        Err(StepFault::HintsDoNotFit {
            height: HEIGHT,
            hinted_outputs: 4,
            spendable_outputs: 3,
        })
    );
}

/// A block given as it is on the chain, or without the outputs that nobody can spend: the same hints,
/// the same coins kept, the same sums.
#[test]
fn neutral_the_outputs_that_nobody_can_spend_change_nothing() {
    let nobody_can_spend = |output_index, script: Vec<u8>| CoinCreation {
        coin: coin(HEIGHT, &script),
        ..creation(1, output_index)
    };
    let without = block_of(vec![(vec![], vec![creation(1, 1), creation(1, 3)])]);
    let with = block_of(vec![(
        vec![],
        vec![
            nobody_can_spend(0, OP_RETURN_SCRIPT.to_vec()),
            creation(1, 1),
            nobody_can_spend(2, vec![0x51; 10_001]),
            creation(1, 3),
        ],
    )]);

    let expected = apply(&without, &undo_of(vec![]), &[1]).unwrap();
    assert_eq!(expected.survivors, [creation(1, 3)]);
    assert_eq!(apply(&with, &undo_of(vec![]), &[1]), Ok(expected));

    let at_target = std::collections::HashSet::from([outpoint(1, 3)]);
    let file_of = |changes: &BlockChanges| {
        let mut generator = crate::HintsfileGenerator::new(1, &at_target);
        generator
            .add_block(1, changes, CoinbaseOutputs::Spendable)
            .unwrap();
        generator.finish().unwrap()
    };
    assert_eq!(file_of(&with), file_of(&without));
    assert_eq!(file_of(&with).hinted_output_count, 2);
}

/// Nothing makes the sums equal once someone says that an output that nobody can spend is spent.
#[test]
fn breaking_a_spent_op_return_output_never_balances() {
    let creating = block_of(vec![(vec![], vec![creation(1, 0)])]);
    let spending = block_of(vec![(vec![], vec![]), (vec![outpoint(1, 1)], vec![])]);
    let lie = undo_of(vec![vec![coin(HEIGHT - 1, &OP_RETURN_SCRIPT)]]);

    for unspent_indices in [&[][..], &[0]] {
        let first = apply(&creating, &undo_of(vec![]), unspent_indices).unwrap();
        let second = apply(&spending, &lie, &[]).unwrap();
        let total = first.aggregates.combined_with(second.aggregates);
        assert!(!total.are_equal());
    }
}

#[test]
fn breaking_a_coin_from_a_later_block_is_refused() {
    let (changes, _) = coinbase_and_spend();

    assert_eq!(
        apply(&changes, &undo_of(vec![vec![coin(HEIGHT + 1, &[])]]), &[]),
        Err(StepFault::CoinFromTheFuture {
            height: HEIGHT,
            transaction_position: 1,
            input_index: 0,
            coin_height: HEIGHT + 1,
        })
    );
}

/// The output is created by the spending transaction itself, by a later one, or by none.
#[test]
fn breaking_a_coin_of_the_block_not_created_before_its_spend_is_refused() {
    for creator in [1, 2, 3] {
        let mut changes = block_of(vec![
            (vec![], vec![]),
            (vec![outpoint(5, 0)], vec![]),
            (vec![], vec![]),
        ]);
        if let Some(transaction) = changes.transactions.get_mut(creator) {
            transaction.created.push(creation(5, 0));
        }
        let spent_coins = undo_of(vec![vec![coin(HEIGHT, &[0x51])], vec![]]);

        assert_eq!(
            apply(&changes, &spent_coins, &[]),
            Err(StepFault::SpentBeforeCreation {
                height: HEIGHT,
                transaction_position: 1,
                input_index: 0,
            })
        );
    }
}

#[test]
fn breaking_coins_that_do_not_fit_the_inputs_are_refused() {
    let (changes, _) = coinbase_and_spend();
    let one = || coin(10, &[]);
    let cases = [
        // No list for the second transaction, or one too many.
        (undo_of(vec![]), 2),
        (undo_of(vec![vec![one()], vec![]]), 2),
        // No coin for its input, or one too many.
        (undo_of(vec![vec![]]), 1),
        (undo_of(vec![vec![one(), one()]]), 1),
    ];
    for (spent_coins, transaction_position) in cases {
        assert_eq!(
            apply(&changes, &spent_coins, &[]),
            Err(StepFault::SpentCoinsDoNotFit {
                height: HEIGHT,
                transaction_position,
            })
        );
    }
}

/// No coin is given for the first transaction: what it spends would be in neither sum, and a chain
/// where an output that never existed is spent would be accepted.
#[test]
fn breaking_a_first_transaction_that_spends_is_refused() {
    let changes = block_of(vec![(
        vec![outpoint(9, 0), outpoint(9, 1)],
        vec![creation(1, 0)],
    )]);
    let refusal = apply(&changes, &BlockUndo::default(), &[0]).unwrap_err();
    assert_eq!(
        refusal,
        StepFault::FirstTransactionSpends {
            height: HEIGHT,
            spent_count: 2,
        }
    );
    assert_eq!(
        refusal.to_string(),
        "block 50: its first transaction spends 2 outputs, and a coinbase spends none"
    );
}

/// A block so high does not exist: the height comes from the caller, for a coin it creates.
#[test]
fn breaking_a_height_that_cannot_be_written_is_refused() {
    let height = 1 << 31;
    let mut created = creation(1, 0);
    created.coin.height = height;
    let changes = block_of(vec![(vec![], vec![created])]);
    let block = HintedBlock {
        height,
        changes: &changes,
        spent_coins: &undo_of(vec![]),
        hints: &unspent(&[]),
        coinbase_outputs: CoinbaseOutputs::Spendable,
    };

    assert_eq!(
        apply_hints(&block, &hasher()),
        Err(StepFault::HeightBeyondCode {
            height,
            coin_height: height,
        })
    );
}

/// The caller numbered the blocks from 0 on one side, and from 1 on the other: a coin spent before its block would pass.
#[test]
fn breaking_changes_made_for_another_height_are_refused() {
    let changes = block_of(vec![(vec![], vec![creation(1, 0)])]);
    let (nothing_spent, no_hint) = (undo_of(vec![]), unspent(&[]));
    let block = |height| HintedBlock {
        height,
        changes: &changes,
        spent_coins: &nothing_spent,
        hints: &no_hint,
        coinbase_outputs: CoinbaseOutputs::Spendable,
    };

    let refusal = apply_hints(&block(HEIGHT + 1), &hasher()).unwrap_err();

    assert_eq!(
        refusal,
        StepFault::ChangesOfAnotherHeight {
            height: HEIGHT + 1,
            changes_height: HEIGHT,
        }
    );
    assert_eq!(
        refusal.to_string(),
        "block 51: its changes were made for block 50"
    );
    assert!(apply_hints(&block(HEIGHT), &hasher()).is_ok());
    // The other way round: changes made for the block after.
    assert_eq!(
        apply_hints(&block(HEIGHT - 1), &hasher()),
        Err(StepFault::ChangesOfAnotherHeight {
            height: HEIGHT - 1,
            changes_height: HEIGHT,
        })
    );
}

/// The second transaction spends what the third one makes, and this one dates it from the block before: both sums would be equal, and
/// the order wrong. Wherever the coin of another height stands, it is told.
#[test]
fn breaking_one_coin_of_another_height_among_the_others_is_refused() {
    let made_later = CoinCreation {
        coin: coin(HEIGHT - 1, &[0x51]),
        ..creation(3, 0)
    };
    let changes = block_of(vec![
        (vec![], vec![creation(1, 0)]),
        (vec![outpoint(3, 0)], vec![creation(2, 0)]),
        (
            vec![outpoint(1, 0)],
            vec![creation(3, 1), made_later.clone()],
        ),
    ]);
    let spent_coins = undo_of(vec![vec![made_later.coin], vec![coin(HEIGHT, &[0x51])]]);
    assert_eq!(
        apply(&changes, &spent_coins, &[]),
        Err(StepFault::ChangesOfAnotherHeight {
            height: HEIGHT,
            changes_height: HEIGHT - 1,
        })
    );
}

#[test]
fn derived_two_coinbases_with_one_txid_are_found_in_any_order() {
    let entry = |txid_byte, height| CoinbaseEntry {
        txid: [txid_byte; 32],
        height,
    };
    let mut distinct = [entry(3, 1), entry(1, 2), entry(2, 3)];
    let mut repeated = [entry(3, 9), entry(1, 2), entry(3, 4), entry(2, 3)];

    assert_eq!(first_repeated_coinbase(&mut distinct), None);
    assert_eq!(first_repeated_coinbase(&mut repeated), Some((4, 9)));
    assert_eq!(first_repeated_coinbase(&mut []), None);
}

/// Each message names the block, and what is wrong in it.
#[test]
fn derived_messages_name_the_block_and_the_input() {
    let fault = StepFault::CoinFromTheFuture {
        height: 7,
        transaction_position: 2,
        input_index: 1,
        coin_height: 9,
    };

    assert_eq!(fault.height(), 7);
    assert_eq!(
        fault.to_string(),
        "block 7: input 1 of transaction 2 spends a coin of block 9"
    );
}
