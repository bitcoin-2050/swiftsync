// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The blocks and the undo records of a node, from the first block of its chain to the last.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

mod support;

use std::collections::HashMap;
use std::num::NonZeroU32;

use bitcoin2050_primitives::{BlockHash, BlockView};
use bitcoin2050_swiftsync::{
    BlockUndo, Cutoff, OutPoint, SpentCoinsMessage, decode_block_undo, encode_block_undo,
};
use support::{Chain, Refusal, are_the_coins_of, chain_of_a_node, changes_of};

/// The last block of the chain, as the node gave it.
const LAST_BLOCK: &str = "6a8454b4df0c9149b7d1b08768f8f2c3713467e4e22905457712429d93faf33b";

/// The chain with the coins that the node wrote, not those found by looking the inputs up.
fn chain_with_the_coins_of_the_node() -> Chain {
    let records = chain_of_a_node();
    let blocks = (1..)
        .zip(&records)
        .map(|(height, (block, _))| changes_of(block, height).0)
        .collect();
    let undos = records
        .iter()
        .map(|(_, undo)| decode_block_undo(undo).unwrap())
        .collect();
    Chain {
        undos,
        ..Chain::of_valid_blocks(blocks)
    }
}

#[test]
fn passing_the_chain_of_a_node_is_accepted_with_its_final_set() {
    let chain = chain_with_the_coins_of_the_node();

    let survivors = chain.validate(&chain.hintsfile()).unwrap();

    assert!(are_the_coins_of(&survivors, &chain.final_set));
}

/// The records of the node hold the coins that looking up each input finds.
#[test]
fn derived_the_records_hold_the_coins_of_the_inputs() {
    let chain = chain_with_the_coins_of_the_node();
    let looked_up = Chain::of_valid_blocks(chain.blocks.clone());

    assert_eq!(chain.undos, looked_up.undos);
    let spent_count: usize = chain
        .undos
        .iter()
        .flat_map(|undo| &undo.transactions)
        .map(Vec::len)
        .sum();
    assert_eq!(spent_count, 1_762);
}

#[test]
fn inverse_the_coins_written_again_give_the_bytes_of_the_node() {
    for (_, record) in chain_of_a_node() {
        let undo = decode_block_undo(&record).unwrap();
        assert_eq!(encode_block_undo(&undo).unwrap(), record);
    }
}

/// From the files of a node to a peer: the record, the message, and the coins again.
#[test]
fn inverse_the_coins_sent_to_a_peer_are_those_of_the_record() {
    let mut last_hash = String::new();
    for (height, (block, record)) in (1..).zip(chain_of_a_node()) {
        let (_, block_hash) = changes_of(&block, height);
        let undo = decode_block_undo(&record).unwrap();
        let answer = SpentCoinsMessage::of_block_undo(block_hash, &undo, Cutoff::AllCoins);

        let received = SpentCoinsMessage::decode(&answer.encode().unwrap()).unwrap();

        assert_eq!(received.block_hash, block_hash);
        let coins = received.coins.into_iter().map(|spent| spent.coin);
        assert!(coins.eq(undo.transactions.into_iter().flatten()));
        last_hash = block_hash.to_string();
    }
    assert_eq!(last_hash, LAST_BLOCK);
}

/// The coins of the block before, given for another: nothing fits.
#[test]
fn breaking_the_records_of_other_blocks_are_refused() {
    let mut chain = chain_with_the_coins_of_the_node();
    let hintsfile = chain.hintsfile();
    chain.undos.rotate_right(1);

    let refusal = chain.validate(&hintsfile).unwrap_err();

    assert!(matches!(refusal, Refusal::Step(_)), "{refusal:?}");
}

#[test]
fn neutral_a_block_that_spends_nothing_has_nothing_to_send() {
    let (_, first_record) = chain_of_a_node().swap_remove(0);

    assert_eq!(decode_block_undo(&first_record), Ok(BlockUndo::default()));
}

/// The answer of a peer, put back transaction by transaction: the record of the node. An answer for another block, with
/// a coin less, a coin more, or without the recent ones, does not fit.
#[test]
fn passing_an_answer_becomes_the_coins_of_each_transaction() {
    let mut spending_blocks = 0;
    for (height, (bytes, record)) in (1..).zip(chain_of_a_node()) {
        let block = BlockView::decode_exact(&bytes).unwrap();
        let (_, block_hash) = changes_of(&bytes, height);
        let undo = decode_block_undo(&record).unwrap();
        let answer = SpentCoinsMessage::of_block_undo(block_hash, &undo, Cutoff::AllCoins);
        assert_eq!(answer.clone().into_undo_of(&block), Some(undo));

        let Some(first) = answer.coins.first().cloned() else {
            continue;
        };
        spending_blocks += 1;
        let mut of_another_block = answer.clone();
        of_another_block.block_hash = BlockHash::default();
        assert_eq!(of_another_block.into_undo_of(&block), None);
        let mut without_the_first = answer.clone();
        without_the_first.coins.remove(0);
        assert_eq!(without_the_first.into_undo_of(&block), None);
        let mut with_a_hole = answer.clone();
        with_a_hole.coins.last_mut().unwrap().input_index += 1;
        assert_eq!(with_a_hole.into_undo_of(&block), None);
        let mut with_one_more = answer;
        with_one_more.coins.push(first);
        assert_eq!(with_one_more.into_undo_of(&block), None);
    }
    assert!(spending_blocks > 10, "{spending_blocks}");
}

/// A client that kept the coins of the last blocks asks for the older ones alone, and puts both together.
#[test]
fn inverse_the_recent_coins_of_the_client_complete_the_answer() {
    let (mut own_coins, mut completed) = (HashMap::new(), 0);
    for (height, (bytes, record)) in (1..).zip(chain_of_a_node()) {
        let block = BlockView::decode_exact(&bytes).unwrap();
        let (changes, block_hash) = changes_of(&bytes, height);
        for creation in changes.transactions.iter().flat_map(|each| &each.created) {
            own_coins.insert(creation.outpoint, creation.coin.clone());
        }
        let undo = decode_block_undo(&record).unwrap();
        let recent = height.saturating_sub(20).max(1);
        let cutoff = Cutoff::CreatedBefore(NonZeroU32::new(recent).unwrap());
        let answer = SpentCoinsMessage::of_block_undo(block_hash, &undo, cutoff);

        let is_partial = answer.clone().into_undo_of(&block).is_none();
        completed += u32::from(is_partial);
        let own_coin = |outpoint: &OutPoint| {
            let coin = own_coins.get(outpoint)?;
            assert!(coin.height >= recent, "the answer has this one");
            Some(coin.clone())
        };
        assert_eq!(answer.clone().into_undo_with(&block, own_coin), Some(undo));
        let nothing_kept = answer.into_undo_with(&block, |_| None);
        assert_eq!(nothing_kept.is_none(), is_partial);
    }
    assert!(completed > 10, "{completed}");
}
