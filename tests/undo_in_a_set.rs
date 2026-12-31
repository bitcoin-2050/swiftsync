// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A set of coins goes back with the undo records of its blocks: those a node wrote, those this crate
//! writes, and those of the two blocks whose coinbase replaced an earlier one. None is refused, on
//! disk nor in memory.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or index is the test failure, with its location"
)]

mod support;
mod test_folders;

use std::path::PathBuf;

use bitcoin2050_consensus::{BlockHeight, NetworkParameters, is_bip30_repeat};
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{BlockUndo, decode_block_undo, encode_block_undo};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, BlockTag, BulkLoad, Coin, CoinCreation, CreationRule, OutPoint,
    PageStoreOptions, ReferenceStore, ScriptTable, SpentCoins, TransactionChanges, UtxoStore,
};
use support::{chain_of_a_node, changes_of, drawn_chain};

/// The two blocks of mainnet that repeat an unspent coinbase, the height of the one they repeat, and
/// their hash.
const REPEATED_COINBASES: [(u32, u32, &str); 2] = [
    (
        91_842,
        91_812,
        "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
    ),
    (
        91_880,
        91_722,
        "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
    ),
];
const COINBASE_SATS: u64 = 5_000_000_000;

/// A directory removed at the end of the test.
struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _was_removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

/// An empty set of each kind, and what holds the files of the second.
fn empty_sets(label: &str) -> (Vec<Box<dyn UtxoStore>>, TestDirectory) {
    let name = format!("swiftsync-undo-{label}-{}", std::process::id());
    let directory = TestDirectory(test_folders::own_folder().join(name));
    let before_the_first_block = BlockTag {
        height: 0,
        block_hash: [0; 32],
    };
    let load = BulkLoad::create(
        &directory.0,
        ScriptTable::new(),
        before_the_first_block,
        PageStoreOptions::default(),
    );
    let (on_disk, _) = load.unwrap().finish().unwrap();
    let sets: Vec<Box<dyn UtxoStore>> = vec![Box::new(ReferenceStore::new()), Box::new(on_disk)];
    (sets, directory)
}

/// What the store needs to undo `block`: its outpoints, with the coins of the record in their order.
fn spent_coins_of(block: &BlockChanges, record: &BlockUndo) -> SpentCoins {
    let outpoints = block.transactions.iter().flat_map(|one| &one.spent);
    let coins = record.transactions.iter().flatten();
    SpentCoins {
        spent: outpoints.copied().zip(coins.cloned()).collect(),
        replaced: Vec::new(),
    }
}

/// Applies every block, then undoes them all with their records: each set is empty again, and on the
/// way back holds what it held on the way.
fn assert_goes_back(label: &str, blocks: &[BlockChanges], records: &[Vec<u8>]) {
    let (sets, _directory) = empty_sets(label);
    for mut set in sets {
        let mut counts = Vec::new();
        for block in blocks {
            counts.push(set.coin_count());
            set.apply_block(block).unwrap();
        }
        for (position, block) in blocks.iter().enumerate().rev() {
            let record = decode_block_undo(&records[position]).unwrap();
            set.undo_block(block, &spent_coins_of(block, &record))
                .unwrap_or_else(|error| panic!("{label}, block {}: {error}", position + 1));
            assert_eq!(set.coin_count(), counts[position], "{label}");
            for transaction in &block.transactions {
                for outpoint in &transaction.spent {
                    let created_here = block.transactions.iter().any(|earlier| {
                        let mut created = earlier.created.iter();
                        created.any(|creation| creation.outpoint == *outpoint)
                    });
                    let is_back = set.coin(outpoint).unwrap().is_some();
                    assert_eq!(is_back, !created_here, "{label}: {outpoint}");
                }
            }
        }
        assert_eq!(set.coin_count(), 0, "{label}");
    }
}

#[test]
fn inverse_the_chain_of_a_node_is_undone_with_its_records() {
    let mut blocks = Vec::new();
    let mut records = Vec::new();
    for (height, (block, record)) in (1..).zip(chain_of_a_node()) {
        blocks.push(changes_of(&block, height).0);
        records.push(record);
    }
    assert_goes_back("node", &blocks, &records);
}

#[test]
fn inverse_drawn_chains_are_undone_with_records_written_here() {
    for seed in 0..8 {
        let chain = drawn_chain(seed);
        let records: Vec<Vec<u8>> = chain
            .undos
            .iter()
            .map(|undo| encode_block_undo(undo).unwrap())
            .collect();
        assert_goes_back(&format!("drawn-{seed}"), &chain.blocks, &records);
    }
}

fn coinbase_at(height: u32, rule: CreationRule) -> BlockChanges {
    let coin = Coin {
        height,
        is_coinbase: true,
        amount_sats: COINBASE_SATS,
        script_pubkey: vec![0x51].into(),
    };
    let creation = CoinCreation {
        outpoint: repeated_outpoint(),
        coin,
        rule,
    };
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created: vec![creation],
        }],
    }
}

fn repeated_outpoint() -> OutPoint {
    OutPoint {
        txid: [0xd5; 32],
        output_index: 0,
    }
}

/// The two exceptions to BIP30. The record of such a block says nothing of the coin that its
/// coinbase replaced. With what the set gave, that coin comes back; with the record alone, the undo
/// is accepted all the same, and the coin is gone: so it is for nodes.
#[test]
fn neutral_the_two_repeated_coinbases_are_undone_with_or_without_the_coin_they_replaced() {
    for (height, replaced_height, block_hash) in REPEATED_COINBASES {
        let block_hash: BlockHash = block_hash.parse().unwrap();
        assert!(is_bip30_repeat(
            BlockHeight::new(height),
            &block_hash,
            &NetworkParameters::MAINNET
        ));
        let first = coinbase_at(replaced_height, CreationRule::MustBeNew);
        let repeated = coinbase_at(height, CreationRule::MayReplaceExisting);
        let record = encode_block_undo(&BlockUndo::default()).unwrap();
        let from_record = spent_coins_of(&repeated, &decode_block_undo(&record).unwrap());

        let (sets, _directory) = empty_sets(&format!("repeated-{height}"));
        for mut set in sets {
            set.apply_block(&first).unwrap();
            let replaced_coin = set.coin(&repeated_outpoint()).unwrap();
            let from_the_set = set.apply_block(&repeated).unwrap();
            assert_eq!(set.coin_count(), 1);

            set.undo_block(&repeated, &from_the_set).unwrap();
            assert_eq!(set.coin(&repeated_outpoint()).unwrap(), replaced_coin);

            set.apply_block(&repeated).unwrap();
            set.undo_block(&repeated, &from_record).unwrap();
            assert_eq!(set.coin(&repeated_outpoint()).unwrap(), None);
            assert_eq!(set.coin_count(), 0);
        }
    }
}

/// The record of the block before does not undo a block: the set says so, and is left as it was.
#[test]
fn breaking_the_record_of_another_block_is_refused() {
    let chain = drawn_chain(3);
    let position = chain
        .undos
        .iter()
        .rposition(|undo| undo.transactions.iter().any(|coins| !coins.is_empty()))
        .unwrap();
    let block = &chain.blocks[position];
    let wrong_coins = spent_coins_of(&chain.blocks[position - 1], &chain.undos[position - 1]);
    let (sets, _directory) = empty_sets("another-block");
    for mut set in sets {
        for applied in &chain.blocks[..=position] {
            set.apply_block(applied).unwrap();
        }
        let coin_count = set.coin_count();
        let refused = set.undo_block(block, &wrong_coins);
        assert!(
            matches!(refused, Err(ApplyError::UndoMismatch { .. })),
            "{refused:?}"
        );
        assert_eq!(set.coin_count(), coin_count);
        let right_coins = spent_coins_of(block, &chain.undos[position]);
        set.undo_block(block, &right_coins).unwrap();
    }
}

/// What a node writes for a block holds one coin for each output it spends: no more, no less.
#[test]
fn derived_the_records_of_a_node_hold_one_coin_for_each_spent_output() {
    for (height, (block, record)) in (1..).zip(chain_of_a_node()) {
        let (changes, _) = changes_of(&block, height);
        let undo = decode_block_undo(&record).unwrap();
        let spent_counts = changes
            .transactions
            .iter()
            .skip(1)
            .map(|one| one.spent.len());
        let coin_counts = undo.transactions.iter().map(Vec::len);
        assert!(spent_counts.eq(coin_counts), "block {height}");
    }
}
