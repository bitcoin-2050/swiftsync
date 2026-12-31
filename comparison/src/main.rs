// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time to read and write hints files, by this crate and by `hintsfile`, then the time of
//! what only this crate does, on one thread: `cargo run --release --manifest-path
//! comparison/Cargo.toml`.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose own data does not read must stop, not measure nothing"
)]

mod alternated;

use std::hint::black_box;

use alternated::{compare, measure, print_table_header};
use bitcoin2050_primitives::{BlockHash, Sha256};
use bitcoin2050_swiftsync::{
    BlockUndo, CoinHasher, CoinbaseOutputs, Cutoff, HintedBlock, ListHasher, SALT_SIZE_BYTES, Salt,
    SharedSecret, SpentCoinsMessage, UnspentIndices, apply_hints,
};
use bitcoin2050_swiftsync_comparison::{
    drawn_lists, read_with_ours, read_with_theirs, sum_by_hand, sum_with_ours, write_with_ours,
    write_with_theirs,
};
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges,
};
use sha2::Digest as _;

const BLOCK_COUNT: u32 = 100_000;
/// The inputs of a full block of today, and its outputs.
const INPUT_COUNT: u32 = 6_000;
const HEIGHT: u32 = 900_000;
/// The rows of a table, and the bytes of each.
const LINE_COUNT: u32 = 100_000;
const LINE_BYTES: usize = 40;

fn main() {
    let lists = drawn_lists(BLOCK_COUNT);
    let our_lists: Vec<UnspentIndices> = lists
        .iter()
        .cloned()
        .map(|list| UnspentIndices::new(list).unwrap())
        .collect();
    let file = write_with_ours(&our_lists).unwrap();
    print_table_header();
    compare(
        "Read the hints of 100,000 blocks",
        || read_with_ours(black_box(&file), look_at).unwrap(),
        "hintsfile",
        || read_with_theirs(black_box(&file), look_at).unwrap(),
    );
    compare(
        "Write them",
        || write_with_ours(black_box(&our_lists)).unwrap(),
        "hintsfile",
        || write_with_theirs(black_box(&lists)).unwrap(),
    );
    measure_a_block();
    measure_a_list();
}

/// What each side does of two lists that are compared.
fn measure_a_list() {
    let secret = [0x5a; SALT_SIZE_BYTES];
    let hasher = ListHasher::new(&SharedSecret::from_bytes(secret));
    let lines: Vec<String> = (0..LINE_COUNT)
        .map(|number| format!("{number:<LINE_BYTES$}"))
        .collect();
    let after_secret = sha2::Sha256::new_with_prefix(secret);
    compare(
        "Add up a list of 100,000 lines of 40 bytes",
        || sum_with_ours(&hasher, black_box(&lines)).to_bytes(),
        "sha2, by hand",
        || sum_by_hand(&after_secret, black_box(&lines)),
    );
}

fn measure_a_block() {
    let (changes, spent_coins) = full_block();
    // One output in ten is still unspent.
    let hints = UnspentIndices::new((0..INPUT_COUNT).step_by(10).collect()).unwrap();
    let hasher = CoinHasher::new(&Salt::from_operating_system().unwrap());
    measure("Apply the hints to a block of 6,000 inputs", || {
        let block = HintedBlock {
            height: HEIGHT,
            changes: black_box(&changes),
            spent_coins: &spent_coins,
            hints: &hints,
            coinbase_outputs: CoinbaseOutputs::Spendable,
        };
        apply_hints(&block, &hasher).unwrap()
    });
    let block_hash = BlockHash::default();
    let answer = SpentCoinsMessage::of_block_undo(block_hash, &spent_coins, Cutoff::AllCoins);
    let message = answer.encode().unwrap();
    measure("Read the coins that a block spends, from a peer", || {
        SpentCoinsMessage::decode(black_box(&message)).unwrap()
    });
}

/// The least a caller does with a list.
fn look_at(list: &[u32]) {
    black_box(list);
}

/// Three thousand transactions of two inputs and two outputs, on scripts of today.
fn full_block() -> (BlockChanges, BlockUndo) {
    let mut changes = BlockChanges {
        transactions: vec![TransactionChanges::default()],
    };
    let mut spent_coins = BlockUndo::default();
    for number in 0..INPUT_COUNT / 2 {
        let spent = [0, 1].map(|index| outpoint(0x1_0000 + number, index));
        let created = [0, 1].map(|index| CoinCreation {
            outpoint: outpoint(number, index),
            coin: coin(HEIGHT, number),
            rule: CreationRule::MustBeNew,
        });
        changes.transactions.push(TransactionChanges {
            spent: spent.to_vec(),
            created: created.to_vec(),
        });
        let coins = [1, 2].map(|age| coin(HEIGHT - age * 1_000, number));
        spent_coins.transactions.push(coins.to_vec());
    }
    (changes, spent_coins)
}

fn outpoint(number: u32, output_index: u32) -> OutPoint {
    OutPoint {
        txid: Sha256::digest(&number.to_le_bytes()),
        output_index,
    }
}

fn coin(height: u32, number: u32) -> Coin {
    let hash = Sha256::digest(&number.to_be_bytes());
    let mut script_pubkey = vec![0x00, 0x14];
    script_pubkey.extend(hash.iter().take(20));
    Coin {
        height,
        is_coinbase: false,
        amount_sats: u64::from(number) * 1_000,
        script_pubkey: script_pubkey.into(),
    }
}
