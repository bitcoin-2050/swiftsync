// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Writes a starting corpus for the fuzz targets, from the chain of `tests/data` and from drawn
//! chains, that have every form of script.
//!
//! `cargo test --test fuzz_seeds -- --ignored` fills `fuzz/corpus/`, which Git ignores.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::path::Path;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{Cutoff, GetSpentCoins, SpentCoinsMessage, encode_block_undo};
use support::{chain_of_a_node, drawn_chain};

/// The first byte of an input of `hintsfile`: a whole file, or the list of one block.
const WHOLE_FILE: u8 = 0;

fn write_seed(target: &str, name: &str, bytes: &[u8]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fuzz/corpus/{target}"));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(name), bytes).unwrap();
}

#[test]
#[ignore = "writes into the repository; run on purpose"]
fn derived_seeds_of_every_target() {
    for (number, (_, record)) in chain_of_a_node().iter().enumerate().skip(110).take(10) {
        write_seed("undo_record", &format!("node-{number}"), record);
    }
    for seed in 0..6 {
        let chain = drawn_chain(seed);
        let file = [&[WHOLE_FILE][..], &chain.hintsfile()].concat();
        write_seed("hintsfile", &format!("file-{seed}"), &file);
        for (block, undo) in chain.undos.iter().enumerate() {
            let name = format!("{seed}-{block}");
            write_seed("undo_record", &name, &encode_block_undo(undo).unwrap());
            let block_hash = BlockHash::default();
            let answer = SpentCoinsMessage::of_block_undo(block_hash, undo, Cutoff::AllCoins);
            write_seed("spent_coins", &name, &answer.encode().unwrap());
        }
    }
    let request = GetSpentCoins {
        block_hash: BlockHash::default(),
        cutoff: Cutoff::AllCoins,
    };
    write_seed("spent_coins", "request", &request.encode());
    // The lists of BIP456: its worked example and its first vector.
    write_seed("hintsfile", "worked-example", &[1, 0x03, 0x0c, 0x0f, 0x25]);
    let vector = [1, 0x0a, 0x28, 0xb1, 0xb1, 0x01, 0x68, 0xb5, 0x0a];
    write_seed("hintsfile", "vector", &vector);
}
