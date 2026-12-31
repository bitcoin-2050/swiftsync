// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An undo record from arbitrary bytes: it never panics, and a record that is accepted is written
//! again to the same bytes, and sent to a peer without a loss.

#![no_main]

use bitcoin2050_swiftsync::{
    Cutoff, SpentCoinsError, SpentCoinsMessage, decode_block_undo, encode_block_undo,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(undo) = decode_block_undo(bytes) else {
        return;
    };
    assert_eq!(encode_block_undo(&undo).as_deref(), Ok(bytes));

    let block_hash = bitcoin2050_primitives::BlockHash::default();
    let answer = SpentCoinsMessage::of_block_undo(block_hash, &undo, Cutoff::AllCoins);
    let received = answer
        .encode()
        .map(|message| SpentCoinsMessage::decode(&message));
    assert_eq!(received, Ok(Ok::<_, SpentCoinsError>(answer)));
});
