// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every error says what went wrong and with which values, and is a standard error, so that it goes
//! through `Box<dyn Error>`.

use std::error::Error;

use bitcoin2050_compact_encoding::{OutputScriptKind, PayloadSizeMismatch};
use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};
use bitcoin2050_swiftsync::{
    CoinEncodeError, GenerationError, HeightBeyondCode, HintsfileError, IndicesError, SaltError,
    ScriptForm, SpentCoinsEncodeError, SpentCoinsError, StepFault, UndoDecodeError,
};
use bitcoin2050_utxo_store::ApplyError;

const TRAILING: DecodeError = DecodeError {
    kind: DecodeErrorKind::TrailingBytes { unread_bytes: 3 },
    position_bytes: 80,
};

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), *expected_text);
    }
}

#[test]
fn derived_a_coin_or_a_salt_refused_says_why() {
    let height = HeightBeyondCode { height: 1 << 31 };
    let height_text = "a coin of height 2147483648, above the 2147483647 that can be written";
    assert_texts(&[
        (&height, height_text),
        (&CoinEncodeError::HeightBeyondCode(height), height_text),
        (
            &CoinEncodeError::AmountAboveMaxMoney {
                amount_sats: 2_100_000_000_000_001,
            },
            "a coin of 2100000000000001 satoshis, above the 21 million coins",
        ),
        (
            &CoinEncodeError::ScriptTooLong { size_bytes: 10_001 },
            "a coin with a script of 10001 bytes, above 10000",
        ),
        #[cfg(not(windows))]
        (
            &SaltError {
                reason: "permission denied".to_owned(),
            },
            "no salt from /dev/urandom: permission denied",
        ),
        #[cfg(windows)]
        (
            &SaltError {
                reason: "permission denied".to_owned(),
            },
            "no salt from the operating system: permission denied",
        ),
    ]);
}

#[test]
fn derived_indices_refused_say_why() {
    assert_texts(&[
        (
            &IndicesError::ValueAbove32Bits { value: 1 << 32 },
            "4294967296 does not fit 32 bits",
        ),
        (
            &IndicesError::IndexAboveLimit { max_index: 111_111 },
            "output 111111, and no block has one above 111110",
        ),
        (
            &IndicesError::MoreIndicesThanPositions {
                index_count: 5,
                max_index: 3,
            },
            "5 indices from 0 to 3",
        ),
        (
            &IndicesError::NotIncreasing {
                previous: 7,
                index: 4,
            },
            "index 4 after 7",
        ),
        (
            &IndicesError::LastIndexMismatch {
                announced: 9,
                decoded: 8,
            },
            "the last index is 8, not 9",
        ),
        (
            &IndicesError::HighBitsExhausted,
            "the bits end before the last index",
        ),
        (&IndicesError::UnusedBitsSet, "unused bits are set"),
    ]);
}

#[test]
fn derived_a_hints_file_refused_says_why() {
    assert_texts(&[
        (
            &HintsfileError::Decode(TRAILING),
            "hints file: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &HintsfileError::UnknownMagic {
                found: [0, 1, 2, 0xff],
            },
            "not a hints file: it starts with [00, 01, 02, ff]",
        ),
        (
            &HintsfileError::UnsupportedVersion { found: 1 },
            "hints file of version 1, not 0",
        ),
        (
            &HintsfileError::ForAnotherHeight {
                expected: 900_000,
                found: 840_000,
            },
            "hints file for height 840000, not for 900000",
        ),
        (
            &HintsfileError::Indices {
                position_bytes: 9,
                error: IndicesError::UnusedBitsSet,
            },
            "hints file, byte 9: unused bits are set",
        ),
        (
            &HintsfileError::TrailingBytes { unread_bytes: 2 },
            "hints file: 2 bytes after the last block",
        ),
        (
            &HintsfileError::TrailingBytes { unread_bytes: 1 },
            "hints file: 1 byte after the last block",
        ),
        (
            &HintsfileError::BlockNotHinted { height: 0 },
            "the hints file says nothing of block 0",
        ),
        (
            &HintsfileError::BlockCountMismatch {
                target_height: 2,
                written_blocks: 1,
            },
            "1 block in a hints file for height 2",
        ),
    ]);
}

#[test]
fn derived_a_hints_file_not_made_says_why() {
    let set_unreadable = ApplyError::Storage {
        description: "the disk is full".to_owned(),
    };
    let set_text = format!("the set of coins: {set_unreadable}");
    assert_texts(&[
        (&GenerationError::Set(set_unreadable.clone()), &set_text),
        (
            &GenerationError::BlockOutOfOrder {
                expected: 1,
                given: 2,
            },
            "block 2 given, 1 expected",
        ),
        (
            &GenerationError::Indices(IndicesError::UnusedBitsSet),
            "unused bits are set",
        ),
        (
            &GenerationError::Hintsfile(HintsfileError::BlockNotHinted { height: 0 }),
            "the hints file says nothing of block 0",
        ),
    ]);
}

#[test]
fn derived_coins_of_a_peer_refused_say_why_and_where() {
    assert_texts(&[
        (
            &SpentCoinsError::Decode(TRAILING),
            "spent coins, byte 80: 3 unexpected trailing bytes",
        ),
        (
            &SpentCoinsError::UnknownScriptPrefix {
                prefix: 9,
                position_bytes: 41,
            },
            "spent coins, byte 41: no form of script is named 0x09",
        ),
        (
            &SpentCoinsError::Script(PayloadSizeMismatch {
                kind: OutputScriptKind::PayToPublicKeyHash,
                size_bytes: 19,
            }),
            "spent coins, 19 bytes for a script kept in 20",
        ),
        (
            &SpentCoinsError::NonCanonicalScript {
                form: ScriptForm::PayToKeyHash,
                position_bytes: 41,
            },
            "spent coins, byte 41: a script sent whole, that has the form PayToKeyHash",
        ),
        (
            &SpentCoinsError::ScriptTooLong {
                size_bytes: 10_001,
                position_bytes: 42,
            },
            "spent coins, byte 42: a script of 10001 bytes",
        ),
        (
            &SpentCoinsError::AmountOutOfRange {
                compressed: 21_000_010,
                position_bytes: 43,
            },
            "spent coins, byte 43: an amount above 21 million coins (compressed: 21000010)",
        ),
        (
            &SpentCoinsError::CoinCountAboveLimit { coin_count: 24_391 },
            "spent coins, 24391 coins, and a block spends 24390",
        ),
        (
            &SpentCoinsError::InputIndexAboveLimit {
                input_index: 24_390,
                position_bytes: 33,
            },
            "spent coins, byte 33: input 24390, which no block has",
        ),
        (
            &SpentCoinsError::InputIndexNotIncreasing {
                previous_index: 4,
                input_index: 3,
                position_bytes: 44,
            },
            "spent coins, byte 44: input 3 after 4",
        ),
    ]);
}

#[test]
fn derived_coins_not_written_for_a_peer_say_why() {
    assert_texts(&[
        (
            &SpentCoinsEncodeError::Coin(CoinEncodeError::ScriptTooLong { size_bytes: 10_001 }),
            "a coin with a script of 10001 bytes, above 10000",
        ),
        (
            &SpentCoinsEncodeError::InputIndexAboveLimit {
                input_index: 24_390,
            },
            "a coin for input 24390, which no block has",
        ),
        (
            &SpentCoinsEncodeError::InputIndexNotIncreasing {
                previous_index: 4,
                input_index: 3,
            },
            "a coin for input 3 after the one for input 4",
        ),
    ]);
}

#[test]
fn derived_an_undo_record_refused_says_why_and_where() {
    assert_texts(&[
        (
            &UndoDecodeError::EndsEarly { position_bytes: 4 },
            "undo record, byte 4: it ends inside a value",
        ),
        (
            &UndoDecodeError::Decode(TRAILING),
            "undo record, byte 80: 3 unexpected trailing bytes",
        ),
        (
            &UndoDecodeError::TransactionCountAboveBound {
                transaction_count: 100_001,
            },
            "undo record, 100001 transactions, and a block holds 100000",
        ),
        (
            &UndoDecodeError::InputCountAboveBound {
                input_count: 24_391,
            },
            "undo record, 24391 coins, and a block spends 24390",
        ),
        (
            &UndoDecodeError::NumberTooLarge { position_bytes: 2 },
            "undo record, byte 2: a number too large",
        ),
        (
            &UndoDecodeError::NonZeroVersion { position_bytes: 3 },
            "undo record, byte 3: a version that is not 0",
        ),
        (
            &UndoDecodeError::AmountOutOfRange {
                position_bytes: 3,
                compressed: 21_000_010,
            },
            "undo record, byte 3: an amount above 21 million coins (compressed: 21000010)",
        ),
        (
            &UndoDecodeError::ScriptTooLong {
                position_bytes: 4,
                size_bytes: 10_001,
            },
            "undo record, byte 4: a script of 10001 bytes",
        ),
        (
            &UndoDecodeError::KeyNotOnCurve { position_bytes: 4 },
            "undo record, byte 4: a key on no point of the curve",
        ),
        (
            &UndoDecodeError::NonCanonicalScript { position_bytes: 4 },
            "undo record, byte 4: a script written whole, that has a short form",
        ),
    ]);
}

#[test]
fn derived_a_block_that_stops_the_validation_says_why() {
    let height = 840_000;
    assert_texts(&[
        (
            &StepFault::FirstTransactionSpends {
                height,
                spent_count: 2,
            },
            "block 840000: its first transaction spends 2 outputs, and a coinbase spends none",
        ),
        (
            &StepFault::SpentCoinsDoNotFit {
                height,
                transaction_position: 5,
            },
            "block 840000: the coins given do not fit transaction 5",
        ),
        (
            &StepFault::HintsDoNotFit {
                height,
                hinted_outputs: 8,
                spendable_outputs: 7,
            },
            "block 840000: hints for 8 outputs, and it has 7",
        ),
        (
            &StepFault::CoinFromTheFuture {
                height,
                transaction_position: 5,
                input_index: 1,
                coin_height: 840_001,
            },
            "block 840000: input 1 of transaction 5 spends a coin of block 840001",
        ),
        (
            &StepFault::SpentBeforeCreation {
                height,
                transaction_position: 5,
                input_index: 1,
            },
            "block 840000: input 1 of transaction 5 spends a coin that no transaction before it \
             creates",
        ),
        (
            &StepFault::HeightBeyondCode {
                height,
                coin_height: 1 << 31,
            },
            "block 840000: a coin of height 2147483648",
        ),
    ]);
}
