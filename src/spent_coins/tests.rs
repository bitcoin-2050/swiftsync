// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The two messages, the vectors of BIP455, and the exact refusal of what no honest peer sends.

use bitcoin2050_compact_encoding::compress_amount;
use bitcoin2050_primitives::DecodeErrorKind;

use super::*;
use crate::coin_code::HeightBeyondCode;
use crate::writable_coin::CoinEncodeError;

const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;
/// The bytes before the coins of an answer with fewer than 253 of them: the hash and the count.
const ANSWER_HEADER_SIZE_BYTES: usize = 33;
/// An empty script sent whole, and an amount of one satoshi.
const EMPTY_SCRIPT: [u8; 2] = [0x00, 0x00];
const ONE_SATOSHI: [u8; 1] = [0x01];
/// The code of a coin of height 10, not of a coinbase.
const CODE: u32 = 20;

fn block_hash(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

fn coin(height: u32, is_coinbase: bool, amount_sats: u64, script_pubkey: &[u8]) -> Coin {
    Coin {
        height,
        is_coinbase,
        amount_sats,
        script_pubkey: script_pubkey.to_vec().into(),
    }
}

/// A coin of each usual script, every other one of a coinbase, for one input in three.
fn sample_answer() -> SpentCoinsMessage {
    let scripts = [
        [&[0x76, 0xa9, 0x14][..], &[0x11; 20], &[0x88, 0xac]].concat(),
        [&[0xa9, 0x14][..], &[0x22; 20], &[0x87]].concat(),
        [&[0x51, 0x20][..], &[0x33; 32]].concat(),
        [&[0x00, 0x14][..], &[0x44; 20]].concat(),
        [&[0x00, 0x20][..], &[0x55; 32]].concat(),
        [&[0x21, 0x02][..], &[0x66; 32], &[0xac]].concat(),
        [&[0x21, 0x03][..], &[0x77; 32], &[0xac]].concat(),
        [&[0x41, 0x04][..], &[0x88; 64], &[0xac]].concat(),
        vec![0x51],
    ];
    let coins = (0_u32..)
        .zip(&scripts)
        .map(|(number, script)| SpentCoin {
            input_index: number * 3,
            coin: coin(
                1_000 + number,
                number % 2 == 0,
                50_000 + u64::from(number),
                script,
            ),
        })
        .collect();
    SpentCoinsMessage {
        block_hash: block_hash(7),
        coins,
    }
}

/// An answer that announces `coin_count` coins, with `coins` after.
fn answer_of(coin_count: u64, coins: &[u8]) -> Vec<u8> {
    let mut message = vec![0x01; 32];
    write_compact_size(&mut message, coin_count);
    message.extend_from_slice(coins);
    message
}

/// The bytes of a coin, its script with its prefix and its amount as given.
fn coin_bytes(input_index: u32, script: &[u8], amount: &[u8]) -> Vec<u8> {
    [
        &input_index.to_le_bytes()[..],
        &CODE.to_le_bytes(),
        script,
        amount,
    ]
    .concat()
}

fn refusal_of(message: &[u8]) -> SpentCoinsError {
    SpentCoinsMessage::decode(message).unwrap_err()
}

#[test]
fn passing_an_answer_reads_back_coin_for_coin() {
    let answer = sample_answer();

    let message = answer.encode().unwrap();

    assert_eq!(SpentCoinsMessage::decode(&message), Ok(answer));
}

/// The order of the fields in BIP455: input, code, script, amount.
#[test]
fn derived_an_answer_is_the_one_of_the_bip_byte_for_byte() {
    let answer = SpentCoinsMessage {
        block_hash: block_hash(1),
        coins: vec![SpentCoin {
            input_index: 2,
            coin: coin(10, true, 5_000_000_000, &[0x6a]),
        }],
    };

    let coin = [2, 0, 0, 0, 21, 0, 0, 0, 0x00, 0x01, 0x6a, 50];
    assert_eq!(answer.encode().unwrap(), answer_of(1, &coin));
}

/// The vectors of BIP455 (`bip-0455/test_vectors/compressed_amount.json`).
#[test]
fn derived_amounts_are_compressed_as_in_the_vectors_of_the_bip() {
    let vectors: [(u64, u64); 6] = [
        (0, 0x0),
        (1, 0x1),
        (1_000_000, 0x7),
        (100_000_000, 0x9),
        (5_000_000_000, 0x32),
        (MAX_MONEY_SATS, 0x0140_6f40),
    ];
    for (amount_sats, compressed) in vectors {
        let mut bytes = Vec::new();
        write_compact_size(&mut bytes, compressed);

        assert_eq!(compress_amount(amount_sats), Ok(compressed));
        assert_eq!(read_amount(&mut ByteReader::new(&bytes)), Ok(amount_sats));
    }
}

#[test]
fn inverse_a_request_reads_back_for_every_cutoff() {
    for cutoff in [0, 1, 935_000, u32::MAX].map(Cutoff::from_raw) {
        let request = GetSpentCoins {
            block_hash: block_hash(9),
            cutoff,
        };

        let message = request.encode();

        assert_eq!(message.len(), 36);
        assert_eq!(GetSpentCoins::decode(&message), Ok(request));
    }
}

#[test]
fn passing_as_many_coins_as_a_block_spends_read_back() {
    let last_input = u32::try_from(MAX_SPENT_COINS_PER_BLOCK).unwrap();
    let coins = (0..last_input).map(|input_index| SpentCoin {
        input_index,
        coin: coin(1, false, 1, &[]),
    });
    let answer = SpentCoinsMessage {
        block_hash: block_hash(4),
        coins: coins.collect(),
    };

    let message = answer.encode().unwrap();

    assert_eq!(SpentCoinsMessage::decode(&message), Ok(answer));
}

/// The sizes the memory is set aside by.
#[test]
fn derived_a_request_and_the_smallest_coin_have_the_sizes_announced() {
    let request = GetSpentCoins {
        block_hash: block_hash(9),
        cutoff: Cutoff::AllCoins,
    };
    let smallest_coin = coin_bytes(0, &EMPTY_SCRIPT, &ONE_SATOSHI);

    assert_eq!(request.encode().len(), REQUEST_SIZE_BYTES);
    assert_eq!(smallest_coin.len(), MIN_COIN_SIZE_BYTES);
}

fn undo_of_three_coins() -> BlockUndo {
    BlockUndo {
        transactions: vec![
            vec![coin(5, false, 1, &[0x51]), coin(9, false, 2, &[0x52])],
            vec![coin(10, true, 3, &[0x53])],
        ],
    }
}

#[test]
fn neutral_a_cutoff_of_zero_keeps_every_coin_and_another_only_the_older_ones() {
    let inputs_of = |cutoff| {
        let undo = undo_of_three_coins();
        let answer = SpentCoinsMessage::of_block_undo(block_hash(2), &undo, cutoff);
        let inputs: Vec<u32> = answer.coins.iter().map(|spent| spent.input_index).collect();
        inputs
    };

    assert_eq!(Cutoff::from_raw(0), Cutoff::AllCoins);
    assert_eq!(inputs_of(Cutoff::from_raw(0)), [0, 1, 2]);
    assert_eq!(inputs_of(Cutoff::from_raw(10)), [0, 1]);
    assert_eq!(inputs_of(Cutoff::from_raw(9)), [0]);
}

/// The inputs keep their number when a coin before them is not asked for.
#[test]
fn neutral_a_coin_left_out_does_not_change_the_number_of_the_others() {
    let coins = [coin(12, false, 1, &[]), coin(3, false, 2, &[])];

    let answer = SpentCoinsMessage::of_spent_coins(block_hash(2), &coins, Cutoff::from_raw(10));

    assert_eq!(answer.coins.len(), 1);
    assert_eq!(answer.coins[0].input_index, 1);
}

#[test]
fn derived_an_answer_from_one_list_is_the_one_from_the_transactions() {
    let undo = undo_of_three_coins();
    let one_list: Vec<Coin> = undo.transactions.iter().flatten().cloned().collect();

    for cutoff in [Cutoff::from_raw(0), Cutoff::from_raw(10)] {
        let by_transactions = SpentCoinsMessage::of_block_undo(block_hash(2), &undo, cutoff);
        let from_one_list = SpentCoinsMessage::of_spent_coins(block_hash(2), &one_list, cutoff);

        assert_eq!(from_one_list, by_transactions);
        assert_eq!(from_one_list.encode(), by_transactions.encode());
    }
}

#[test]
fn derived_the_names_types_and_feature_are_those_of_the_bip() {
    assert_eq!(GET_SPENT_COINS_COMMAND, "getbspent");
    assert_eq!(SPENT_COINS_COMMAND, "bspent");
    assert_eq!(GET_SPENT_COINS_MESSAGE_TYPE, 38);
    assert_eq!(SPENT_COINS_MESSAGE_TYPE, 39);
    assert_eq!(SPENT_COINS_FEATURE_ID, b"blockspentcoinsv1");
    assert_eq!(SPENT_COINS_FEATURE_DATA, [0x00]);
}

#[test]
fn breaking_a_script_sent_whole_that_has_a_short_form_is_refused_with_its_form() {
    let script = [
        &[0x00, 25, 0x76, 0xa9, 0x14][..],
        &[0x11; 20],
        &[0x88, 0xac],
    ]
    .concat();
    let message = answer_of(1, &coin_bytes(0, &script, &ONE_SATOSHI));

    assert_eq!(
        refusal_of(&message),
        SpentCoinsError::NonCanonicalScript {
            form: ScriptForm::PayToKeyHash,
            position_bytes: 41,
        }
    );
}

#[test]
fn breaking_a_form_of_script_not_in_the_bip_is_refused() {
    let message = answer_of(1, &coin_bytes(0, &[0x09; 33], &ONE_SATOSHI));

    assert_eq!(
        refusal_of(&message),
        SpentCoinsError::UnknownScriptPrefix {
            prefix: 0x09,
            position_bytes: 41,
        }
    );
}

#[test]
fn breaking_a_script_too_long_is_refused_before_its_bytes() {
    let mut script = vec![0x00];
    write_compact_size(&mut script, 10_001);

    assert_eq!(
        refusal_of(&answer_of(1, &coin_bytes(0, &script, &[]))),
        SpentCoinsError::ScriptTooLong {
            size_bytes: 10_001,
            position_bytes: 42,
        }
    );
}

/// One satoshi above 21 million coins, a number past 64 bits, and one that would wrap to about
/// three coins in arithmetic on 64 bits.
#[test]
fn breaking_an_amount_above_21_million_coins_is_refused() {
    let last_digits = (MAX_MONEY_SATS + 1) % 10;
    let one_satoshi_more = 1 + 10 * (9 * ((MAX_MONEY_SATS + 1) / 10) + last_digits - 1);
    let wrapping_to_three_coins = 1 + 10 * (18_446_744_074 - 1) + 9;
    for compressed in [one_satoshi_more, u64::MAX, wrapping_to_three_coins] {
        let mut amount = Vec::new();
        write_compact_size(&mut amount, compressed);

        assert_eq!(
            refusal_of(&answer_of(1, &coin_bytes(0, &EMPTY_SCRIPT, &amount))),
            SpentCoinsError::AmountOutOfRange {
                compressed,
                position_bytes: 43,
            }
        );
    }
}

#[test]
fn breaking_coins_not_in_the_order_of_their_inputs_are_refused() {
    for second_index in [4, 3] {
        let coins = [
            coin_bytes(4, &EMPTY_SCRIPT, &ONE_SATOSHI),
            coin_bytes(second_index, &EMPTY_SCRIPT, &ONE_SATOSHI),
        ];

        assert_eq!(
            refusal_of(&answer_of(2, &coins.concat())),
            SpentCoinsError::InputIndexNotIncreasing {
                previous_index: 4,
                input_index: second_index,
                position_bytes: 44,
            }
        );
    }
}

#[test]
fn breaking_more_coins_than_a_block_spends_is_refused_before_allocation() {
    let coin_count = MAX_SPENT_COINS_PER_BLOCK + 1;

    assert_eq!(
        refusal_of(&answer_of(coin_count, &[])),
        SpentCoinsError::CoinCountAboveLimit { coin_count }
    );
}

#[test]
fn breaking_an_input_that_no_block_has_is_refused() {
    let input_index = u32::try_from(MAX_SPENT_COINS_PER_BLOCK).unwrap();
    let message = answer_of(1, &coin_bytes(input_index, &EMPTY_SCRIPT, &ONE_SATOSHI));

    assert_eq!(
        refusal_of(&message),
        SpentCoinsError::InputIndexAboveLimit {
            input_index,
            position_bytes: ANSWER_HEADER_SIZE_BYTES,
        }
    );
}

#[test]
fn breaking_an_answer_cut_anywhere_ends_early() {
    let message = sample_answer().encode().unwrap();

    for size_bytes in 0..message.len() {
        let refusal = refusal_of(&message[..size_bytes]);
        assert!(
            matches!(
                refusal,
                SpentCoinsError::Decode(DecodeError {
                    kind: DecodeErrorKind::UnexpectedEnd { .. },
                    ..
                })
            ),
            "cut at {size_bytes}: {refusal:?}"
        );
    }
}

#[test]
fn breaking_bytes_after_the_last_coin_are_refused() {
    let mut message = sample_answer().encode().unwrap();
    let position_bytes = message.len();
    message.push(0x00);

    assert_eq!(
        refusal_of(&message),
        SpentCoinsError::Decode(DecodeError {
            kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            position_bytes,
        })
    );
}

#[test]
fn breaking_a_count_not_in_its_shortest_form_is_refused() {
    let mut message = vec![0x01; 32];
    message.extend_from_slice(&[0xfd, 0x01, 0x00]);

    assert_eq!(
        refusal_of(&message),
        SpentCoinsError::Decode(DecodeError {
            kind: DecodeErrorKind::NonCanonicalCompactSize { value: 1 },
            position_bytes: 32,
        })
    );
}

#[test]
fn breaking_a_request_without_exactly_36_bytes_is_refused() {
    let request = GetSpentCoins {
        block_hash: block_hash(3),
        cutoff: Cutoff::AllCoins,
    };
    let mut message = request.encode();
    let too_short = GetSpentCoins::decode(&message[..35]);
    message.push(0);

    assert_eq!(
        too_short,
        Err(SpentCoinsError::Decode(DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 4,
                available_bytes: 3,
            },
            position_bytes: 32,
        }))
    );
    assert_eq!(
        GetSpentCoins::decode(&message),
        Err(SpentCoinsError::Decode(DecodeError {
            kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            position_bytes: 36,
        }))
    );
}

#[test]
fn breaking_a_coin_no_node_holds_is_not_sent() {
    let refusal_of = |coin| {
        let coins = vec![SpentCoin {
            input_index: 0,
            coin,
        }];
        let answer = SpentCoinsMessage {
            block_hash: block_hash(1),
            coins,
        };
        answer.encode().unwrap_err()
    };
    let height = 1 << 31;
    let amount_sats = MAX_MONEY_SATS + 1;

    assert_eq!(
        refusal_of(coin(height, false, 1, &[])),
        CoinEncodeError::HeightBeyondCode(HeightBeyondCode { height }).into()
    );
    assert_eq!(
        refusal_of(coin(1, false, amount_sats, &[])),
        CoinEncodeError::AmountAboveMaxMoney { amount_sats }.into()
    );
    assert_eq!(
        refusal_of(coin(1, false, 1, &[0x51; 10_001])),
        CoinEncodeError::ScriptTooLong { size_bytes: 10_001 }.into()
    );
}

/// What a peer would refuse to read is not written, and what is written is read back: the two follow
/// one rule.
#[test]
fn breaking_coins_that_no_peer_would_read_are_not_sent() {
    let answer_for = |input_indices: &[u32]| {
        let coins = input_indices.iter().map(|input_index| SpentCoin {
            input_index: *input_index,
            coin: coin(1, false, 1, &[0x51]),
        });
        SpentCoinsMessage {
            block_hash: block_hash(1),
            coins: coins.collect(),
        }
    };
    for (previous_index, input_index) in [(5, 5), (5, 4), (5, 0)] {
        assert_eq!(
            answer_for(&[2, previous_index, input_index]).encode(),
            Err(SpentCoinsEncodeError::InputIndexNotIncreasing {
                previous_index,
                input_index,
            })
        );
    }
    let last_input = u32::try_from(MAX_SPENT_COINS_PER_BLOCK).unwrap() - 1;
    assert_eq!(
        answer_for(&[last_input + 1]).encode(),
        Err(SpentCoinsEncodeError::InputIndexAboveLimit {
            input_index: last_input + 1,
        })
    );
    let widest = answer_for(&[0, last_input]);
    assert_eq!(
        SpentCoinsMessage::decode(&widest.encode().unwrap()),
        Ok(widest)
    );
}
