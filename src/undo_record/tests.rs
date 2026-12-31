// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every form of script a node writes, the exact round trip, and the exact refusal of what no node
//! writes.

use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};

use super::*;
use crate::coin_code::HeightBeyondCode;

const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;
/// The generator of the curve, uncompressed (SEC 2, section 2.4.1). Its y is even.
const GENERATOR: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
    0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4,
    0xb8,
];
/// The start of a record of one transaction and one coin of height 0: two counts, the code.
const ONE_COIN: [u8; 3] = [0x01, 0x01, 0x00];

fn coin(height: u32, is_coinbase: bool, amount_sats: u64, script_pubkey: Vec<u8>) -> Coin {
    Coin {
        height,
        is_coinbase,
        amount_sats,
        script_pubkey: script_pubkey.into(),
    }
}

fn undo_of(coins: Vec<Coin>) -> BlockUndo {
    BlockUndo {
        transactions: vec![coins],
    }
}

fn pay_to_key_hash() -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[0x11; 20], &[0x88, 0xac]].concat()
}

fn pay_to_script_hash() -> Vec<u8> {
    [&[0xa9, 0x14][..], &[0x22; 20], &[0x87]].concat()
}

fn pay_to_compressed_key(prefix: u8) -> Vec<u8> {
    [&[0x21, prefix][..], &[0x33; 32], &[0xac]].concat()
}

fn pay_to_uncompressed_key(key: &[u8; 65]) -> Vec<u8> {
    [&[0x41][..], key, &[0xac]].concat()
}

fn pay_to_witness_key_hash() -> Vec<u8> {
    [&[0x00, 0x14][..], &[0x44; 20]].concat()
}

/// The short forms, and three scripts kept whole.
fn every_form() -> BlockUndo {
    BlockUndo {
        transactions: vec![
            vec![
                coin(1, true, 5_000_000_000, pay_to_key_hash()),
                coin(2, false, 1, pay_to_script_hash()),
            ],
            vec![],
            vec![
                coin(300, false, 12_345, pay_to_compressed_key(0x02)),
                coin(301, false, 0, pay_to_compressed_key(0x03)),
                coin(
                    70_000,
                    false,
                    MAX_MONEY_SATS,
                    pay_to_uncompressed_key(&GENERATOR),
                ),
                coin(166_861, false, 546, pay_to_witness_key_hash()),
                coin(5, false, 7, Vec::new()),
                coin(6, false, 9, vec![0x51; MAX_SCRIPT_SIZE_BYTES]),
            ],
        ],
    }
}

#[test]
fn passing_every_script_form_reads_back_as_written() {
    let undo = every_form();

    let record = encode_block_undo(&undo).unwrap();

    assert_eq!(decode_block_undo(&record), Ok(undo));
}

#[test]
fn passing_a_block_that_spends_nothing_has_an_empty_record() {
    let record = encode_block_undo(&BlockUndo::default()).unwrap();

    assert_eq!(record, [0x00]);
    assert_eq!(decode_block_undo(&record), Ok(BlockUndo::default()));
}

#[test]
fn inverse_rewriting_a_decoded_record_gives_the_same_bytes() {
    let record = encode_block_undo(&every_form()).unwrap();

    let decoded = decode_block_undo(&record).unwrap();

    assert_eq!(encode_block_undo(&decoded).unwrap(), record);
}

/// 21 bytes for a hash, 33 for a key; a P2WPKH script is kept whole, its size plus six.
#[test]
fn derived_short_forms_take_the_sizes_nodes_give_them() {
    let cases: [(Vec<u8>, usize, u8); 5] = [
        (pay_to_key_hash(), 21, 0x00),
        (pay_to_script_hash(), 21, 0x01),
        (pay_to_compressed_key(0x03), 33, 0x03),
        (pay_to_uncompressed_key(&GENERATOR), 33, 0x04),
        (pay_to_witness_key_hash(), 23, 22 + 6),
    ];
    for (script, script_size_bytes, first_byte) in cases {
        let record = encode_block_undo(&undo_of(vec![coin(0, false, 0, script)])).unwrap();

        // Two counts, the code and the amount take a byte each; then the script.
        assert_eq!(record.len(), 4 + script_size_bytes);
        assert_eq!(record[4], first_byte);
    }
}

#[test]
fn derived_a_coin_at_height_zero_has_no_version() {
    let at_zero = undo_of(vec![coin(0, false, 0, Vec::new())]);
    let at_one = undo_of(vec![coin(1, false, 0, Vec::new())]);

    let zero_record = encode_block_undo(&at_zero).unwrap();
    let one_record = encode_block_undo(&at_one).unwrap();

    assert_eq!(one_record.len(), zero_record.len() + 1);
}

#[test]
fn neutral_an_uncompressed_key_on_no_point_is_kept_whole() {
    let mut off_curve = GENERATOR;
    off_curve[64] ^= 0x01;
    let undo = undo_of(vec![coin(9, false, 1, pay_to_uncompressed_key(&off_curve))]);

    let record = encode_block_undo(&undo).unwrap();

    // Two counts, the code, the version, the amount: the size of the script is the sixth byte.
    assert_eq!(record[5], 67 + 6);
    assert_eq!(decode_block_undo(&record), Ok(undo));
}

#[test]
fn breaking_a_record_cut_anywhere_ends_early() {
    let record = encode_block_undo(&every_form()).unwrap();

    for size_bytes in 0..record.len() {
        let refusal = decode_block_undo(&record[..size_bytes]).unwrap_err();
        let UndoDecodeError::EndsEarly { position_bytes } = refusal else {
            panic!("cut at {size_bytes}: {refusal:?}");
        };
        assert!(position_bytes <= size_bytes);
    }
}

#[test]
fn breaking_a_byte_after_the_last_coin_is_refused() {
    let mut record = encode_block_undo(&every_form()).unwrap();
    let position_bytes = record.len();
    record.push(0);

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::Decode(DecodeError {
            kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            position_bytes,
        }))
    );
}

#[test]
fn breaking_a_version_other_than_zero_is_refused() {
    let mut record = encode_block_undo(&undo_of(vec![coin(1, false, 0, Vec::new())])).unwrap();
    record[3] = 1;

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::NonZeroVersion { position_bytes: 3 })
    );
}

#[test]
fn breaking_a_script_written_whole_that_has_a_short_form_is_refused() {
    let mut record = [&ONE_COIN[..], &[0x00, 25 + 6]].concat();
    record.extend_from_slice(&pay_to_key_hash());

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::NonCanonicalScript { position_bytes: 4 })
    );
}

#[test]
fn breaking_a_script_too_long_is_refused_before_it_is_read() {
    let size_bytes = size_as_u64(MAX_SCRIPT_SIZE_BYTES) + 1;
    let mut record = [&ONE_COIN[..], &[0x00]].concat();
    record.extend_from_slice(encode_var_int(size_bytes + 6).as_bytes());

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::ScriptTooLong {
            position_bytes: 4,
            size_bytes,
        })
    );
}

/// The largest size there is, whose sum with anything would overflow 32 bits.
#[test]
fn breaking_a_number_above_32_bits_is_refused() {
    let mut record = [&ONE_COIN[..], &[0x00]].concat();
    record.extend_from_slice(encode_var_int(u64::from(u32::MAX) + 1).as_bytes());

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::NumberTooLarge { position_bytes: 4 })
    );
}

/// No point of the curve has the x coordinate 5: 5^3 + 7 is not a square.
#[test]
fn breaking_a_key_on_no_point_of_the_curve_is_refused() {
    let mut record = [&ONE_COIN[..], &[0x00, 0x04]].concat();
    record.extend_from_slice(&[0; 31]);
    record.push(5);

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::KeyNotOnCurve { position_bytes: 4 })
    );
}

/// The record of a coin whose compressed amount is `compressed`, and what reading it gives.
fn read_amount_of(compressed: u64) -> Result<BlockUndo, UndoDecodeError> {
    let amount = encode_var_int(compressed);
    // An empty script after it: size 0, plus six.
    decode_block_undo(&[&ONE_COIN[..], amount.as_bytes(), &[0x06]].concat())
}

#[test]
fn breaking_an_amount_past_64_bits_is_refused() {
    assert_eq!(
        read_amount_of(u64::MAX),
        Err(UndoDecodeError::AmountOutOfRange {
            position_bytes: 3,
            compressed: u64::MAX,
        })
    );
}

/// 18,446,744,074 times 10^9 passes 2^64 by 290,448,384: arithmetic on 64 bits that wraps, as in a
/// node, reads about three coins.
#[test]
fn breaking_an_amount_that_would_wrap_to_a_valid_one_is_refused() {
    let mantissa = 18_446_744_074_u64;
    assert_eq!(mantissa.wrapping_mul(1_000_000_000), 290_448_384);
    let compressed = 1 + 10 * (mantissa - 1) + 9;

    assert_eq!(
        read_amount_of(compressed),
        Err(UndoDecodeError::AmountOutOfRange {
            position_bytes: 3,
            compressed,
        })
    );
}

/// 21 million coins compress to 21,000,000; ten more is ten bitcoins more.
#[test]
fn inverse_the_largest_amount_reads_back_and_ten_bitcoins_more_are_refused() {
    let largest = undo_of(vec![coin(0, false, MAX_MONEY_SATS, Vec::new())]);

    assert_eq!(read_amount_of(21_000_000), Ok(largest));
    assert_eq!(
        read_amount_of(21_000_010),
        Err(UndoDecodeError::AmountOutOfRange {
            position_bytes: 3,
            compressed: 21_000_010,
        })
    );
}

#[test]
fn breaking_a_count_not_in_its_shortest_form_is_refused() {
    assert_eq!(
        decode_block_undo(&[0xfd, 0x01, 0x00]),
        Err(UndoDecodeError::Decode(DecodeError {
            kind: DecodeErrorKind::NonCanonicalCompactSize { value: 1 },
            position_bytes: 0,
        }))
    );
}

/// As many transactions as a block holds, then as many coins as it spends.
#[test]
fn passing_the_largest_counts_of_a_block_read_back() {
    let bare_coin = coin(0, false, 0, Vec::new());
    let coin_count = usize::try_from(MAX_INPUTS_PER_BLOCK).unwrap();
    let transaction_count = usize::try_from(MAX_TRANSACTIONS_PER_BLOCK).unwrap();
    let most_transactions = BlockUndo {
        transactions: vec![Vec::new(); transaction_count],
    };

    for undo in [most_transactions, undo_of(vec![bare_coin; coin_count])] {
        let record = encode_block_undo(&undo).unwrap();
        assert_eq!(decode_block_undo(&record), Ok(undo));
    }
}

#[test]
fn breaking_more_transactions_than_a_block_holds_is_refused() {
    let transaction_count = MAX_TRANSACTIONS_PER_BLOCK + 1;
    let mut record = Vec::new();
    write_compact_size(&mut record, transaction_count);

    assert_eq!(
        decode_block_undo(&record),
        Err(UndoDecodeError::TransactionCountAboveBound { transaction_count })
    );
}

/// In one transaction, and over two.
#[test]
fn breaking_more_coins_than_a_block_spends_is_refused() {
    let input_count = MAX_INPUTS_PER_BLOCK + 1;
    let mut in_one = vec![0x01];
    write_compact_size(&mut in_one, input_count);
    let mut over_two = vec![0x02, 0x01, 0x00, 0x00, 0x06];
    write_compact_size(&mut over_two, MAX_INPUTS_PER_BLOCK);

    for record in [in_one, over_two] {
        assert_eq!(
            decode_block_undo(&record),
            Err(UndoDecodeError::InputCountAboveBound { input_count })
        );
    }
}

#[test]
fn breaking_a_coin_no_node_holds_is_not_written() {
    let refusal_of = |coin| encode_block_undo(&undo_of(vec![coin])).unwrap_err();
    let height = 1 << 31;
    let amount_sats = MAX_MONEY_SATS + 1;
    let size_bytes = MAX_SCRIPT_SIZE_BYTES + 1;

    assert_eq!(
        refusal_of(coin(height, false, 0, Vec::new())),
        CoinEncodeError::HeightBeyondCode(HeightBeyondCode { height })
    );
    assert_eq!(
        refusal_of(coin(0, false, amount_sats, Vec::new())),
        CoinEncodeError::AmountAboveMaxMoney { amount_sats }
    );
    assert_eq!(
        refusal_of(coin(0, false, 0, vec![0x51; size_bytes])),
        CoinEncodeError::ScriptTooLong { size_bytes }
    );
}

/// Ten bytes for a transaction and forty-one for an input at the least, each of weight four.
#[test]
fn derived_the_bounds_come_from_the_block_weight() {
    assert_eq!(MAX_TRANSACTIONS_PER_BLOCK, 4_000_000 / (4 * 10));
    assert_eq!(MAX_INPUTS_PER_BLOCK, 4_000_000 / (4 * 41));
}
