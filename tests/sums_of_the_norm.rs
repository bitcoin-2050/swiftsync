// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sums against a SHA-256 and an addition written here from FIPS 180-4, without anything of our libraries: whatever the processor
//! hashes side by side, a block and a list have the sums of the norm.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test helpers: a failure is the test failure, with its location"
)]

use bitcoin2050_swiftsync::{
    BlockUndo, Coin, CoinHasher, CoinbaseOutputs, HintedBlock, OutPoint, SALT_SIZE_BYTES, Salt,
    UnspentIndices, apply_hints,
};
use bitcoin2050_utxo_store::{BlockChanges, CoinCreation, CreationRule, TransactionChanges};

const SECRET: [u8; SALT_SIZE_BYTES] = [0x3c; SALT_SIZE_BYTES];

/// SHA-256 as FIPS 180-4 writes it, section 6.2, with its letters.
#[expect(
    clippy::min_ident_chars,
    clippy::many_single_char_names,
    reason = "the letters of the norm"
)]
mod norm {
    const PRIMES: usize = 64;

    fn constants() -> [u32; PRIMES] {
        // Section 4.2.2: the first 32 bits of the fractional parts of the cube roots of the first 64 primes.
        let mut found = [0; PRIMES];
        let mut candidate = 2_u128;
        for place in &mut found {
            while (2..candidate).any(|divisor| candidate.is_multiple_of(divisor)) {
                candidate += 1;
            }
            *place = fraction_of_cube_root(candidate);
            candidate += 1;
        }
        found
    }

    /// The largest `root` with `root^3 <= value * 2^96`: its low 32 bits are the fraction.
    fn fraction_of_cube_root(value: u128) -> u32 {
        let wanted = value << 96;
        let (mut low, mut high) = (0_u128, 1_u128 << 36);
        while high - low > 1 {
            let middle = u128::midpoint(low, high);
            if middle * middle * middle <= wanted {
                low = middle;
            } else {
                high = middle;
            }
        }
        (low & 0xffff_ffff) as u32
    }

    const START: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    fn padding_after(length_bytes: usize) -> Vec<u8> {
        let mut padding = vec![0x80];
        while (length_bytes + padding.len()) % 64 != 56 {
            padding.push(0);
        }
        padding.extend((length_bytes as u64 * 8).to_be_bytes());
        padding
    }

    pub(super) fn digest(message: &[u8]) -> [u8; 32] {
        let constants = constants();
        let mut state = START;
        let padded = [message, &padding_after(message.len())].concat();
        for block in padded.chunks(64) {
            let mut words: Vec<u32> = block
                .chunks(4)
                .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
                .collect();
            for index in 16..64 {
                let (near, far) = (words[index - 2], words[index - 15]);
                let one = near.rotate_right(17) ^ near.rotate_right(19) ^ (near >> 10);
                let zero = far.rotate_right(7) ^ far.rotate_right(18) ^ (far >> 3);
                let sum = one.wrapping_add(words[index - 7]).wrapping_add(zero);
                words.push(sum.wrapping_add(words[index - 16]));
            }
            let mut turn = state;
            for (word, constant) in words.iter().zip(constants) {
                let [a, b, c, d, e, f, g, h] = turn;
                let big_one = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let first = h
                    .wrapping_add(big_one)
                    .wrapping_add((e & f) ^ (!e & g))
                    .wrapping_add(constant)
                    .wrapping_add(*word);
                let big_zero = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let second = big_zero.wrapping_add((a & b) ^ (a & c) ^ (b & c));
                turn = [
                    first.wrapping_add(second),
                    a,
                    b,
                    c,
                    d.wrapping_add(first),
                    e,
                    f,
                    g,
                ];
            }
            for (word, added) in state.iter_mut().zip(turn) {
                *word = word.wrapping_add(added);
            }
        }
        state.map(u32::to_be_bytes).concat().try_into().unwrap()
    }

    /// The sum of numbers of 32 bytes, the smallest byte first, without what passes 2^256.
    pub(super) fn sum(digests: impl IntoIterator<Item = [u8; 32]>) -> [u8; 32] {
        let mut total = [0_u8; 32];
        for digest in digests {
            let mut carried = 0;
            for (byte, added) in total.iter_mut().zip(digest) {
                let sum = u16::from(*byte) + u16::from(added) + carried;
                *byte = (sum & 0xff) as u8;
                carried = sum >> 8;
            }
        }
        total
    }
}

fn hasher() -> CoinHasher {
    CoinHasher::new(&Salt::from_bytes(SECRET))
}

fn compact_size(size: usize) -> Vec<u8> {
    match u8::try_from(size) {
        Ok(small) if small < 0xfd => vec![small],
        _ => [&[0xfd][..], &(size as u16).to_le_bytes()].concat(),
    }
}

/// BIP457: the code of the height and the coinbase flag, the script with its size, the amount, the outpoint.
fn hashed_bytes(outpoint: &OutPoint, coin: &Coin) -> Vec<u8> {
    let code = coin.height * 2 + u32::from(coin.is_coinbase);
    [
        &SECRET[..],
        &code.to_le_bytes(),
        &compact_size(coin.script_pubkey.len()),
        &coin.script_pubkey,
        &coin.amount_sats.to_le_bytes(),
        &outpoint.txid,
        &outpoint.output_index.to_le_bytes(),
    ]
    .concat()
}

/// A coin of each length of script around the ends of the blocks, all different; the lengths come in no order.
fn coins(count: usize, height: u32) -> Vec<(OutPoint, Coin)> {
    (0..count)
        .map(|number| {
            let outpoint = OutPoint {
                txid: norm::digest(&number.to_le_bytes()),
                output_index: number as u32,
            };
            let script: Vec<u8> = (0..number * 37 % 300)
                .map(|place| (place * 7 + number) as u8 | 1)
                .collect();
            let coin = Coin {
                height,
                is_coinbase: number % 3 == 0,
                amount_sats: number as u64 * 1_234_567,
                script_pubkey: script.into(),
            };
            (outpoint, coin)
        })
        .collect()
}

/// The way that a node takes: a whole block, its inputs and its outputs, against the sums made by hand.
#[test]
fn derived_the_sums_of_a_block_are_those_of_the_norm() {
    assert_eq!(norm::digest(b"abc")[..4], [0xba, 0x78, 0x16, 0xbf]);
    // With `x86-avx2`, eight coins are hashed side by side; with any other, one after the other.
    println!(
        "SHA-256 by {}",
        bitcoin2050_primitives::Sha256::new().backend()
    );
    for count in [1, 2, 3, 7, 8, 9, 63, 64, 65, 127, 128, 129, 700] {
        let (spent, created) = (coins(count, 40), coins(count + 5, 50));
        let creations = |coins: &[(OutPoint, Coin)]| {
            let creation = |(outpoint, coin): &(OutPoint, Coin)| CoinCreation {
                outpoint: *outpoint,
                coin: coin.clone(),
                rule: CreationRule::MustBeNew,
            };
            coins.iter().map(creation).collect::<Vec<_>>()
        };
        let changes = BlockChanges {
            transactions: vec![
                TransactionChanges::default(),
                TransactionChanges {
                    spent: spent.iter().map(|(outpoint, _)| *outpoint).collect(),
                    created: creations(&created),
                },
            ],
        };
        let undo = BlockUndo {
            transactions: vec![spent.iter().map(|(_, coin)| coin.clone()).collect()],
        };
        // Every fourth output is still unspent.
        let unspent = UnspentIndices::new((0..created.len() as u32).step_by(4).collect()).unwrap();
        let block = HintedBlock {
            height: 50,
            changes: &changes,
            spent_coins: &undo,
            hints: &unspent,
            coinbase_outputs: CoinbaseOutputs::Spendable,
        };

        let sums = apply_hints(&block, &hasher()).unwrap().aggregates;

        let by_hand =
            |(outpoint, coin): &(OutPoint, Coin)| norm::digest(&hashed_bytes(outpoint, coin));
        assert_eq!(
            sums.inputs.to_bytes(),
            norm::sum(spent.iter().map(by_hand)),
            "{count}"
        );
        let gone = created
            .iter()
            .enumerate()
            .filter(|(place, _)| place % 4 != 0);
        let expected = norm::sum(gone.map(|(_, coin)| by_hand(coin)));
        assert_eq!(sums.outputs.to_bytes(), expected, "{count}");
    }
}

/// Lists of any length, of lines of any length, against the same made by hand.
#[test]
fn derived_the_sum_of_a_list_is_that_of_the_norm() {
    for count in [0, 1, 2, 3, 8, 63, 64, 65, 130, 500] {
        let lines: Vec<Vec<u8>> = (0..count)
            .map(|number: usize| vec![number as u8; number * 61 % 260])
            .collect();
        let by_hand = |line: &Vec<u8>| norm::digest(&[&SECRET[..], line].concat());
        assert_eq!(
            hasher().sum_of(&lines).to_bytes(),
            norm::sum(lines.iter().map(by_hand)),
            "{count}"
        );
    }
}
