// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whole chains, against a set of coins kept in the usual way: the same final set for a valid
//! chain, and no lie, in a hint, in a coin or in the chain itself, that is accepted.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or index is the test failure, with its location"
)]

mod support;

use std::thread;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{
    Cutoff, Hintsfile, HintsfileWriter, SALT_SIZE_BYTES, Salt, SpentCoinsMessage, StepFault,
    UnspentIndices, decode_block_undo, encode_block_undo,
};
use bitcoin2050_utxo_store::{BlockChanges, Coin, OutPoint, UtxoStore};
use support::{
    BLOCK_COUNT, Chain, Refusal, SeededRandom, are_the_coins_of, drawn_chain, test_salt, validate,
    validate_in_order,
};

const VALID_SEEDS: std::ops::Range<u64> = 0..40;
const FAULTY_SEEDS: std::ops::Range<u64> = 100..112;
/// Lies drawn at random: hundreds, none accepted.
const LIE_SEEDS: std::ops::Range<u64> = 0..240;

/// For each block, whether each of its outputs is said to be unspent.
fn flags_of(chain: &Chain) -> Vec<Vec<bool>> {
    let bytes = chain.hintsfile();
    let hintsfile = Hintsfile::parse(&bytes).unwrap();
    let mut flags = Vec::new();
    for (height, block) in (1..).zip(&chain.blocks) {
        let indices = hintsfile.block_unspent_indices(height).unwrap();
        let output_count: usize = block.transactions.iter().map(|one| one.created.len()).sum();
        flags.push(
            (0..output_count)
                .map(|position| indices.contains(position))
                .collect(),
        );
    }
    flags
}

/// A file that is well formed, whatever it says: what a liar sends.
fn hintsfile_of(flags: &[Vec<bool>]) -> Vec<u8> {
    let mut writer = HintsfileWriter::new(u32::try_from(flags.len()).unwrap());
    for block in flags {
        let unspent = (0..).zip(block).filter(|(_, is_unspent)| **is_unspent);
        let indices = unspent.map(|(index, _)| index).collect();
        writer
            .add_block(&UnspentIndices::new(indices).unwrap())
            .unwrap();
    }
    writer.finish().unwrap()
}

/// Every coin given for an input, by block, transaction after the coinbase, and input.
fn places_of_coins(chain: &Chain) -> Vec<(usize, usize, usize)> {
    let mut places = Vec::new();
    for (block, undo) in chain.undos.iter().enumerate() {
        for (transaction, coins) in undo.transactions.iter().enumerate() {
            places.extend((0..coins.len()).map(|input| (block, transaction, input)));
        }
    }
    places
}

fn height_of(block: usize) -> u32 {
    u32::try_from(block).unwrap() + 1
}

#[test]
fn passing_a_valid_chain_is_accepted_with_its_final_set() {
    let mut same_block_spends = 0;
    for seed in VALID_SEEDS {
        let chain = drawn_chain(seed);

        let survivors = chain.validate(&chain.hintsfile()).unwrap();

        assert!(
            are_the_coins_of(&survivors, &chain.final_set),
            "seed {seed}"
        );
        for (block, transaction, input) in places_of_coins(&chain) {
            let coin = &chain.undos[block].transactions[transaction][input];
            same_block_spends += usize::from(coin.height == height_of(block));
        }
    }
    assert!(
        same_block_spends > 100,
        "{same_block_spends} coins spent in their block"
    );
}

#[test]
fn derived_the_hints_count_exactly_the_final_set() {
    for seed in VALID_SEEDS {
        let chain = drawn_chain(seed);
        let bytes = chain.hintsfile();

        let unspent_output_count = Hintsfile::parse(&bytes).unwrap().unspent_output_count();

        let coin_count = u64::try_from(chain.final_set.coin_count()).unwrap();
        assert_eq!(unspent_output_count, Ok(coin_count));
        assert_eq!(
            chain.hintsfile(),
            bytes,
            "the same chain gives the same file"
        );
    }
}

#[test]
fn inverse_hints_made_again_from_the_survivors_are_the_same_file() {
    for seed in 0..6 {
        let chain = drawn_chain(seed);
        let hintsfile = chain.hintsfile();
        let mut rebuilt = bitcoin2050_utxo_store::ReferenceStore::new();
        for creation in chain.validate(&hintsfile).unwrap() {
            rebuilt.insert_coin(creation.outpoint, creation.coin);
        }

        assert_eq!(chain.hintsfile_from(&rebuilt), hintsfile);
    }
}

/// Backwards, shuffled, or half on each of two threads: BIP457 asks for no order.
#[test]
fn neutral_the_blocks_can_be_done_in_any_order() {
    let mut random = SeededRandom::new(9);
    for seed in 0..12 {
        let chain = drawn_chain(seed);
        let hintsfile = chain.hintsfile();
        let mut heights: Vec<u32> = (1..=chain.target_height()).rev().collect();
        for _ in 0..3 {
            let survivors = validate_in_order(
                &chain.blocks,
                &chain.undos,
                &hintsfile,
                &heights,
                &test_salt(),
            );
            assert!(are_the_coins_of(&survivors.unwrap(), &chain.final_set));
            let (first, second) = (random.below(BLOCK_COUNT), random.below(BLOCK_COUNT));
            heights.swap(first, second);
        }
    }
}

#[test]
fn neutral_the_sums_of_two_threads_add_up() {
    use bitcoin2050_swiftsync::{
        Aggregates, CoinHasher, CoinbaseOutputs, HintedBlock, apply_hints,
    };
    let chain = drawn_chain(4);
    let bytes = chain.hintsfile();
    let hintsfile = Hintsfile::parse(&bytes).unwrap();
    let hasher = CoinHasher::new(&test_salt());
    let sums_of = |heights: std::ops::RangeInclusive<u32>| {
        let mut aggregates = Aggregates::ZERO;
        for height in heights {
            let offset = usize::try_from(height).unwrap() - 1;
            let block = HintedBlock {
                height,
                changes: &chain.blocks[offset],
                spent_coins: &chain.undos[offset],
                hints: &hintsfile.block_unspent_indices(height).unwrap(),
                coinbase_outputs: CoinbaseOutputs::Spendable,
            };
            let outcome = apply_hints(&block, &hasher.clone()).unwrap();
            aggregates = aggregates.combined_with(outcome.aggregates);
        }
        aggregates
    };
    let (first, second) = thread::scope(|scope| {
        let first = scope.spawn(|| sums_of(1..=5));
        let second = scope.spawn(|| sums_of(6..=chain.target_height()));
        (first.join().unwrap(), second.join().unwrap())
    });

    assert!(!first.are_equal());
    assert!(first.combined_with(second).are_equal());
    assert!(second.combined_with(first).are_equal());
}

#[test]
fn neutral_another_salt_gives_the_same_answer() {
    let salts = [
        Salt::from_bytes([0xa1; SALT_SIZE_BYTES]),
        Salt::from_operating_system().unwrap(),
    ];
    for seed in 0..6 {
        let chain = drawn_chain(seed);
        let heights: Vec<u32> = (1..=chain.target_height()).collect();
        let honest = chain.hintsfile();
        let mut flags = flags_of(&chain);
        flags[0][0] = !flags[0][0];
        let lying = hintsfile_of(&flags);
        for salt in &salts {
            let answer_to = |hintsfile: &[u8]| {
                validate_in_order(&chain.blocks, &chain.undos, hintsfile, &heights, salt)
            };
            assert!(are_the_coins_of(
                &answer_to(&honest).unwrap(),
                &chain.final_set
            ));
            assert_eq!(answer_to(&lying), Err(Refusal::SumsDiffer));
        }
    }
}

/// From the undo record of a node to a message, and from the message to the coins.
#[test]
fn neutral_coins_written_and_read_on_the_way_change_nothing() {
    for seed in 0..12 {
        let mut chain = drawn_chain(seed);
        for undo in &mut chain.undos {
            let record = encode_block_undo(undo).unwrap();
            let read = decode_block_undo(&record).unwrap();
            assert_eq!(read, *undo);
            let block_hash = BlockHash::default();
            let answer = SpentCoinsMessage::of_block_undo(block_hash, &read, Cutoff::AllCoins);
            let received = SpentCoinsMessage::decode(&answer.encode().unwrap()).unwrap();
            let mut coins = received.coins.into_iter().map(|spent| spent.coin);
            for list in &mut undo.transactions {
                let input_count = list.len();
                *list = coins.by_ref().take(input_count).collect();
            }
        }

        assert!(chain.validate(&chain.hintsfile()).is_ok(), "seed {seed}");
    }
}

#[test]
fn breaking_every_single_wrong_hint_is_refused() {
    let chain = drawn_chain(1);
    let honest = flags_of(&chain);
    assert!(chain.validate(&hintsfile_of(&honest)).is_ok());
    for (block, outputs) in honest.iter().enumerate() {
        for output in 0..outputs.len() {
            let mut flags = honest.clone();
            flags[block][output] = !flags[block][output];

            assert_eq!(
                chain.validate(&hintsfile_of(&flags)),
                Err(Refusal::SumsDiffer),
                "output {output} of block {}",
                height_of(block)
            );
        }
    }
}

#[test]
fn breaking_hints_all_unspent_or_all_spent_are_refused() {
    let chain = drawn_chain(2);
    for is_unspent in [true, false] {
        let mut flags = flags_of(&chain);
        for block in &mut flags {
            block.fill(is_unspent);
        }

        assert_eq!(
            chain.validate(&hintsfile_of(&flags)),
            Err(Refusal::SumsDiffer)
        );
    }
}

#[test]
fn breaking_a_hint_for_one_output_too_many_is_refused_at_its_block() {
    let chain = drawn_chain(3);
    for block in 0..BLOCK_COUNT {
        let mut flags = flags_of(&chain);
        let spendable_outputs = flags[block].len();
        flags[block].push(true);

        assert_eq!(
            chain.validate(&hintsfile_of(&flags)),
            Err(Refusal::Step(StepFault::HintsDoNotFit {
                height: height_of(block),
                hinted_outputs: spendable_outputs + 1,
                spendable_outputs,
            }))
        );
    }
}

/// Several hints flipped, or exchanged so that their count stays right.
#[test]
fn breaking_no_wrong_hints_drawn_at_random_are_ever_accepted() {
    let chains: Vec<Chain> = (0..4).map(drawn_chain).collect();
    let mut lie_count = 0;
    for seed in LIE_SEEDS {
        let mut random = SeededRandom::new(seed);
        let chain = &chains[random.below(chains.len())];
        let honest = flags_of(chain);
        let mut flags = honest.clone();
        for _ in 0..=random.below(3) {
            let (block, other_block) = (random.below(BLOCK_COUNT), random.below(BLOCK_COUNT));
            let output = random.below(flags[block].len());
            let other_output = random.below(flags[other_block].len());
            let is_unspent = flags[block][output];
            flags[block][output] = match random.below(2) {
                0 => !is_unspent,
                _ => std::mem::replace(&mut flags[other_block][other_output], is_unspent),
            };
        }
        if flags == honest {
            continue;
        }

        let answer = chain.validate(&hintsfile_of(&flags));

        assert_eq!(answer, Err(Refusal::SumsDiffer), "seed {seed}");
        lie_count += 1;
    }
    assert!(lie_count > 150, "only {lie_count} lies were drawn");
}

/// Every coin of a chain, with one field that lies: worth one satoshi more, of another script, not
/// of a coinbase or of one, one block older.
#[test]
fn breaking_every_lie_on_a_coin_is_refused() {
    let lies: [fn(&mut Coin); 5] = [
        |coin| coin.amount_sats += 1,
        |coin| coin.amount_sats -= coin.amount_sats.min(1),
        |coin| coin.script_pubkey = [&coin.script_pubkey[..], &[0x51]].concat().into(),
        |coin| coin.is_coinbase = !coin.is_coinbase,
        |coin| coin.height -= 1,
    ];
    let chain = drawn_chain(8);
    let hintsfile = chain.hintsfile();
    for (block, transaction, input) in places_of_coins(&chain) {
        for lie in lies {
            let mut lying = chain.clone();
            let coin = &mut lying.undos[block].transactions[transaction][input];
            let honest = coin.clone();
            lie(coin);
            if *coin == honest {
                continue;
            }

            assert_eq!(
                lying.validate(&hintsfile),
                Err(Refusal::SumsDiffer),
                "{honest:?} spent in block {}",
                height_of(block)
            );
        }
    }
}

#[test]
fn breaking_a_coin_said_to_come_from_its_own_block_or_later_is_refused_there() {
    let chain = drawn_chain(10);
    let hintsfile = chain.hintsfile();
    let mut checked_count = 0;
    for (block, transaction, input) in places_of_coins(&chain) {
        let height = height_of(block);
        let mut lying = chain.clone();
        let coin = &mut lying.undos[block].transactions[transaction][input];
        if coin.height == height {
            continue;
        }
        coin.height = height;
        assert_eq!(
            lying.validate(&hintsfile),
            Err(Refusal::Step(StepFault::SpentBeforeCreation {
                height,
                transaction_position: transaction + 1,
                input_index: input,
            }))
        );
        lying.undos[block].transactions[transaction][input].height = height + 1;
        assert_eq!(
            lying.validate(&hintsfile),
            Err(Refusal::Step(StepFault::CoinFromTheFuture {
                height,
                transaction_position: transaction + 1,
                input_index: input,
                coin_height: height + 1,
            }))
        );
        checked_count += 1;
    }
    assert_ne!(checked_count, 0);
}

#[test]
fn breaking_a_missing_coin_is_refused_at_its_block() {
    let chain = drawn_chain(12);
    let (block, transaction, _) = places_of_coins(&chain)[0];
    let mut lying = chain.clone();
    lying.undos[block].transactions[transaction].pop();

    assert_eq!(
        lying.validate(&chain.hintsfile()),
        Err(Refusal::Step(StepFault::SpentCoinsDoNotFit {
            height: height_of(block),
            transaction_position: transaction + 1,
        }))
    );
}

/// An input that spends a coin which never existed, with the most plausible coin invented for it.
#[test]
fn breaking_a_coin_that_never_existed_is_refused() {
    for seed in FAULTY_SEEDS {
        let mut chain = drawn_chain(seed);
        let hintsfile = chain.hintsfile();
        for (block, transaction, input) in places_of_coins(&chain) {
            let spent = &mut chain.blocks[block].transactions[transaction + 1].spent[input];
            let honest = *spent;
            *spent = OutPoint {
                txid: [0xee; 32],
                output_index: 0,
            };

            // The coin given is that of the true input. In its own block, no transaction creates
            // the invented one.
            let refusal = chain.validate(&hintsfile).unwrap_err();
            let is_expected = matches!(
                refusal,
                Refusal::SumsDiffer | Refusal::Step(StepFault::SpentBeforeCreation { .. })
            );
            assert!(is_expected, "seed {seed}: {refusal:?}");
            chain.blocks[block].transactions[transaction + 1].spent[input] = honest;
        }
    }
}

/// A coin spent again, in its block or in any later one, with the true coin given both times.
#[test]
fn breaking_a_coin_spent_twice_is_refused() {
    for seed in FAULTY_SEEDS {
        let chain = drawn_chain(seed);
        let hintsfile = chain.hintsfile();
        for (block, transaction, input) in places_of_coins(&chain) {
            let outpoint = chain.blocks[block].transactions[transaction + 1].spent[input];
            let coin = chain.undos[block].transactions[transaction][input].clone();
            for later_block in block..BLOCK_COUNT {
                let Some(last_transaction) =
                    chain.undos[later_block].transactions.len().checked_sub(1)
                else {
                    continue;
                };
                let mut double = chain.clone();
                let transactions = &mut double.blocks[later_block].transactions;
                transactions[last_transaction + 1].spent.push(outpoint);
                double.undos[later_block].transactions[last_transaction].push(coin.clone());

                assert_eq!(
                    double.validate(&hintsfile),
                    Err(Refusal::SumsDiffer),
                    "seed {seed}"
                );
            }
        }
    }
}

/// Two transactions of a block exchanged, so that the second creates what the first spends. The
/// true coin is refused by the order; a coin said to be older, to get around it, by the sums.
#[test]
fn breaking_a_coin_spent_before_its_creation_in_the_block_is_refused() {
    let mut exchanged_count = 0;
    for seed in FAULTY_SEEDS {
        let chain = drawn_chain(seed);
        let hintsfile = chain.hintsfile();
        for (block, transaction, input) in places_of_coins(&chain) {
            let height = height_of(block);
            let coin = &chain.undos[block].transactions[transaction][input];
            let outpoint = chain.blocks[block].transactions[transaction + 1].spent[input];
            let creator = position_creating(&chain.blocks[block], &outpoint);
            let Some(creator) = creator.filter(|creator| *creator > 0) else {
                continue;
            };
            assert_eq!(coin.height, height);
            let mut exchanged = chain.clone();
            exchanged.blocks[block]
                .transactions
                .swap(creator, transaction + 1);
            exchanged.undos[block]
                .transactions
                .swap(creator - 1, transaction);
            let flags = hints_in_the_order_of(&exchanged.blocks[block], &chain);
            let mut lying_flags = flags_of(&chain);
            lying_flags[block] = flags;
            let reordered_hints = hintsfile_of(&lying_flags);

            let refusal = exchanged.validate(&reordered_hints).unwrap_err();
            assert!(
                matches!(
                    refusal,
                    Refusal::Step(StepFault::SpentBeforeCreation { height: refused, .. })
                        if refused == height
                ),
                "seed {seed}: {refusal:?}"
            );

            for given in exchanged.undos[block].transactions.iter_mut().flatten() {
                if given.height == height {
                    given.height -= 1;
                }
            }
            assert_eq!(
                exchanged.validate(&reordered_hints),
                Err(Refusal::SumsDiffer)
            );
            exchanged_count += 1;
        }
        assert!(chain.validate(&hintsfile).is_ok());
    }
    assert_ne!(exchanged_count, 0);
}

fn position_creating(block: &BlockChanges, outpoint: &OutPoint) -> Option<usize> {
    block.transactions.iter().position(|transaction| {
        let mut created = transaction.created.iter();
        created.any(|creation| creation.outpoint == *outpoint)
    })
}

/// The honest hints of a block whose transactions changed places.
fn hints_in_the_order_of(block: &BlockChanges, chain: &Chain) -> Vec<bool> {
    let created = block.transactions.iter().flat_map(|one| &one.created);
    created
        .map(|creation| chain.final_set.coin(&creation.outpoint).unwrap().is_some())
        .collect()
}

/// The last coinbase again, in one more block. When its coins are still unspent, both sums are
/// equal and every hint is true: only the look at the coinbases refuses the chain.
#[test]
fn breaking_a_repeated_coinbase_is_refused_though_the_sums_are_equal() {
    for seed in FAULTY_SEEDS {
        let mut chain = drawn_chain(seed);
        let last_block = chain.blocks.last().unwrap();
        let mut coinbase = last_block.transactions[0].clone();
        let last_height = chain.target_height();
        for creation in &mut coinbase.created {
            creation.coin.height = last_height + 1;
        }
        let mut flags = flags_of(&chain);
        flags.push(vec![true; coinbase.created.len()]);
        chain.blocks.push(BlockChanges {
            transactions: vec![coinbase],
        });
        chain
            .undos
            .push(bitcoin2050_swiftsync::BlockUndo::default());

        assert_eq!(
            chain.validate(&hintsfile_of(&flags)),
            Err(Refusal::RepeatedCoinbase {
                first: last_height,
                second: last_height + 1,
            })
        );
    }
}

/// A chain cut before its end, with hints for the whole of it cut as well: the outputs spent in the
/// blocks left out are missing from the inputs.
#[test]
fn breaking_a_chain_without_its_last_blocks_is_refused() {
    let chain = drawn_chain(7);
    let flags = flags_of(&chain);
    let mut refused_count = 0;
    for block_count in 1..BLOCK_COUNT {
        let blocks = &chain.blocks[..block_count];
        let undos = &chain.undos[..block_count];
        let spends_older_coins = chain.undos[block_count..].iter().any(|undo| {
            let mut coins = undo.transactions.iter().flatten();
            coins.any(|coin| coin.height <= height_of(block_count - 1))
        });

        let answer = validate(blocks, undos, &hintsfile_of(&flags[..block_count]));

        if spends_older_coins {
            assert_eq!(answer, Err(Refusal::SumsDiffer), "{block_count} blocks");
            refused_count += 1;
        }
    }
    assert!(refused_count > 5, "{refused_count}");
}
