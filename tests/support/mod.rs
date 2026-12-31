// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the tests share: chains drawn from a seed, the two ways to validate them, and a chain
//! that a node made.

#![allow(
    dead_code,
    reason = "each test file uses its own part of the shared support"
)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers on small chains: a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::{Block, BlockHash, Sha256};
use bitcoin2050_swiftsync::{
    Aggregates, BlockUndo, CoinHasher, CoinbaseOutputs, HintedBlock, HintsfileError,
    HintsfileGenerator, HintsfileIndex, SALT_SIZE_BYTES, Salt, StepFault, StoreAtTarget,
    apply_hints, first_repeated_coinbase,
};
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore, TransactionChanges,
    UtxoStore, is_unspendable,
};

/// Blocks of a drawn chain.
pub(crate) const BLOCK_COUNT: usize = 14;

/// The same numbers on every run.
pub(crate) struct SeededRandom {
    state: u64,
}

impl SeededRandom {
    pub(crate) fn new(seed: u64) -> SeededRandom {
        // Two seeds that follow each other start far apart.
        SeededRandom {
            state: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `bound`.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap();
        usize::try_from(self.next_u64() % bound).unwrap()
    }
}

/// A chain from height 1: what each block does, the coins it spends, and the coins left at the end.
#[derive(Clone)]
pub(crate) struct Chain {
    pub(crate) blocks: Vec<BlockChanges>,
    pub(crate) undos: Vec<BlockUndo>,
    pub(crate) final_set: ReferenceStore,
}

impl Chain {
    /// The chain that validates `blocks` one after the other, looking each input up.
    pub(crate) fn of_valid_blocks(blocks: Vec<BlockChanges>) -> Chain {
        let mut final_set = ReferenceStore::new();
        let mut undos = Vec::new();
        for block in &blocks {
            let mut spent = final_set.apply_block(block).unwrap().spent.into_iter();
            let coins_of = |transaction: &TransactionChanges| {
                let coins = spent.by_ref().take(transaction.spent.len());
                coins.map(|(_, coin)| coin).collect()
            };
            undos.push(BlockUndo {
                transactions: block.transactions.iter().skip(1).map(coins_of).collect(),
            });
        }
        Chain {
            blocks,
            undos,
            final_set,
        }
    }

    pub(crate) fn target_height(&self) -> u32 {
        u32::try_from(self.blocks.len()).unwrap()
    }

    /// The hints file of the chain.
    pub(crate) fn hintsfile(&self) -> Vec<u8> {
        self.hintsfile_from(&self.final_set)
    }

    pub(crate) fn hintsfile_from(&self, final_set: &ReferenceStore) -> Vec<u8> {
        let unspent = StoreAtTarget(final_set);
        let mut generator = HintsfileGenerator::new(self.target_height(), &unspent);
        for (height, block) in (1..).zip(&self.blocks) {
            generator
                .add_block(height, block, CoinbaseOutputs::Spendable)
                .unwrap();
        }
        let generated = generator.finish().unwrap();
        let coin_count = u64::try_from(final_set.coin_count()).unwrap();
        assert_eq!(generated.unspent_output_count, coin_count);
        generated.bytes
    }

    /// What this crate says of the chain, with the coins of `undos` and the hints of `hintsfile`.
    pub(crate) fn validate(&self, hintsfile: &[u8]) -> Result<Vec<CoinCreation>, Refusal> {
        validate(&self.blocks, &self.undos, hintsfile)
    }
}

/// Why a chain is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Hints(HintsfileError),
    Step(StepFault),
    RepeatedCoinbase { first: u32, second: u32 },
    SumsDiffer,
}

/// A salt of the tests.
pub(crate) fn test_salt() -> Salt {
    Salt::from_bytes([0x3c; SALT_SIZE_BYTES])
}

/// The whole protocol, block after block.
pub(crate) fn validate(
    blocks: &[BlockChanges],
    undos: &[BlockUndo],
    hintsfile: &[u8],
) -> Result<Vec<CoinCreation>, Refusal> {
    let heights: Vec<u32> = (1..=u32::try_from(blocks.len()).unwrap()).collect();
    validate_in_order(blocks, undos, hintsfile, &heights, &test_salt())
}

/// The whole protocol, the blocks done in the order of `heights`.
pub(crate) fn validate_in_order(
    blocks: &[BlockChanges],
    undos: &[BlockUndo],
    hintsfile: &[u8],
    heights: &[u32],
    salt: &Salt,
) -> Result<Vec<CoinCreation>, Refusal> {
    let index = HintsfileIndex::of_file(hintsfile).map_err(Refusal::Hints)?;
    let hasher = CoinHasher::new(salt);
    let mut aggregates = Aggregates::ZERO;
    let mut coinbases = Vec::new();
    let mut survivors = Vec::new();
    for height in heights {
        let offset = usize::try_from(*height).unwrap() - 1;
        let hints = index
            .unspent_indices(hintsfile, *height)
            .map_err(Refusal::Hints)?;
        let block = HintedBlock {
            height: *height,
            changes: &blocks[offset],
            spent_coins: &undos[offset],
            hints: &hints,
            coinbase_outputs: CoinbaseOutputs::Spendable,
        };
        let outcome = apply_hints(&block, &hasher).map_err(Refusal::Step)?;
        aggregates = aggregates.combined_with(outcome.aggregates);
        coinbases.extend(outcome.coinbase);
        survivors.extend(outcome.survivors);
    }
    if let Some((first, second)) = first_repeated_coinbase(&mut coinbases) {
        return Err(Refusal::RepeatedCoinbase { first, second });
    }
    if !aggregates.are_equal() {
        return Err(Refusal::SumsDiffer);
    }
    Ok(survivors)
}

/// Whether `survivors` are the coins of `store`, each once.
pub(crate) fn are_the_coins_of(survivors: &[CoinCreation], store: &ReferenceStore) -> bool {
    survivors.len() == store.coin_count()
        && survivors.iter().all(|creation| {
            store.coin(&creation.outpoint).unwrap().as_ref() == Some(&creation.coin)
        })
}

/// A valid chain drawn from `seed`: coins spent in their own block and in later ones, every usual
/// script, transactions with no output to keep.
pub(crate) fn drawn_chain(seed: u64) -> Chain {
    let mut random = SeededRandom::new(seed);
    let mut unspent = Vec::new();
    let mut txid_number = seed << 32;
    let mut blocks = Vec::new();
    for height in (1..).take(BLOCK_COUNT) {
        let mut transactions = Vec::new();
        for position in 0..=random.below(6) {
            let mut spent = Vec::new();
            if position > 0 && !unspent.is_empty() {
                for _ in 0..=random.below(3).min(unspent.len() - 1) {
                    spent.push(unspent.swap_remove(random.below(unspent.len())));
                }
            }
            txid_number += 1;
            let created = drawn_outputs(&mut random, txid_number, height, position == 0);
            unspent.extend(created.iter().map(|creation| creation.outpoint));
            transactions.push(TransactionChanges { spent, created });
        }
        blocks.push(BlockChanges { transactions });
    }
    Chain::of_valid_blocks(blocks)
}

fn drawn_outputs(
    random: &mut SeededRandom,
    txid_number: u64,
    height: u32,
    is_coinbase: bool,
) -> Vec<CoinCreation> {
    let txid = Sha256::digest(&txid_number.to_le_bytes());
    let output_count = usize::from(is_coinbase) + random.below(4);
    let mut created = Vec::new();
    for output_index in (0..).take(output_count) {
        let coin = Coin {
            height,
            is_coinbase,
            amount_sats: random.next_u64() % 5_000_000_000,
            script_pubkey: drawn_script(random).into(),
        };
        created.push(CoinCreation {
            outpoint: OutPoint { txid, output_index },
            coin,
            rule: CreationRule::MustBeNew,
        });
    }
    created
}

fn drawn_script(random: &mut SeededRandom) -> Vec<u8> {
    let hash = Sha256::digest(&random.next_u64().to_le_bytes());
    match random.below(7) {
        0 => [&[0x76, 0xa9, 0x14][..], &hash[..20], &[0x88, 0xac]].concat(),
        1 => [&[0xa9, 0x14][..], &hash[..20], &[0x87]].concat(),
        2 => [&[0x00, 0x14][..], &hash[..20]].concat(),
        3 => [&[0x51, 0x20][..], &hash].concat(),
        4 => [&[0x21, 0x03][..], &hash, &[0xac]].concat(),
        5 => vec![0x51],
        _ => vec![0x52; random.below(400)],
    }
}

/// The 230 blocks of a test chain and their undo records, as a node wrote them. See
/// `tests/data/README.md`.
pub(crate) fn chain_of_a_node() -> Vec<(Vec<u8>, Vec<u8>)> {
    let blocks = split_records(include_bytes!("../data/regtest-230-blocks.dat"));
    let undos = split_records(include_bytes!("../data/regtest-230-undo.dat"));
    assert_eq!((blocks.len(), undos.len()), (230, 230));
    blocks.into_iter().zip(undos).collect()
}

/// Records one after the other, each after its size on four bytes, little-endian.
fn split_records(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    while let Some((size_bytes, rest)) = bytes.split_first_chunk() {
        let size = usize::try_from(u32::from_le_bytes(*size_bytes)).unwrap();
        let (record, after) = rest.split_at(size);
        records.push(record.to_vec());
        bytes = after;
    }
    records
}

/// What a serialized block does to the coins, and its hash.
pub(crate) fn changes_of(block_bytes: &[u8], height: u32) -> (BlockChanges, BlockHash) {
    let block = Block::decode_exact(block_bytes).unwrap();
    let mut transactions = Vec::new();
    for (position, transaction) in block.transactions.iter().enumerate() {
        let is_coinbase = position == 0;
        let txid = *transaction.txid().as_hash().as_bytes();
        let mut changes = TransactionChanges::default();
        if !is_coinbase {
            let inputs = transaction.inputs.iter();
            changes.spent = inputs.map(|input| input.previous_output.into()).collect();
        }
        for (output_index, output) in (0..).zip(&transaction.outputs) {
            if is_unspendable(&output.script_pubkey) {
                continue;
            }
            changes.created.push(CoinCreation {
                outpoint: OutPoint { txid, output_index },
                coin: Coin {
                    height,
                    is_coinbase,
                    amount_sats: u64::try_from(output.value.0).unwrap(),
                    script_pubkey: output.script_pubkey.clone(),
                },
                rule: CreationRule::MustBeNew,
            });
        }
        transactions.push(changes);
    }
    (BlockChanges { transactions }, block.block_hash())
}
