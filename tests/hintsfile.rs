// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A hints file written, read back, and refused when it is not one.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

mod support;

use std::collections::HashSet;

use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};
use bitcoin2050_swiftsync::{
    CoinbaseOutputs, GenerationError, Hintsfile, HintsfileError, HintsfileGenerator,
    HintsfileIndex, HintsfileWriter, IndicesError, UnspentIndices,
};
use bitcoin2050_utxo_store::{BlockChanges, OutPoint};
use support::drawn_chain;

const HEADER_SIZE_BYTES: usize = 9;
const SAMPLE_BLOCKS: [&[u32]; 4] = [&[0], &[], &[3, 7, 12], &[1, 2, 3, 4, 5, 6, 7, 8, 9]];

fn indices(indices: &[u32]) -> UnspentIndices {
    UnspentIndices::new(indices.to_vec()).unwrap()
}

fn hintsfile_of(blocks: &[&[u32]]) -> Vec<u8> {
    let mut writer = HintsfileWriter::new(u32::try_from(blocks.len()).unwrap());
    for block in blocks {
        writer.add_block(&indices(block)).unwrap();
    }
    writer.finish().unwrap()
}

#[test]
fn passing_a_file_written_then_read_gives_every_block_back() {
    let bytes = hintsfile_of(&SAMPLE_BLOCKS);

    let hintsfile = Hintsfile::parse_for_height(&bytes, 4).unwrap();

    assert_eq!(hintsfile.target_height(), 4);
    for (height, block) in (1..).zip(SAMPLE_BLOCKS) {
        let read = hintsfile.block_unspent_indices(height).unwrap();
        assert_eq!(read.as_slice(), block);
        assert_eq!(
            (read.len(), read.is_empty()),
            (block.len(), block.is_empty())
        );
    }
    assert_eq!(hintsfile.unspent_output_count(), Ok(13));
}

/// The index keeps places, not the bytes: those of another file of the same shape give the list of that other file. The
/// documentation says so.
#[test]
fn neutral_the_index_does_not_tell_the_bytes_of_another_file() {
    let (mine, another) = (
        hintsfile_of(&[&[0], &[1, 2]]),
        hintsfile_of(&[&[0], &[0, 2]]),
    );
    let index = HintsfileIndex::of_file(&mine).unwrap();
    assert_eq!(index.unspent_indices(&mine, 2), Ok(indices(&[1, 2])));
    assert_eq!(index.unspent_indices(&another, 2), Ok(indices(&[0, 2])));
    let refused = index.unspent_indices(&another[..HEADER_SIZE_BYTES], 2);
    assert!(
        matches!(refused, Err(HintsfileError::Decode(_))),
        "{refused:?}"
    );
}

/// The bytes of BIP456: the magic, the version, the height, then the lists. The third one is its
/// worked example.
#[test]
fn derived_the_bytes_of_a_file_are_those_of_the_bip() {
    let bytes = hintsfile_of(&[&[], &[3, 7, 12]]);

    assert_eq!(bytes, *b"UTXO\x00\x02\x00\x00\x00\x00\x03\x0c\x0f\x25");
}

#[test]
fn neutral_the_index_alone_reads_as_the_whole_file() {
    let bytes = hintsfile_of(&SAMPLE_BLOCKS);
    let hintsfile = Hintsfile::parse(&bytes).unwrap();

    let index = HintsfileIndex::of_file_for_height(&bytes, 4).unwrap();

    assert_eq!(HintsfileIndex::of_file(&bytes), Ok(index.clone()));
    assert_eq!(index.target_height(), hintsfile.target_height());
    for height in 0..6 {
        assert_eq!(
            index.unspent_indices(&bytes, height),
            hintsfile.block_unspent_indices(height)
        );
    }
}

#[test]
fn breaking_a_block_the_file_does_not_speak_of_is_named() {
    let bytes = hintsfile_of(&SAMPLE_BLOCKS);
    let hintsfile = Hintsfile::parse(&bytes).unwrap();

    for height in [0, 5, u32::MAX] {
        assert_eq!(
            hintsfile.block_unspent_indices(height),
            Err(HintsfileError::BlockNotHinted { height })
        );
    }
}

#[test]
fn breaking_another_magic_or_version_is_refused() {
    let mut other_magic = hintsfile_of(&SAMPLE_BLOCKS);
    other_magic[0] = b'X';
    let mut other_version = hintsfile_of(&SAMPLE_BLOCKS);
    other_version[4] = 1;

    assert_eq!(
        Hintsfile::parse(&other_magic),
        Err(HintsfileError::UnknownMagic { found: *b"XTXO" })
    );
    assert_eq!(
        Hintsfile::parse(&other_version),
        Err(HintsfileError::UnsupportedVersion { found: 1 })
    );
}

/// Before anything after the header is read: the rest of this file is not a list.
#[test]
fn breaking_a_file_for_another_height_is_refused_before_its_lists() {
    let mut bytes = hintsfile_of(&SAMPLE_BLOCKS);
    bytes.truncate(HEADER_SIZE_BYTES);
    bytes.push(0xff);

    assert_eq!(
        Hintsfile::parse_for_height(&bytes, 935_000),
        Err(HintsfileError::ForAnotherHeight {
            expected: 935_000,
            found: 4,
        })
    );
}

#[test]
fn breaking_a_file_cut_anywhere_ends_early() {
    let bytes = hintsfile_of(&SAMPLE_BLOCKS);

    for size_bytes in 0..bytes.len() {
        let refusal = Hintsfile::parse(&bytes[..size_bytes]).unwrap_err();
        assert!(
            matches!(
                refusal,
                HintsfileError::Decode(DecodeError {
                    kind: DecodeErrorKind::UnexpectedEnd { .. },
                    ..
                })
            ),
            "cut at {size_bytes}: {refusal:?}"
        );
    }
}

/// The highest height there is, over a few thousand empty lists: nothing is reserved for the blocks
/// announced.
#[test]
fn breaking_a_huge_height_is_refused_where_the_file_ends() {
    let mut bytes = b"UTXO\x00\xff\xff\xff\xff".to_vec();
    bytes.resize(HEADER_SIZE_BYTES + 4_096, 0);

    assert_eq!(
        Hintsfile::parse(&bytes),
        Err(HintsfileError::Decode(DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 1,
                available_bytes: 0,
            },
            position_bytes: bytes.len(),
        }))
    );
}

#[test]
fn breaking_bytes_after_the_last_list_are_refused() {
    for blocks in [&SAMPLE_BLOCKS[..], &[&[]]] {
        let mut bytes = hintsfile_of(blocks);
        bytes.extend_from_slice(&[0x03, 0x0c, 0x0f, 0x25]);

        assert_eq!(
            Hintsfile::parse(&bytes),
            Err(HintsfileError::TrailingBytes { unread_bytes: 4 })
        );
    }
}

/// The error gives the place of the list in the file.
#[test]
fn breaking_a_list_that_is_refused_is_found_by_its_place() {
    let mut bytes = hintsfile_of(&[&[0], &[], &[3, 7, 12]]);
    // After the header, three bytes for the first list and one for the second.
    let position_bytes = HEADER_SIZE_BYTES + 3 + 1;
    bytes[position_bytes + 1] = 13;

    assert_eq!(
        Hintsfile::parse(&bytes),
        Err(HintsfileError::Indices {
            position_bytes,
            error: IndicesError::LastIndexMismatch {
                announced: 13,
                decoded: 12,
            },
        })
    );
}

#[test]
fn breaking_a_file_with_too_few_or_too_many_blocks_is_not_written() {
    let mut writer = HintsfileWriter::new(2);
    writer.add_block(&indices(&[])).unwrap();
    let mut full_writer = HintsfileWriter::new(1);
    full_writer.add_block(&indices(&[])).unwrap();

    assert_eq!(
        writer.finish(),
        Err(HintsfileError::BlockCountMismatch {
            target_height: 2,
            written_blocks: 1,
        })
    );
    assert_eq!(
        full_writer.add_block(&indices(&[1])),
        Err(HintsfileError::BlockCountMismatch {
            target_height: 1,
            written_blocks: 2,
        })
    );
    assert_eq!(full_writer.finish(), Ok(hintsfile_of(&[&[]])));
}

#[test]
fn breaking_a_generator_given_the_wrong_blocks_says_so() {
    let nothing_unspent: HashSet<OutPoint> = HashSet::new();
    let block = BlockChanges::default();
    let mut generator = HintsfileGenerator::new(2, &nothing_unspent);
    let spendable = CoinbaseOutputs::Spendable;

    for given in [0, 2] {
        assert_eq!(
            generator.add_block(given, &block, spendable),
            Err(GenerationError::BlockOutOfOrder { expected: 1, given })
        );
    }
    generator.add_block(1, &block, spendable).unwrap();
    assert_eq!(
        generator.finish(),
        Err(GenerationError::Hintsfile(
            HintsfileError::BlockCountMismatch {
                target_height: 2,
                written_blocks: 1,
            }
        ))
    );
}

/// The set of a store, or the outpoints alone: the same file.
#[test]
fn neutral_a_set_of_outpoints_gives_the_file_of_the_store() {
    let chain = drawn_chain(5);
    let survivors = chain.validate(&chain.hintsfile()).unwrap();
    let outpoints: HashSet<OutPoint> = survivors.iter().map(|coin| coin.outpoint).collect();

    let mut generator = HintsfileGenerator::new(chain.target_height(), &outpoints);
    let mut output_count = 0;
    for (height, block) in (1..).zip(&chain.blocks) {
        generator
            .add_block(height, block, CoinbaseOutputs::Spendable)
            .unwrap();
        for transaction in &block.transactions {
            output_count += transaction.created.len();
        }
    }
    let generated = generator.finish().unwrap();

    assert_eq!(generated.bytes, chain.hintsfile());
    assert_eq!(
        generated.hinted_output_count,
        u64::try_from(output_count).unwrap()
    );
}

/// The coinbase left out keeps no place in the numbers: the hints of the block start after it.
#[test]
fn inverse_the_outputs_of_a_replaced_coinbase_have_no_number() {
    let chain = drawn_chain(6);
    let with_others = chain
        .blocks
        .iter()
        .find(|block| {
            block
                .transactions
                .iter()
                .skip(1)
                .any(|other| !other.created.is_empty())
        })
        .unwrap();
    let every_outpoint: HashSet<OutPoint> = with_others
        .transactions
        .iter()
        .flat_map(|transaction| &transaction.created)
        .map(|creation| creation.outpoint)
        .collect();
    let count_with = |coinbase_outputs| {
        let mut generator = HintsfileGenerator::new(1, &every_outpoint);
        generator
            .add_block(1, with_others, coinbase_outputs)
            .unwrap();
        let bytes = generator.finish().unwrap().bytes;
        let hintsfile = Hintsfile::parse(&bytes).unwrap();
        hintsfile
            .block_unspent_indices(1)
            .unwrap()
            .as_slice()
            .to_vec()
    };

    let every_index = count_with(CoinbaseOutputs::Spendable);
    let without_coinbase = count_with(CoinbaseOutputs::Replaced);

    let coinbase_output_count = with_others.transactions[0].created.len();
    assert_eq!(every_index.len(), every_outpoint.len());
    assert_eq!(
        without_coinbase.len(),
        every_index.len() - coinbase_output_count
    );
    assert_eq!(without_coinbase.first(), Some(&0));
}
