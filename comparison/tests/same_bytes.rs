// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `hintsfile` was written by an author of BIP456, and shares no code with this crate: both write
//! the same bytes, and read the same lists. And the sum of a list is the one written by hand with `sha2`.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::io::ErrorKind;

use bitcoin2050_swiftsync::{
    Hintsfile, HintsfileError, IndicesError, ListHasher, SALT_SIZE_BYTES, SharedSecret,
    UnspentIndices,
};
use bitcoin2050_swiftsync_comparison::{
    drawn_lists, read_with_ours, read_with_theirs, sum_by_hand, sum_with_ours, write_with_ours,
    write_with_theirs,
};
use hintsfile::ReadError;
use sha2::{Digest as _, Sha256};

/// The last output a block can have.
const LAST_INDEX: u32 = 111_110;

fn as_ours(lists: &[Vec<u32>]) -> Vec<UnspentIndices> {
    let ours = lists.iter().cloned().map(UnspentIndices::new);
    ours.collect::<Result<_, _>>().unwrap()
}

/// The densities a block can have, from no output to every one, around each size of a number.
fn lists_of_every_density() -> Vec<Vec<u32>> {
    let mut lists = vec![Vec::new()];
    for step in [1, 2, 3, 7, 100, 5_000] {
        for last in [0, 1, 12, 252, 253, 65_535, 65_536, LAST_INDEX] {
            let mut list: Vec<u32> = (0..=last).rev().step_by(step).collect();
            list.reverse();
            lists.push(list);
        }
    }
    lists
}

fn read_by_ours(file: &[u8]) -> Vec<Vec<u32>> {
    let mut lists = Vec::new();
    read_with_ours(file, |list| lists.push(list.to_vec())).unwrap();
    lists
}

fn read_by_theirs(file: &[u8]) -> Vec<Vec<u32>> {
    let mut lists = Vec::new();
    read_with_theirs(file, |list| lists.push(list.to_vec())).unwrap();
    lists
}

#[test]
fn passing_both_write_the_same_file() {
    for lists in [lists_of_every_density(), drawn_lists(500)] {
        let ours = write_with_ours(&as_ours(&lists)).unwrap();
        let theirs = write_with_theirs(&lists).unwrap();
        assert!(ours == theirs, "two files for the same lists");
    }
}

#[test]
fn inverse_each_reads_the_lists_the_other_wrote() {
    for lists in [lists_of_every_density(), drawn_lists(500)] {
        let ours = write_with_ours(&as_ours(&lists)).unwrap();
        let theirs = write_with_theirs(&lists).unwrap();
        assert!(
            read_by_theirs(&ours) == lists,
            "their reader finds other lists"
        );
        assert!(
            read_by_ours(&theirs) == lists,
            "our reader finds other lists"
        );
    }
}

#[test]
fn neutral_a_file_of_no_block_is_its_header_for_both() {
    let ours = write_with_ours(&[]).unwrap();

    assert_eq!(ours, write_with_theirs(&[]).unwrap());
    assert_eq!(ours.len(), 9);
    assert_eq!(read_by_theirs(&ours), read_by_ours(&ours));
}

#[test]
fn breaking_a_file_cut_anywhere_is_refused_by_both() {
    let file = write_with_ours(&as_ours(&drawn_lists(12))).unwrap();

    for size_bytes in 0..file.len() {
        assert!(matches!(
            read_with_theirs(&file[..size_bytes], |_| ()),
            Err(ReadError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            Hintsfile::parse(&file[..size_bytes]),
            Err(HintsfileError::Decode(_))
        ));
    }
}

/// Bits that BIP456 says are zero: the other crate ignores them, this one refuses the file, so
/// that a list has one form only.
#[test]
fn derived_this_reader_is_stricter_on_unused_bits() {
    let mut file = write_with_theirs(&[vec![3, 7, 12]]).unwrap();
    let low_part = file.len() - 2;
    file[low_part] |= 0x80;

    assert_eq!(read_by_theirs(&file), [vec![3, 7, 12]]);
    assert_eq!(
        read_with_ours(&file, |_| ()),
        Err(HintsfileError::Indices {
            position_bytes: 9,
            error: IndicesError::UnusedBitsSet,
        })
    );
}

/// Lines of every length around the ends of a block, an empty one included.
#[test]
fn passing_the_sum_of_a_list_is_the_one_written_by_hand() {
    let secret = [0x5a; SALT_SIZE_BYTES];
    let lines: Vec<Vec<u8>> = (0..200).map(|length| vec![b'x'; length]).collect();
    let ours = sum_with_ours(&ListHasher::new(&SharedSecret::from_bytes(secret)), &lines);
    let by_hand = sum_by_hand(&Sha256::new_with_prefix(secret), &lines);
    assert_eq!(ours.to_bytes(), by_hand);
}
