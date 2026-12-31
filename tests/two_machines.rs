// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Two machines that share a secret compare a list by its sum, without sending it.

#![allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::Sha256;
use bitcoin2050_swiftsync::{
    Aggregate, Coin, ListHasher, OutPoint, SALT_SIZE_BYTES, SaltError, SharedSecret,
};

/// The sum that a machine makes of its list, from nothing but the bytes of the secret that it was given.
fn sum_of(secret: &[u8; SALT_SIZE_BYTES], lines: &[&str]) -> [u8; 32] {
    let hasher = ListHasher::new(&SharedSecret::from_bytes(*secret));
    let mut sum = Aggregate::ZERO;
    for line in lines {
        let place = OutPoint {
            txid: [0; 32],
            output_index: 0,
        };
        let content = Coin {
            height: 0,
            is_coinbase: false,
            amount_sats: 0,
            script_pubkey: line.as_bytes().into(),
        };
        sum.add(&hasher.digest_of(&place, &content).unwrap());
    }
    sum.to_bytes()
}

fn new_secret() -> Result<[u8; SALT_SIZE_BYTES], SaltError> {
    Ok(*SharedSecret::from_operating_system()?.as_bytes())
}

#[test]
fn passing_the_same_lines_in_another_order_have_the_same_sum_on_both_machines() {
    let secret = new_secret().unwrap();
    let here = sum_of(&secret, &["apples,3", "pears,5", "plums,1"]);
    let there = sum_of(&secret, &["plums,1", "apples,3", "pears,5"]);
    assert_eq!(here, there);
}

/// The page says how to make the same sum in another language: with SHA-256 and an addition, and nothing of this crate.
#[test]
fn derived_the_sum_can_be_made_without_this_crate() {
    let secret = std::array::from_fn(|place| u8::try_from(place * 3).unwrap());
    let lines: Vec<String> = (0..50).map(|number| format!("line {number}")).collect();
    let hasher = ListHasher::new(&SharedSecret::from_bytes(secret));
    let mut sum = Aggregate::ZERO;
    let mut expected = [0_u8; 32];
    for line in &lines {
        sum.add(&hasher.digest_of_bytes(line.as_bytes()));
        let hash = Sha256::digest(&[&secret[..], line.as_bytes()].concat());
        let mut carried = 0;
        for (byte, added) in expected.iter_mut().zip(hash) {
            let total = u16::from(*byte) + u16::from(added) + carried;
            [*byte, _] = total.to_le_bytes();
            carried = total >> 8;
        }
    }
    assert_eq!(sum.to_bytes(), expected);
}

#[test]
fn breaking_one_line_changed_missing_or_twice_gives_another_sum() {
    let secret = new_secret().unwrap();
    let here = sum_of(&secret, &["apples,3", "pears,5"]);
    for other in [
        &["apples,3", "pears,6"][..],
        &["apples,3"],
        &["apples,3", "pears,5", "pears,5"],
        &[],
    ] {
        assert_ne!(here, sum_of(&secret, other), "{other:?}");
    }
}

/// Without the secret, the sum of a list that one guesses is not the sum that travels.
#[test]
fn neutral_another_secret_says_nothing_of_the_list() {
    let lines = ["apples,3", "pears,5"];
    let (first, second) = (new_secret().unwrap(), new_secret().unwrap());
    assert_ne!(first, second);
    assert_ne!(sum_of(&first, &lines), sum_of(&second, &lines));
}

/// A sum that travelled is taken back out of the total: what is left is what the other machine lacks.
#[test]
fn inverse_a_sum_read_from_its_bytes_is_the_one_written() {
    let secret = new_secret().unwrap();
    let whole = Aggregate::from_bytes(sum_of(&secret, &["apples,3", "pears,5"]));
    let part = Aggregate::from_bytes(sum_of(&secret, &["apples,3"]));
    let rest = whole.without(part);
    assert_eq!(rest.to_bytes(), sum_of(&secret, &["pears,5"]));
    assert_eq!(Aggregate::from_bytes(rest.to_bytes()), rest);
}

/// The bytes travel between two versions of a program: they never change.
#[test]
fn derived_the_bytes_start_with_the_least_significant_one() {
    let mut one = [0; 32];
    one[0] = 1;
    let mut below_two_to_the_64 = [0; 32];
    below_two_to_the_64[..8].fill(0xff);
    let sum = Aggregate::from_bytes(below_two_to_the_64).combined_with(Aggregate::from_bytes(one));
    let mut two_to_the_64 = [0; 32];
    two_to_the_64[8] = 1;
    assert_eq!(sum.to_bytes(), two_to_the_64);
    assert_eq!(Aggregate::ZERO.to_bytes(), [0; 32]);
}
