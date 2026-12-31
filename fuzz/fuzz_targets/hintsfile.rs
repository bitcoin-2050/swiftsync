// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A hints file from arbitrary bytes: it never panics, and a file that is accepted is written
//! again, from what was read, to the same bytes.
//!
//! When the first byte is odd, the target writes the header itself, for one block: the rest is its
//! list.

#![no_main]

use bitcoin2050_swiftsync::{Hintsfile, HintsfileError, HintsfileWriter};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Some((selector, rest)) = bytes.split_first() else {
        return;
    };
    let file = if selector % 2 == 1 {
        [b"UTXO\x00\x01\x00\x00\x00", rest].concat()
    } else {
        rest.to_vec()
    };
    let Ok(hintsfile) = Hintsfile::parse(&file) else {
        return;
    };
    assert_eq!(written_again(&hintsfile).as_deref(), Ok(&file[..]));
    let for_its_height = Hintsfile::parse_for_height(&file, hintsfile.target_height());
    assert_eq!(for_its_height, Ok(hintsfile));
});

fn written_again(hintsfile: &Hintsfile<'_>) -> Result<Vec<u8>, HintsfileError> {
    let mut writer = HintsfileWriter::new(hintsfile.target_height());
    for height in 1..=hintsfile.target_height() {
        writer.add_block(&hintsfile.block_unspent_indices(height)?)?;
    }
    writer.finish()
}
