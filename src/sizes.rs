// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sizes in memory, as the messages and the files hold them.

use std::fmt;

use bitcoin2050_primitives::ByteReader;

/// A size in memory as a `u64`: exact on every 32- and 64-bit target.
pub(crate) fn size_as_u64(size: usize) -> u64 {
    u64::try_from(size).unwrap_or(u64::MAX)
}

/// The capacity to reserve for a count that was announced: no more than the bytes left can hold, when
/// each element takes `min_size_bytes` at least.
pub(crate) fn reservable(announced: u64, reader: &ByteReader<'_>, min_size_bytes: usize) -> usize {
    let fitting = reader.unread_byte_count() / min_size_bytes;
    usize::try_from(announced).map_or(fitting, |announced| announced.min(fitting))
}

/// `count` things as a message says them: a single one takes no s.
pub(crate) fn counted<Count: Copy + fmt::Display + PartialEq + From<u8>>(
    count: Count,
    thing: &str,
) -> String {
    let ending = if count == Count::from(1) { "" } else { "s" };
    format!("{count} {thing}{ending}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A few bytes may announce any count: only what follows them says how much memory to take.
    #[test]
    fn breaking_a_count_above_what_the_bytes_hold_reserves_what_they_hold() {
        let bytes = [0; 10];
        let reader = ByteReader::new(&bytes);

        assert_eq!(reservable(u64::MAX, &reader, 3), 3);
        assert_eq!(reservable(4, &reader, 3), 3);
    }

    #[test]
    fn passing_a_count_that_the_bytes_hold_is_reserved_whole() {
        let bytes = [0; 9];
        let reader = ByteReader::new(&bytes);

        assert_eq!(reservable(2, &reader, 3), 2);
    }

    #[test]
    fn derived_a_single_thing_is_said_without_an_s() {
        let said = [0_u32, 1, 2].map(|count| counted(count, "output"));
        assert_eq!(said, ["0 outputs", "1 output", "2 outputs"]);
    }
}
