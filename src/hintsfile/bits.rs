// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strings of bits: bit `j` is bit `j mod 8` of byte `j / 8`, the lowest first, as BIP456 packs
//! them.

const BITS_PER_BYTE: usize = 8;
/// A window holds 64 bits from the start of a byte, so at least this many from any bit of it.
const WINDOW_BITS: usize = 64 - (BITS_PER_BYTE - 1);

/// Appends bits.
#[derive(Debug, Default)]
pub(super) struct BitWriter {
    bytes: Vec<u8>,
    /// Bits not written yet, the first the lowest: always fewer than a byte holds.
    pending: u64,
    pending_count: u32,
}

impl BitWriter {
    /// Appends the `count` lowest bits of `value`, at most 32, the lowest first.
    pub(super) fn push_bits(&mut self, value: u32, count: u32) {
        let mask = (1_u64 << count) - 1;
        self.pending |= (u64::from(value) & mask) << self.pending_count;
        self.pending_count += count;
        while self.pending_count >= u8::BITS {
            let [lowest_byte, ..] = self.pending.to_le_bytes();
            self.bytes.push(lowest_byte);
            self.pending >>= u8::BITS;
            self.pending_count -= u8::BITS;
        }
    }

    pub(super) fn push_zeros(&mut self, count: u32) {
        let mut left = count;
        while left > 0 {
            let pushed = left.min(u32::BITS);
            self.push_bits(0, pushed);
            left -= pushed;
        }
    }

    /// The bytes, the unused bits of the last one zero.
    pub(super) fn into_bytes(mut self) -> Vec<u8> {
        if self.pending_count > 0 {
            let [last_byte, ..] = self.pending.to_le_bytes();
            self.bytes.push(last_byte);
        }
        self.bytes
    }
}

/// Reads bits from a borrowed string.
#[derive(Debug)]
pub(super) struct BitReader<'bytes> {
    bytes: &'bytes [u8],
    position: usize,
}

impl<'bytes> BitReader<'bytes> {
    pub(super) fn new(bytes: &'bytes [u8]) -> Self {
        BitReader { bytes, position: 0 }
    }

    /// The next `WINDOW_BITS` bits at least, the first the lowest; zeros after the end.
    fn window(&self) -> u64 {
        let unread = self
            .bytes
            .get(self.position / BITS_PER_BYTE..)
            .unwrap_or_default();
        let whole = unread
            .first_chunk()
            .map_or_else(|| last_window(unread), |chunk| u64::from_le_bytes(*chunk));
        whole >> (self.position % BITS_PER_BYTE)
    }

    /// The next `count` bits as a number, at most 32. The caller sized the string for all its
    /// reads.
    pub(super) fn read_bits(&mut self, count: u32) -> u32 {
        let mask = (1_u64 << count) - 1;
        let value = self.window() & mask;
        self.position += count as usize;
        // Never above 32 bits: the mask keeps `count` of them.
        u32::try_from(value).unwrap_or(u32::MAX)
    }

    /// Goes past the next one, and says how many zeros were before it; `None` when there is no
    /// one before bit `end`.
    pub(super) fn skip_past_next_one(&mut self, end: usize) -> Option<u32> {
        let mut zero_count = 0;
        loop {
            let unread_count = end.checked_sub(self.position)?;
            if unread_count == 0 {
                return None;
            }
            let looked_at = WINDOW_BITS.min(unread_count);
            let zeros_seen = self.window().trailing_zeros();
            if (zeros_seen as usize) < looked_at {
                self.position += zeros_seen as usize + 1;
                return Some(zero_count + zeros_seen);
            }
            self.position += looked_at;
            // At most `WINDOW_BITS`: it fits.
            zero_count += u32::try_from(looked_at).unwrap_or(u32::MAX);
        }
    }

    /// Whether every bit from here to the end of the last byte is zero.
    pub(super) fn is_rest_zero(&self) -> bool {
        let unread = self
            .bytes
            .get(self.position / BITS_PER_BYTE..)
            .unwrap_or_default();
        let Some((first_byte, others)) = unread.split_first() else {
            return true;
        };
        let is_first_zero = first_byte >> (self.position % BITS_PER_BYTE) == 0;
        is_first_zero && others.iter().all(|byte| *byte == 0)
    }
}

/// The last bytes of a string, fewer than eight, with zeros after them.
fn last_window(unread: &[u8]) -> u64 {
    let mut window = [0; size_of::<u64>()];
    for (target, byte) in window.iter_mut().zip(unread) {
        *target = *byte;
    }
    u64::from_le_bytes(window)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of BIP456: the string `11010010001` is the bytes `4B 04`.
    #[test]
    fn derived_a_string_is_packed_as_the_example_of_the_bip() {
        let mut writer = BitWriter::default();
        for bit in "11010010001".chars() {
            writer.push_bits(u32::from(bit == '1'), 1);
        }

        assert_eq!(writer.into_bytes(), [0x4b, 0x04]);
    }

    #[test]
    fn inverse_numbers_of_every_width_read_back() {
        let numbers: Vec<(u32, u32)> = (0..=32)
            .map(|width| {
                let largest = u32::try_from((1_u64 << width) - 1).unwrap();
                (0x9e37_79b9 & largest, width)
            })
            .collect();
        let mut writer = BitWriter::default();
        for (number, width) in &numbers {
            writer.push_bits(*number, *width);
        }
        let bytes = writer.into_bytes();

        let mut reader = BitReader::new(&bytes);
        for (number, width) in &numbers {
            assert_eq!(reader.read_bits(*width), *number, "{width} bits");
        }
        assert!(reader.is_rest_zero());
    }

    /// Runs of zeros shorter and longer than a window, from every bit of a byte.
    #[test]
    fn passing_the_zeros_before_each_one_are_counted() {
        let runs: Vec<u32> = (0..150).chain([500, 1_000, 0]).collect();
        let mut writer = BitWriter::default();
        for zero_count in &runs {
            writer.push_zeros(*zero_count);
            writer.push_bits(1, 1);
        }
        let bytes = writer.into_bytes();
        let end = bytes.len() * 8;

        let mut reader = BitReader::new(&bytes);
        for zero_count in &runs {
            assert_eq!(reader.skip_past_next_one(end), Some(*zero_count));
        }
        assert_eq!(reader.skip_past_next_one(end), None);
    }

    #[test]
    fn breaking_a_one_at_the_end_or_after_it_is_not_seen() {
        let bytes = [0x00, 0x04];

        assert_eq!(BitReader::new(&bytes).skip_past_next_one(11), Some(10));
        assert_eq!(BitReader::new(&bytes).skip_past_next_one(10), None);
        assert_eq!(BitReader::new(&[]).skip_past_next_one(0), None);
    }

    #[test]
    fn neutral_only_the_bits_not_read_yet_count_as_the_rest() {
        let mut reader = BitReader::new(&[0b0000_0111, 0x00]);

        assert!(!reader.is_rest_zero());
        assert_eq!(reader.read_bits(3), 0b111);
        assert!(reader.is_rest_zero());
        assert!(!BitReader::new(&[0x00, 0x80]).is_rest_zero());
    }
}
