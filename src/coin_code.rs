// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The height of a coin and whether a coinbase created it, in one number of 32 bits: the height
//! shifted left by one, the flag in the lowest bit (BIP455). The messages, the hash of a coin and
//! the undo records of nodes all use it.

use std::fmt;

use bitcoin2050_utxo_store::Coin;

/// The highest height the code holds.
const MAX_CODE_HEIGHT: u32 = u32::MAX >> 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CoinCode(u32);

/// The height of a coin does not fit the 31 bits it is written on. No chain is that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeightBeyondCode {
    /// The height.
    pub height: u32,
}

impl fmt::Display for HeightBeyondCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a coin of height {}, above the {MAX_CODE_HEIGHT} that can be written",
            self.height
        )
    }
}

impl std::error::Error for HeightBeyondCode {}

impl CoinCode {
    pub(crate) fn of_coin(coin: &Coin) -> Result<CoinCode, HeightBeyondCode> {
        if coin.height > MAX_CODE_HEIGHT {
            return Err(HeightBeyondCode {
                height: coin.height,
            });
        }
        let shifted_height = coin.height << 1;
        Ok(CoinCode(shifted_height | u32::from(coin.is_coinbase)))
    }

    /// The code as read: every number of 32 bits is one.
    pub(crate) const fn from_raw(raw: u32) -> CoinCode {
        CoinCode(raw)
    }

    pub(crate) const fn raw(self) -> u32 {
        self.0
    }

    pub(crate) const fn height(self) -> u32 {
        self.0 >> 1
    }

    pub(crate) const fn is_coinbase(self) -> bool {
        self.0 & 1 == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(height: u32, is_coinbase: bool) -> Coin {
        Coin {
            height,
            is_coinbase,
            amount_sats: 1,
            script_pubkey: Vec::new().into(),
        }
    }

    /// The example of BIP455, on 8 bits: height `0010 0111`, coinbase, gives `0100 1111`.
    #[test]
    fn derived_the_code_is_the_example_of_the_bip() {
        let code = CoinCode::of_coin(&coin(0b0010_0111, true)).unwrap();

        assert_eq!(code.raw(), 0b0100_1111);
        assert_eq!(code.height(), 0b0010_0111);
        assert!(code.is_coinbase());
    }

    #[test]
    fn passing_the_highest_height_is_held_by_the_code() {
        let code = CoinCode::of_coin(&coin(MAX_CODE_HEIGHT, false)).unwrap();

        assert_eq!(code.height(), MAX_CODE_HEIGHT);
        assert!(!code.is_coinbase());
    }

    #[test]
    fn breaking_a_height_above_the_code_is_refused() {
        assert_eq!(
            CoinCode::of_coin(&coin(MAX_CODE_HEIGHT + 1, false)),
            Err(HeightBeyondCode {
                height: MAX_CODE_HEIGHT + 1
            })
        );
    }

    #[test]
    fn inverse_a_code_read_gives_the_height_and_the_flag_it_was_made_of() {
        for (height, is_coinbase) in [(0, false), (0, true), (1, true), (840_000, false)] {
            let written = CoinCode::of_coin(&coin(height, is_coinbase)).unwrap();
            let read = CoinCode::from_raw(written.raw());
            assert_eq!((read.height(), read.is_coinbase()), (height, is_coinbase));
        }
    }

    #[test]
    fn neutral_the_flag_does_not_change_the_height() {
        for is_coinbase in [false, true] {
            let code = CoinCode::of_coin(&coin(91_842, is_coinbase)).unwrap();
            assert_eq!(code.height(), 91_842);
        }
    }
}
