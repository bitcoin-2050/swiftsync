// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a message and an undo record both check of a coin before they write it, so that what is
//! written always reads back.

use std::fmt;

use bitcoin2050_compact_encoding::compress_amount;
use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_utxo_store::Coin;

use crate::coin_code::{CoinCode, HeightBeyondCode};

/// Why a coin cannot be written. No node holds such a coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinEncodeError {
    /// Its height does not fit 31 bits.
    HeightBeyondCode(HeightBeyondCode),
    /// It is worth more than 21 million coins.
    AmountAboveMaxMoney {
        /// Its amount.
        amount_sats: u64,
    },
    /// Its script is longer than 10,000 bytes, so nobody can spend it.
    ScriptTooLong {
        /// The size of the script.
        size_bytes: usize,
    },
}

impl fmt::Display for CoinEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoinEncodeError::HeightBeyondCode(error) => write!(formatter, "{error}"),
            CoinEncodeError::AmountAboveMaxMoney { amount_sats } => write!(
                formatter,
                "a coin of {amount_sats} satoshis, above the 21 million coins"
            ),
            CoinEncodeError::ScriptTooLong { size_bytes } => write!(
                formatter,
                "a coin with a script of {size_bytes} bytes, above {MAX_SCRIPT_SIZE_BYTES}"
            ),
        }
    }
}

impl std::error::Error for CoinEncodeError {}

/// The fields of a coin, ready to write.
pub(crate) struct WritableCoin<'coin> {
    pub(crate) code: CoinCode,
    pub(crate) compressed_amount: u64,
    pub(crate) script_pubkey: &'coin [u8],
}

impl WritableCoin<'_> {
    pub(crate) fn new(coin: &Coin) -> Result<WritableCoin<'_>, CoinEncodeError> {
        let code = CoinCode::of_coin(coin).map_err(CoinEncodeError::HeightBeyondCode)?;
        let amount_sats = coin.amount_sats;
        let compressed_amount = compress_amount(amount_sats)
            .map_err(|_| CoinEncodeError::AmountAboveMaxMoney { amount_sats })?;
        let size_bytes = coin.script_pubkey.len();
        if size_bytes > MAX_SCRIPT_SIZE_BYTES {
            return Err(CoinEncodeError::ScriptTooLong { size_bytes });
        }
        Ok(WritableCoin {
            code,
            compressed_amount,
            script_pubkey: &coin.script_pubkey,
        })
    }
}
