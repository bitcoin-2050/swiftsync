// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The two messages of BIP455: a client asks a peer for the coins that a block spends
//! (`getbspent`), the peer gives them (`bspent`).
//!
//! The coins come from anyone, and nothing here says that they are true: the final check of BIP457
//! does. A message is only refused for what no honest peer can send, with bounds that come from the
//! weight of a block, and every message has one form only.
//!
//! Where BIP455 leaves a choice: the height and the coinbase flag are little-endian, as the numbers
//! beside them; the coins come by increasing input; a script that has a short form is never sent
//! whole.

mod error;
mod script_form;
#[cfg(test)]
mod tests;

use std::num::NonZeroU32;

use bitcoin2050_compact_encoding::decompress_amount;
use bitcoin2050_primitives::{
    BlockHash, BlockView, ByteReader, DecodeError, Hash256, write_compact_size,
};
use bitcoin2050_utxo_store::{Coin, OutPoint};

use error::InputIndexFault;
pub use error::{SpentCoinsEncodeError, SpentCoinsError};
pub use script_form::ScriptForm;
use script_form::{read_script, write_script};

use crate::coin_code::CoinCode;
use crate::sizes::{reservable, size_as_u64};
use crate::undo_record::{BlockUndo, MAX_INPUTS_PER_BLOCK};
use crate::writable_coin::WritableCoin;

/// The name of the request.
pub const GET_SPENT_COINS_COMMAND: &str = "getbspent";
/// The name of the answer.
pub const SPENT_COINS_COMMAND: &str = "bspent";
/// The type of the request on an encrypted connection (BIP324).
pub const GET_SPENT_COINS_MESSAGE_TYPE: u8 = 38;
/// The type of the answer on an encrypted connection (BIP324).
pub const SPENT_COINS_MESSAGE_TYPE: u8 = 39;
/// The feature that a peer who gives coins announces (BIP434).
pub const SPENT_COINS_FEATURE_ID: &[u8] = b"blockspentcoinsv1";
/// The data of this feature.
pub const SPENT_COINS_FEATURE_DATA: [u8; 1] = [0x00];
/// The most coins a block can spend: no message has more.
pub const MAX_SPENT_COINS_PER_BLOCK: u64 = MAX_INPUTS_PER_BLOCK;
/// Bytes of a request: a block hash and a height.
const REQUEST_SIZE_BYTES: usize = 32 + 4;
/// The fewest bytes a coin takes: its input, its code, an empty script, an amount.
const MIN_COIN_SIZE_BYTES: usize = 4 + 4 + 2 + 1;

/// Which coins a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cutoff {
    /// All of them.
    AllCoins,
    /// Those created below this height: a client that keeps the outputs of its last blocks has the
    /// others already.
    CreatedBefore(NonZeroU32),
}

impl Cutoff {
    fn from_raw(raw: u32) -> Cutoff {
        NonZeroU32::new(raw).map_or(Cutoff::AllCoins, Cutoff::CreatedBefore)
    }

    fn raw(self) -> u32 {
        match self {
            Cutoff::AllCoins => 0,
            Cutoff::CreatedBefore(height) => height.get(),
        }
    }

    /// Whether a coin created at `coin_height` is asked for.
    #[must_use]
    pub fn includes(self, coin_height: u32) -> bool {
        match self {
            Cutoff::AllCoins => true,
            Cutoff::CreatedBefore(height) => coin_height < height.get(),
        }
    }
}

/// A coin, and the input that spends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentCoin {
    /// The position of the input among all those of the block, without the one of the coinbase.
    pub input_index: u32,
    /// The coin.
    pub coin: Coin,
}

/// The request, `getbspent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetSpentCoins {
    /// The block that spends the coins.
    pub block_hash: BlockHash,
    /// Which of them.
    pub cutoff: Cutoff,
}

impl GetSpentCoins {
    /// The bytes of the message.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(REQUEST_SIZE_BYTES);
        message.extend_from_slice(self.block_hash.as_hash().as_bytes());
        message.extend_from_slice(&self.cutoff.raw().to_le_bytes());
        message
    }

    /// Reads a request.
    ///
    /// # Errors
    ///
    /// [`SpentCoinsError::Decode`]: it has not exactly 36 bytes.
    pub fn decode(message: &[u8]) -> Result<GetSpentCoins, SpentCoinsError> {
        let mut reader = ByteReader::new(message);
        let block_hash = read_block_hash(&mut reader)?;
        let cutoff = Cutoff::from_raw(reader.read_u32_le()?);
        reader.expect_end()?;
        Ok(GetSpentCoins { block_hash, cutoff })
    }
}

/// The answer, `bspent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentCoinsMessage {
    /// The block that spends the coins.
    pub block_hash: BlockHash,
    /// The coins, by increasing input.
    pub coins: Vec<SpentCoin>,
}

impl SpentCoinsMessage {
    /// The answer for a block whose undo record is `undo`.
    #[must_use]
    pub fn of_block_undo(
        block_hash: BlockHash,
        undo: &BlockUndo,
        cutoff: Cutoff,
    ) -> SpentCoinsMessage {
        SpentCoinsMessage::of_spent_coins(block_hash, undo.transactions.iter().flatten(), cutoff)
    }

    /// The answer for a block that spends `spent_coins`: all of them, in the order of its inputs.
    #[must_use]
    pub fn of_spent_coins<'coins>(
        block_hash: BlockHash,
        spent_coins: impl IntoIterator<Item = &'coins Coin>,
        cutoff: Cutoff,
    ) -> SpentCoinsMessage {
        let coins = (0..)
            .zip(spent_coins)
            .filter(|(_, coin)| cutoff.includes(coin.height))
            .map(|(input_index, coin)| SpentCoin {
                input_index,
                coin: coin.clone(),
            })
            .collect();
        SpentCoinsMessage { block_hash, coins }
    }

    /// The same coins, a list for each transaction of `block` but the first, as
    /// [`HintedBlock`](crate::HintedBlock) asks for them. `None` for the coins of another block, and when there is not
    /// one for each input, as in the answer to a request that left the recent coins out
    /// ([`Cutoff::CreatedBefore`]).
    #[must_use]
    pub fn into_undo_of(self, block: &BlockView<'_>) -> Option<BlockUndo> {
        self.into_undo_with(block, |_| None)
    }

    /// The same, where `own_coin` gives each coin that the answer leaves out: those of the last blocks, for a client that
    /// kept them and asked for the older ones alone ([`Cutoff::CreatedBefore`]). `None` when it has not one of them.
    #[must_use]
    pub fn into_undo_with(
        self,
        block: &BlockView<'_>,
        mut own_coin: impl FnMut(&OutPoint) -> Option<Coin>,
    ) -> Option<BlockUndo> {
        if self.block_hash != block.header.block_hash() {
            return None;
        }
        let mut coins = self.coins.into_iter().peekable();
        let mut input_index = 0_u32;
        let mut transactions = Vec::with_capacity(block.transactions.len());
        for transaction in block.transactions.iter().skip(1) {
            let mut spent = Vec::with_capacity(transaction.inputs().len());
            for input in transaction.inputs() {
                let given = coins.next_if(|given| given.input_index == input_index);
                let coin = given.map(|given| given.coin);
                let outpoint = OutPoint::from(input.previous_output());
                spent.push(coin.or_else(|| own_coin(&outpoint))?);
                input_index = input_index.checked_add(1)?;
            }
            transactions.push(spent);
        }
        coins.next().is_none().then_some(BlockUndo { transactions })
    }

    /// The bytes of the message.
    ///
    /// # Errors
    ///
    /// [`SpentCoinsEncodeError`]: a coin that no node holds, or inputs that are not increasing.
    pub fn encode(&self) -> Result<Vec<u8>, SpentCoinsEncodeError> {
        let mut message = self.block_hash.as_hash().as_bytes().to_vec();
        write_compact_size(&mut message, size_as_u64(self.coins.len()));
        let mut previous_index = None;
        for spent_coin in &self.coins {
            let input_index = spent_coin.input_index;
            check_input_index(input_index, previous_index)
                .map_err(|fault| fault.when_written(input_index))?;
            previous_index = Some(input_index);
            let coin = WritableCoin::new(&spent_coin.coin)?;
            message.extend_from_slice(&spent_coin.input_index.to_le_bytes());
            message.extend_from_slice(&coin.code.raw().to_le_bytes());
            write_script(coin.script_pubkey, &mut message);
            write_compact_size(&mut message, coin.compressed_amount);
        }
        Ok(message)
    }

    /// Reads an answer.
    ///
    /// # Errors
    ///
    /// [`SpentCoinsError`]: the first thing wrong.
    pub fn decode(message: &[u8]) -> Result<SpentCoinsMessage, SpentCoinsError> {
        let mut reader = ByteReader::new(message);
        let block_hash = read_block_hash(&mut reader)?;
        let coin_count = reader.read_compact_size()?;
        if coin_count > MAX_SPENT_COINS_PER_BLOCK {
            return Err(SpentCoinsError::CoinCountAboveLimit { coin_count });
        }
        let capacity = reservable(coin_count, &reader, MIN_COIN_SIZE_BYTES);
        let mut coins: Vec<SpentCoin> = Vec::with_capacity(capacity);
        for _ in 0..coin_count {
            let previous_index = coins.last().map(|spent_coin| spent_coin.input_index);
            coins.push(read_spent_coin(&mut reader, previous_index)?);
        }
        reader.expect_end()?;
        Ok(SpentCoinsMessage { block_hash, coins })
    }
}

fn read_block_hash(reader: &mut ByteReader<'_>) -> Result<BlockHash, DecodeError> {
    let bytes = reader.read_array()?;
    Ok(BlockHash::from_hash(Hash256::from_bytes(bytes)))
}

fn read_spent_coin(
    reader: &mut ByteReader<'_>,
    previous_index: Option<u32>,
) -> Result<SpentCoin, SpentCoinsError> {
    let position_bytes = reader.consumed_bytes();
    let input_index = reader.read_u32_le()?;
    check_input_index(input_index, previous_index)
        .map_err(|fault| fault.when_read(input_index, position_bytes))?;
    let code = CoinCode::from_raw(reader.read_u32_le()?);
    let script_pubkey = read_script(reader)?;
    let amount_sats = read_amount(reader)?;
    let coin = Coin {
        height: code.height(),
        is_coinbase: code.is_coinbase(),
        amount_sats,
        script_pubkey: script_pubkey.into(),
    };
    Ok(SpentCoin { input_index, coin })
}

/// An input that a block can have, after that of the coin before. The rule for what is written and
/// for what is read.
fn check_input_index(input_index: u32, previous_index: Option<u32>) -> Result<(), InputIndexFault> {
    if u64::from(input_index) >= MAX_SPENT_COINS_PER_BLOCK {
        return Err(InputIndexFault::AboveLimit);
    }
    match previous_index {
        Some(previous_index) if input_index <= previous_index => {
            Err(InputIndexFault::NotAfter { previous_index })
        }
        Some(_) | None => Ok(()),
    }
}

fn read_amount(reader: &mut ByteReader<'_>) -> Result<u64, SpentCoinsError> {
    let position_bytes = reader.consumed_bytes();
    let compressed = reader.read_compact_size()?;
    decompress_amount(compressed).map_err(|_| SpentCoinsError::AmountOutOfRange {
        compressed,
        position_bytes,
    })
}
