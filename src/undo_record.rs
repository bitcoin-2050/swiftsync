// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The undo record of a block: the coins it spent, as nodes keep them in their `rev*.dat` files to
//! be able to take the block back.
//!
//! ```text
//! count of the transactions but the first | for each: count of its inputs | for each: the coin
//! coin := height and coinbase flag | 0, when the height is not 0 | amount | script
//! ```
//!
//! The counts are `CompactSize`s; the numbers, the amount and the script are written as in the
//! files of a node (`bitcoin2050-compact-encoding`).
//!
//! A record may come from anyone. What no node writes is refused, so that every record accepted has
//! one form only: written again, it gives the same bytes. Nodes are less strict when they read: the
//! version may be anything, a script that is too long becomes `OP_RETURN`, a key on no point of the
//! curve an empty script, and an amount past 64 bits wraps.

mod error;
#[cfg(test)]
mod tests;

use bitcoin2050_compact_encoding::{
    NODE_SCRIPT_FORM_COUNT, NodeScriptForm, VarIntError, append_node_script, decompress_amount,
    encode_var_int, node_script_form_of, read_var_int, write_node_script,
};
use bitcoin2050_primitives::constants::{
    MAX_BLOCK_WEIGHT_UNITS, MAX_SCRIPT_SIZE_BYTES, MIN_INPUT_SIZE_BYTES,
    MIN_TRANSACTION_SIZE_BYTES, WITNESS_SCALE_FACTOR,
};
use bitcoin2050_primitives::{ByteReader, write_compact_size};
use bitcoin2050_utxo_store::Coin;

pub use error::UndoDecodeError;

use crate::coin_code::CoinCode;
use crate::sizes::{reservable, size_as_u64};
use crate::writable_coin::{CoinEncodeError, WritableCoin};

/// The most transactions a block can hold, from its weight.
const MAX_TRANSACTIONS_PER_BLOCK: u64 =
    MAX_BLOCK_WEIGHT_UNITS / (WITNESS_SCALE_FACTOR * MIN_TRANSACTION_SIZE_BYTES as u64);
/// The most coins a block can spend, from its weight.
pub(crate) const MAX_INPUTS_PER_BLOCK: u64 =
    MAX_BLOCK_WEIGHT_UNITS / (WITNESS_SCALE_FACTOR * MIN_INPUT_SIZE_BYTES as u64);
/// The fewest bytes a coin takes: a height of 0, an amount and an empty script, one byte each.
const MIN_COIN_SIZE_BYTES: usize = 3;

/// The coins one block spent: a list for each transaction but the first, each in the order of the
/// inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockUndo {
    /// The coins, transaction by transaction.
    pub transactions: Vec<Vec<Coin>>,
}

/// Reads a whole undo record.
///
/// # Errors
///
/// [`UndoDecodeError`]: the first thing wrong.
pub fn decode_block_undo(record: &[u8]) -> Result<BlockUndo, UndoDecodeError> {
    let mut reader = ByteReader::new(record);
    let transaction_count = reader.read_compact_size()?;
    if transaction_count > MAX_TRANSACTIONS_PER_BLOCK {
        return Err(UndoDecodeError::TransactionCountAboveBound { transaction_count });
    }
    let mut transactions = Vec::with_capacity(reservable(transaction_count, &reader, 1));
    let mut input_total = 0;
    for _ in 0..transaction_count {
        let input_count = reader.read_compact_size()?;
        input_total = input_count.saturating_add(input_total);
        if input_total > MAX_INPUTS_PER_BLOCK {
            return Err(UndoDecodeError::InputCountAboveBound {
                input_count: input_total,
            });
        }
        transactions.push(read_coins(&mut reader, input_count)?);
    }
    reader.expect_end()?;
    Ok(BlockUndo { transactions })
}

fn read_coins(reader: &mut ByteReader<'_>, coin_count: u64) -> Result<Vec<Coin>, UndoDecodeError> {
    let mut coins = Vec::with_capacity(reservable(coin_count, reader, MIN_COIN_SIZE_BYTES));
    for _ in 0..coin_count {
        coins.push(read_coin(reader)?);
    }
    Ok(coins)
}

fn read_coin(reader: &mut ByteReader<'_>) -> Result<Coin, UndoDecodeError> {
    let code = CoinCode::from_raw(read_number_of_32_bits(reader)?);
    if code.height() > 0 {
        let position_bytes = reader.consumed_bytes();
        if read_number_of_32_bits(reader)? != 0 {
            return Err(UndoDecodeError::NonZeroVersion { position_bytes });
        }
    }
    let amount_sats = read_amount(reader)?;
    let script_pubkey = read_script(reader)?;
    Ok(Coin {
        height: code.height(),
        is_coinbase: code.is_coinbase(),
        amount_sats,
        script_pubkey: script_pubkey.into(),
    })
}

fn read_number(reader: &mut ByteReader<'_>, largest: u64) -> Result<u64, UndoDecodeError> {
    let position_bytes = reader.consumed_bytes();
    read_var_int(reader, largest).map_err(|error| match error {
        VarIntError::Truncated => UndoDecodeError::EndsEarly { position_bytes },
        VarIntError::AboveLargest { .. } => UndoDecodeError::NumberTooLarge { position_bytes },
    })
}

fn read_number_of_32_bits(reader: &mut ByteReader<'_>) -> Result<u32, UndoDecodeError> {
    let position_bytes = reader.consumed_bytes();
    let number = read_number(reader, u64::from(u32::MAX))?;
    u32::try_from(number).map_err(|_| UndoDecodeError::NumberTooLarge { position_bytes })
}

fn read_amount(reader: &mut ByteReader<'_>) -> Result<u64, UndoDecodeError> {
    let position_bytes = reader.consumed_bytes();
    let compressed = read_number(reader, u64::MAX)?;
    decompress_amount(compressed).map_err(|_| UndoDecodeError::AmountOutOfRange {
        position_bytes,
        compressed,
    })
}

fn read_script(reader: &mut ByteReader<'_>) -> Result<Vec<u8>, UndoDecodeError> {
    let position_bytes = reader.consumed_bytes();
    let size_code = u64::from(read_number_of_32_bits(reader)?);
    if let Some(form) = NodeScriptForm::from_size_code(size_code) {
        let payload = reader.read_bytes(form.payload_size_bytes())?;
        let mut script = Vec::new();
        append_node_script(form, payload, &mut script)
            .map_err(|_| UndoDecodeError::KeyNotOnCurve { position_bytes })?;
        return Ok(script);
    }
    // Every number below `NODE_SCRIPT_FORM_COUNT` names a form.
    let size_bytes = size_code.saturating_sub(NODE_SCRIPT_FORM_COUNT);
    if size_bytes > size_as_u64(MAX_SCRIPT_SIZE_BYTES) {
        return Err(UndoDecodeError::ScriptTooLong {
            position_bytes,
            size_bytes,
        });
    }
    let script = reader.read_bytes(usize::try_from(size_bytes).unwrap_or(usize::MAX))?;
    if node_script_form_of(script).is_some() {
        return Err(UndoDecodeError::NonCanonicalScript { position_bytes });
    }
    Ok(script.to_vec())
}

/// Writes `undo` as nodes do.
///
/// # Errors
///
/// [`CoinEncodeError`]: a coin that no node holds.
pub fn encode_block_undo(undo: &BlockUndo) -> Result<Vec<u8>, CoinEncodeError> {
    let mut record = Vec::new();
    write_compact_size(&mut record, size_as_u64(undo.transactions.len()));
    for coins in &undo.transactions {
        write_compact_size(&mut record, size_as_u64(coins.len()));
        for coin in coins {
            write_coin(&WritableCoin::new(coin)?, &mut record);
        }
    }
    Ok(record)
}

fn write_coin(coin: &WritableCoin<'_>, record: &mut Vec<u8>) {
    let mut write_number = |number| record.extend_from_slice(encode_var_int(number).as_bytes());
    write_number(u64::from(coin.code.raw()));
    if coin.code.height() > 0 {
        write_number(0);
    }
    write_number(coin.compressed_amount);
    write_node_script(coin.script_pubkey, record);
}
