# bitcoin2050-swiftsync

[![tests](https://github.com/bitcoin-2050/swiftsync/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/swiftsync/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-swiftsync)](https://crates.io/crates/bitcoin2050-swiftsync) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-swiftsync)](https://docs.rs/bitcoin2050-swiftsync) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/swiftsync/blob/main/LICENSE)

![bitcoin2050-swiftsync checks the blocks of a chain in any order: two sums are compared at the end, and they are equal when everything was true.](https://bitcoin2050.org/pictures/swiftsync/cover.svg)

A Bitcoin node checks every block since 2009, one after the other. SwiftSync removes this order: the blocks are checked in any order, on as many threads as you have, without a set of coins, and a last comparison of two sums says whether everything was true. This crate does it, as BIP455, BIP456 and BIP457 describe it. The same comparison tells whether two lists of anything hold the same lines.

```sh
cargo add bitcoin2050-swiftsync
```

Its license is the GNU AGPL, version 3 or later: when others get a program built with this crate, or use it over a network, you offer them its whole source under the same license ([License](#license)).

It builds a C library, that of the curve of Bitcoin's keys: a C compiler has to be there. Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_swiftsync::{CoinHasher, Salt};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let received = ["1,apples", "2,pears", "3,plums"];
    let in_stock = ["3,plums", "1,apples", "2,pears"];
    let one_is_gone = ["3,plums", "1,apples"];

    let hasher = CoinHasher::new(&Salt::from_operating_system()?); // a new secret each time
    let sum = hasher.sum_of(received);
    println!("the same lines in stock: {}", sum == hasher.sum_of(in_stock));
    println!("and without the pears: {}", sum == hasher.sum_of(one_is_gone));
    Ok(())
}
```

```text
the same lines in stock: true
and without the pears: false
```

A chain is checked with such sums: one of the coins that the blocks create, one of those that they spend.

| You want to | Look at |
| --- | --- |
| check the blocks of a chain in any order | [a chain of blocks](#check-a-chain-of-blocks) |
| know what else a node has to check | [what is left to you](#what-is-left-to-you) |
| make the hints file of your own chain | [from its blocks and its coins](#make-the-hints-of-your-own-chain) |
| read or write a hints file | [its lists](#read-a-hints-file-and-make-one) |
| ask a peer for the coins that a block spent | [ask, and answer](#ask-a-peer-for-coins-and-answer) |
| compare two lists, too large to sort | [on one machine](#compare-two-lists-without-sorting-them) |
| compare two tables without sending them | [on two machines](#compare-two-machines) |
| check the chain of your own node, signatures and all | the crate [`bitcoin2050-validation`](https://github.com/bitcoin-2050/validation) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/swiftsync/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

## Compare two lists without sorting them

The comparison needs no chain. Whatever comes in one side and must go out of the other can be added up in any order, on any thread: two copies of a table, what a warehouse received and what it holds. `sum_of`, as above, takes a whole list. When the lines of both lists come one by one, or mixed, add each to its side. In the names of this crate an *input* is a line of one list, an *output* a line of the other, and a *coin* is any bytes:

```rust
use bitcoin2050_swiftsync::{Aggregates, CoinHasher, Salt};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let hasher = CoinHasher::new(&Salt::from_operating_system()?);
    let mut sums = Aggregates::default();
    for line in ["1,apples", "2,pears", "3,plums"] {
        sums.add_input(&hasher.digest_of_bytes(line.as_bytes()));
    }
    for line in ["3,plums", "1,apples", "2,pears"] {
        sums.add_output(&hasher.digest_of_bytes(line.as_bytes()));
    }
    assert!(sums.are_equal()); // the same lines, in another order
    Ok(())
}
```

The answer is yes or no. To find which lines differ, share them out by the first byte of their hash, the same on both sides whatever their order, and keep a pair of sums for each share: only the lines of the shares that differ are looked at again. And a line that is twice on both sides is right too: the sums count, they do not judge.

## Compare two machines

![Each server makes the sum of its lines: 32 bytes travel, and say whether both have the same table.](https://bitcoin2050.org/pictures/swiftsync/two-machines.svg)

Two servers must hold the same table, or the same folder. Give both the same secret, once, and each makes the sum of its own lines: 32 bytes travel, and not the table.

```rust
use std::error::Error;

use bitcoin2050_swiftsync::{ListHasher, SharedSecret};

/// The sum of the lines of a table, whatever their order.
fn sum_of(secret: &SharedSecret, lines: &[&str]) -> [u8; 32] {
    ListHasher::new(secret).sum_of(lines).to_bytes()
}

fn main() -> Result<(), Box<dyn Error>> {
    // Once: 64 bytes to copy to the other machine, in a file that only its owner reads.
    let secret = *SharedSecret::from_operating_system()?.as_bytes();

    let here = sum_of(&SharedSecret::from_bytes(secret), &["apples,3", "pears,5"]);
    let there = sum_of(&SharedSecret::from_bytes(secret), &["pears,5", "apples,3"]);
    assert_eq!(here, there);
    Ok(())
}
```

The other machine has no Rust? The hash of a line is the SHA-256 of the 64 bytes of the secret, then of the line. It is read as a number of 32 bytes, the smallest byte first, and the sum is what is left of the total once 2²⁵⁶ is taken away as often as it can be.

Whoever sees the sums on the way learns no line of the table, only whether it is empty or has changed since the last time. They can still change a sum, and make that of a longer line from that of a table with a single one: send them over a connection that you trust. **Whoever reads the secret, and can write in one of the tables, can make it wrong with the same sum**: the two sides must trust each other for that. A sum says neither who made it nor when: sign it if somebody asks one day.

## Check a chain of blocks

![The coins created and not kept make one sum, the coins spent another: they are equal at the end, or something is false.](https://bitcoin2050.org/pictures/swiftsync/chain.svg)

Two things come from outside, and none is trusted: a file of hints, which says which outputs are still unspent at the end, and the coins that each block spends, which a peer gives. An output said to be unspent is kept. Each of the others is added to a first sum, and each coin spent to a second one. After the last block, both sums are equal, or somebody lied.

**Whoever has the coins of the last block can make the hints**: a node that is already there, once, for all the others. [Make them from yours](#make-the-hints-of-your-own-chain). A wrong hint does not make you accept a wrong chain: the sums differ.

```sh
cargo add bitcoin2050-swiftsync bitcoin2050-consensus bitcoin2050-primitives bitcoin2050-utxo-store
```

It builds a C library, that of the curve of Bitcoin's keys: a C compiler has to be there.

```rust
use std::error::Error;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::BlockView;
use bitcoin2050_swiftsync::{
    Aggregates, CoinHasher, CoinbaseEntry, CoinbaseOutputs, HintedBlock, Hintsfile, Salt,
    apply_hints, decode_block_undo, first_repeated_coinbase,
};
use bitcoin2050_utxo_store::{BlockChanges, CoinCreation, CreationRule};

/// A block as a node keeps it: its bytes, and its record in `rev*.dat`, the coins that it spent.
struct StoredBlock {
    height: u32,
    bytes: Vec<u8>,
    spent_record: Vec<u8>,
}

/// What some of the blocks say, in any order.
#[derive(Default)]
struct Part {
    sums: Aggregates,
    coinbases: Vec<CoinbaseEntry>,
    unspent: Vec<CoinCreation>,
}

/// The work of one thread, on the blocks it is given.
fn check(
    blocks: impl Iterator<Item = StoredBlock>,
    hints: &Hintsfile<'_>,
    hasher: &CoinHasher,
) -> Result<Part, Box<dyn Error>> {
    let mut part = Part::default();
    for StoredBlock { height, bytes, spent_record } in blocks {
        let block = BlockView::decode_exact(&bytes)?;
        let hinted = HintedBlock {
            height,
            changes: &BlockChanges::of_block(&block, height, CreationRule::MustBeNew)?,
            spent_coins: &decode_block_undo(&spent_record)?,
            hints: &hints.block_unspent_indices(height)?,
            coinbase_outputs: CoinbaseOutputs::of_block(Network::Mainnet, height, &block.block_hash()),
        };
        let outcome = apply_hints(&hinted, hasher)?;
        // Here, check the rest of the block: see "What is left to you".
        part.sums = part.sums.combined_with(outcome.aggregates);
        part.coinbases.extend(outcome.coinbase);
        part.unspent.extend(outcome.survivors);
    }
    Ok(part)
}

/// The coins unspent at the height of the hints, once every block from 1 on is in a part.
fn conclude(parts: Vec<Part>) -> Result<Vec<CoinCreation>, Box<dyn Error>> {
    let mut all = Part::default();
    for part in parts {
        all.sums = all.sums.combined_with(part.sums);
        all.coinbases.extend(part.coinbases);
        all.unspent.extend(part.unspent);
    }
    if first_repeated_coinbase(&mut all.coinbases).is_some() || !all.sums.are_equal() {
        return Err("a hint, a coin or the chain is wrong".into());
    }
    Ok(all.unspent)
}

fn main() -> Result<(), Box<dyn Error>> {
    // Nothing to check, so that this runs as it is. Put your blocks and their hints here.
    let hints_file = b"UTXO\x00\x00\x00\x00\x00"; // of a chain without a block after the first
    let hints = Hintsfile::parse(hints_file)?;
    // A new secret each time: without it, someone could prepare lies that cancel out.
    let hasher = CoinHasher::new(&Salt::from_operating_system()?);

    let part = check(std::iter::empty(), &hints, &hasher)?;
    println!("{} coins unspent", conclude(vec![part])?.len());
    Ok(())
}
```

Call `check` on as many threads as you like, a clone of the hasher to each, whatever blocks each takes. If the answer is no, check the chain in the usual way: it will tell you whether the chain is wrong, or whether you were lied to.

Give the blocks from 1 to `hints.target_height()`, no more and no less: if the chain went on since, stop there.

**A check that is stopped starts again from the first block.** Its secret and its sums stay in memory, on purpose: whoever reads the secret can prepare lies that cancel out.

Use it when you write a node or a tool that has the whole history to check, when you serve the coins that blocks spent, or when you want to make a hints file from your own node.

| | **This crate** | `hintsfile` | |
| --- | ---: | ---: | ---: |
| Read the hints of 100,000 blocks | **108 ms** | 124 ms | 1.16× faster |
| Write them | **87.2 ms** | 117 ms | 1.3× faster |
| Apply the hints to a block of 6,000 inputs | **612 µs** | not offered | |
| Read the coins that a block spends, from a peer | **161 µs** | not offered | |

A list of 100,000 lines of 40 bytes is added up in **1.9 ms**, as fast as the same sum written by hand with `sha2` 0.11.3. The lead over a sort comes from the threads: give each its share of the lines, and add up their sums with `combined_with`.

One thread of a 64-bit ARM processor, `hintsfile` 0.2.1. Measure it again: `cargo run --release --manifest-path comparison/Cargo.toml`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | `hintsfile` | |
| --- | ---: | ---: | ---: |
| Read the hints of 100,000 blocks | **191 ms** | 282 ms | 1.5× faster |
| Write them | **142 ms** | 216 ms | 1.5× faster |
| Apply the hints to a block of 6,000 inputs | **2.1 ms** | not offered | |
| Read the coins that a block spends, from a peer | **220 µs** | not offered | |

The list of 100,000 lines takes **7.7 ms** there, 4.5× less than the 34.7 ms of the sum written by hand with `sha2`: without instructions for SHA-256, the processor hashes eight lines side by side.

<!-- end of x86-64 -->

## What is left to you

`apply_hints` and the two sums say that each coin was created before it was spent, and spent once. The rest is yours, block by block:

- **that the transactions are those of the header, and the witnesses those that the coinbase commits to**: `block.integrity()` is `BlockIntegrity::Whole`. Without it, somebody can change who is paid, and the sums are still equal;
- the headers: their order, their proof of work and their difficulty, with [`bitcoin2050-consensus`](https://github.com/bitcoin-2050/consensus);
- the scripts and the signatures, with [`bitcoin2050-script`](https://github.com/bitcoin-2050/script). The coins that it asks for are in the record of the block, `decode_block_undo(&spent_record)?.transactions`: a list for each transaction but the first, in the order of its inputs;
- the amounts, the fees and the subsidy; the hundred blocks that a coinbase waits before it is spent; the lock times. The same coins, one after the other for the whole block and each with its outpoint, are in `outcome.spent.spent`.

Block 0 has no hint: its coin can never be spent. Nor have the outputs that nobody can spend, those that start with `OP_RETURN`: this crate leaves them out by itself.

## Read a hints file, and make one

A hints file has a list for each block: which of its outputs are still unspent. This writes one of two blocks, and reads it back:

```rust
use bitcoin2050_swiftsync::{Hintsfile, HintsfileError, HintsfileWriter, UnspentIndices};

fn main() -> Result<(), HintsfileError> {
    let mut writer = HintsfileWriter::new(2);
    // Block 1: nothing is left. Block 2: outputs 3, 7 and 12 are still unspent, counted from 0 through the
    // whole block, one transaction after the other, without those that nobody can spend.
    writer.add_block(&UnspentIndices::default())?;
    writer.add_block(&UnspentIndices::new(vec![3, 7, 12]).unwrap())?;
    let file = writer.finish()?;
    assert_eq!(file.len(), 14);

    let hints = Hintsfile::parse_for_height(&file, 2)?;
    assert!(hints.block_unspent_indices(2)?.contains(7));
    assert_eq!(hints.unspent_output_count()?, 3);
    Ok(())
}
```

## Make the hints of your own chain

![A node that is already there makes the hints once, for all the others.](https://bitcoin2050.org/pictures/swiftsync/hints.svg)

You need the blocks from 1 on, and the coins unspent after the last one, in a store of [`bitcoin2050-utxo-store`](https://github.com/bitcoin-2050/utxo-store). Add the same crates as [to check a chain](#check-a-chain-of-blocks):

```rust
use std::error::Error;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::BlockView;
use bitcoin2050_swiftsync::{CoinbaseOutputs, HintsfileGenerator, StoreAtTarget};
use bitcoin2050_utxo_store::{BlockChanges, CreationRule, PageStore};

/// `blocks` gives the raw bytes of block 1, then 2, up to the last block of `store`.
fn hints_of(
    blocks: impl Iterator<Item = Vec<u8>>,
    store: &PageStore,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let unspent = StoreAtTarget(store);
    let mut generator = HintsfileGenerator::new(store.last_commit().tag.height, &unspent);
    for (height, bytes) in (1..).zip(blocks) {
        let block = BlockView::decode_exact(&bytes)?;
        let changes = BlockChanges::of_block(&block, height, CreationRule::MustBeNew)?;
        let coinbase = CoinbaseOutputs::of_block(Network::Mainnet, height, &block.block_hash());
        generator.add_block(height, &changes, coinbase)?;
    }
    Ok(generator.finish()?.bytes)
}
```

## Ask a peer for coins, and answer

A node keeps the coins that each block spent, in its `rev*.dat` files. `decode_block_undo` reads one of these records, and the answer to a peer is one call away. With `bitcoin2050-primitives` and `bitcoin2050-utxo-store` added, both sides in one program:

```rust
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{
    BlockUndo, Cutoff, GetSpentCoins, SpentCoinsMessage, decode_block_undo, encode_block_undo,
};
use bitcoin2050_utxo_store::Coin;

fn main() {
    let coin = Coin {
        height: 170,
        is_coinbase: false,
        amount_sats: 1_000_000_000,
        script_pubkey: vec![0x51].into(),
    };
    let undo = BlockUndo { transactions: vec![vec![coin]] };
    let record = encode_block_undo(&undo).unwrap();

    // What the client sends.
    let request = GetSpentCoins { block_hash: BlockHash::default(), cutoff: Cutoff::AllCoins };
    let received = GetSpentCoins::decode(&request.encode()).unwrap();

    // What the server answers, from its record.
    let undo = decode_block_undo(&record).unwrap();
    let answer = SpentCoinsMessage::of_block_undo(received.block_hash, &undo, received.cutoff);
    let message = answer.encode().unwrap();

    let coins = SpentCoinsMessage::decode(&message).unwrap().coins;
    assert_eq!(coins[0].coin.amount_sats, 1_000_000_000);
}
```

To check the block with it, `message.into_undo_of(&block)` puts the coins of the answer transaction by transaction, as `apply_hints` asks for them.

A client that keeps the outputs of its last blocks asks only for the older coins, with `Cutoff::CreatedBefore`. `into_undo_with` then puts its own coins beside those of the answer.

## The BIPs are drafts

The three texts are not final: this crate follows commit `73d7c70` of [pull request 2152](https://github.com/bitcoin/bips/pull/2152). If they change, the bytes change, and so will the version of this crate.

Where the drafts say nothing, a message or a file that could be written in two ways is taken in one of them alone. A record of a node that holds an amount above 21 million coins is refused too, however it is written: no node writes one.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play check-in-any-order` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| check where every coin goes, from the last block to the first | [check-in-any-order](https://bitcoin2050.org/cookbook/swiftsync/check-in-any-order/) |
| check the yearly count of a shop | [check-stock](https://bitcoin2050.org/cookbook/swiftsync/check-stock/) |
| check a chain with the coins of somebody else | [check-with-lent-coins](https://bitcoin2050.org/cookbook/swiftsync/check-with-lent-coins/) |
| compare two copies of a table | [compare-tables](https://bitcoin2050.org/cookbook/swiftsync/compare-tables/) |
| make the hints of a chain | [make-hints](https://bitcoin2050.org/cookbook/swiftsync/make-hints/) |
| keep who came each day | [who-came](https://bitcoin2050.org/cookbook/swiftsync/who-came/) |

It is also in [meter-readings](https://bitcoin2050.org/cookbook/trades/meter-readings/), [rushes-shuttle](https://bitcoin2050.org/cookbook/trades/rushes-shuttle/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

`cargo test` takes a minute. The next line compares this crate with the one of an author of BIP456. The last one looks for bytes that break it, until you stop it: it needs the nightly compiler and `cargo-fuzz`.

```sh
git clone https://github.com/bitcoin-2050/swiftsync && cd swiftsync
cargo test
cargo test --manifest-path comparison/Cargo.toml
(cd fuzz && cargo +nightly fuzz run --fuzz-dir . hintsfile)
```

- Whole chains, followed with a set of coins kept the usual way beside: the same coins at the end, and no lie accepted, in a hint, in a coin or in the chain itself.
- The blocks and the undo records of a node, from the first to the last.
- `hintsfile`, by an author of BIP456, writes the same bytes and reads the same lists.

## Limits

A hints file has no checksum. One bit changed in it is often read as another list, without an error: one bit out of two in a file whose blocks have long lists. For a chain, the sums differ at the end, and nothing passes. If you use the format for lists of your own, `UnspentIndices` and `HintsfileWriter`, add a checksum. Their numbers go up to 111,110, the most outputs that a block can have.

It opens no connection, reads no file of a node by itself, and does not follow a chain after the height of the hints: put the final set in a store, for instance [`bitcoin2050-utxo-store`](https://github.com/bitcoin-2050/utxo-store), and go on from there.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. GNU Affero General Public License, version 3 or later. If you give others a program built with this code, or let them use it over a network, you owe them its source under the same license.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
