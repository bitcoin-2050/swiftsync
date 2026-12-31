# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Checks the blocks of Bitcoin in any order, without a set of coins, as the drafts BIP455, BIP456 and BIP457 describe it.

### Blocks and sums

- Check one block with its hints and the coins it spends, on any thread and in any order: `apply_hints`, `HintedBlock`.
- Get from each block its sums, the coins it spent, the outputs still unspent and its coinbase: `HintedOutcome`.
- Add up the sums of all the blocks, and know at the end whether each coin was right and spent once: `Aggregates`, `Aggregate`.
- Find two blocks whose coinbases have the same txid, the last check of the chain: `first_repeated_coinbase`, `CoinbaseEntry`.
- Leave out the two coinbases of mainnet that later ones replaced: `CoinbaseOutputs::of_block`.
- Hash coins under a secret drawn from the operating system for each validation: `CoinHasher`, `Salt`.

### Hints

- Read a hints file (BIP456) and check it whole, for any height or for yours: `Hintsfile`.
- Keep only the index of a hints file, and read the hints of a block from your own bytes: `HintsfileIndex`.
- Know which outputs of a block are still unspent, and how many in the whole file: `UnspentIndices`, `Hintsfile::unspent_output_count`.
- Write a hints file from lists of your own: `HintsfileWriter`.
- Make the hints file of a chain from its blocks and its unspent coins: `HintsfileGenerator`, `StoreAtTarget`, `UnspentAtTarget`.
- Give the hints in a format of your own: `BlockHints`.

### Coins that blocks spent

- Ask a peer for the coins that a block spent, all of them or the older ones alone (BIP455): `GetSpentCoins`, `Cutoff`.
- Answer such a request, from the record of a node or from a list of coins: `SpentCoinsMessage`, `ScriptForm`.
- Put the coins of an answer transaction by transaction, with those you kept: `SpentCoinsMessage::into_undo_of`, `SpentCoinsMessage::into_undo_with`.
- Name these messages and announce that you serve them: `GET_SPENT_COINS_COMMAND`, `SPENT_COINS_MESSAGE_TYPE`, `SPENT_COINS_FEATURE_ID`.
- Read and write the record of the coins that a block spent, as a node keeps it: `decode_block_undo`, `encode_block_undo`, `BlockUndo`.

### Lists of your own

- Compare two lists of anything on one machine, in any order, without sorting them: `CoinHasher::digest_of_bytes`, `CoinHasher::sum_of`.
- Compare the lists of two machines that share a secret, by sending one sum: `ListHasher`, `SharedSecret`, `Aggregate::to_bytes`.

### Errors, tests and limits

- Know why a block, a file or a message is refused: `StepFault`, `HintsfileError`, `SpentCoinsError`, `UndoDecodeError`, `GenerationError`.
- Know why a coin cannot be hashed or written: `HeightBeyondCode`, `CoinEncodeError`, `SpentCoinsEncodeError`.
- Choose the salt in your tests, never in a program, with the feature `insecure-fixed-secrets`: `Salt::from_bytes`.
- Scripts, amounts, maturity, headers and proof of work are not checked here: `HintedOutcome` gives you the coins to do it.
- A hints file has no checksum: a changed bit may read as another list, that only the sums of a chain tell: `Hintsfile`.
- The three BIPs are drafts, and a later text may change the bytes: `GetSpentCoins`, `SpentCoinsMessage`, `Hintsfile`.
- Rust 1.89 or later, on Linux, macOS and Windows. No `unsafe` code in this crate; the curve is a C library, so a C compiler has to be there.
