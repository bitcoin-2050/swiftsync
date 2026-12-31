// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The salted hash of a coin, that the two sums of BIP457 add up.
//!
//! What is hashed, in this order: the height and the coinbase flag in one number of 32 bits,
//! little-endian; the script as a transaction carries it, its `CompactSize` length first; the
//! amount, on 8 bytes, little-endian; the outpoint as an input carries it. BIP457 leaves open the
//! order of the bytes of the first number, and whether the script keeps its length: nobody else
//! sees these hashes, and with the length two coins never give the same bytes.

use std::fmt;
#[cfg(not(windows))]
use std::fs::File;
use std::io;
#[cfg(not(windows))]
use std::io::Read as _;

use bitcoin2050_primitives::{ByteSink, Sha256, write_compact_size};
use bitcoin2050_utxo_store::{Coin, OutPoint};

use crate::aggregate::Aggregate;
use crate::coin_code::{CoinCode, HeightBeyondCode};
use crate::sizes::size_as_u64;

/// Bytes of the salt: a whole block of SHA-256, so that the state after it is computed once, and
/// each coin costs one block less.
pub const SALT_SIZE_BYTES: usize = 64;
/// Bytes of the hash of a coin.
pub(crate) const DIGEST_SIZE_BYTES: usize = 32;
/// Where the operating system serves its randomness.
#[cfg(not(windows))]
const OPERATING_SYSTEM_RANDOMNESS: &str = "/dev/urandom";
/// Windows serves its randomness by a call, not by a file.
#[cfg(windows)]
const OPERATING_SYSTEM_RANDOMNESS: &str = "the operating system";

/// The secret of one validation. It is drawn anew each time and stays in the program: whoever
/// knows it can look for false coins whose hashes add up to the same sum. To compare two lists on two machines, see [`SharedSecret`].
#[derive(Clone, PartialEq, Eq)]
pub struct Salt([u8; SALT_SIZE_BYTES]);

/// Never shows the salt.
impl fmt::Debug for Salt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Salt(secret)")
    }
}

/// The operating system gave no randomness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltError {
    /// What it reported.
    pub reason: String,
}

impl fmt::Display for SaltError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "no salt from {OPERATING_SYSTEM_RANDOMNESS}: {}",
            self.reason
        )
    }
}

impl std::error::Error for SaltError {}

impl Salt {
    /// A salt that everybody knows, for tests that must give the same result twice.
    ///
    /// Only with the feature `insecure-fixed-secrets`. Never turn it on in a program: a known salt lets
    /// anyone make a false set of coins that passes.
    #[cfg(any(test, feature = "insecure-fixed-secrets"))]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SALT_SIZE_BYTES]) -> Salt {
        Salt(bytes)
    }

    /// A new salt, from the randomness of the operating system.
    ///
    /// # Errors
    ///
    /// [`SaltError`]: do not start, rather than run with a salt that can be guessed.
    pub fn from_operating_system() -> Result<Salt, SaltError> {
        let mut bytes = [0_u8; SALT_SIZE_BYTES];
        fill_with_randomness(&mut bytes).map_err(|error| SaltError {
            reason: error.to_string(),
        })?;
        Ok(Salt(bytes))
    }
}

/// The secret that two programs of yours share to compare two lists: both make the same sum of the same lines, each on its own
/// machine, and only the sums travel.
///
/// It is a secret like the key of a safe: whoever reads it, and can write in one of the lists, can make it wrong with the same sum.
/// It is no [`Salt`], and validates no chain: [`apply_hints`](crate::apply_hints) does not take a [`ListHasher`].
#[derive(Clone, PartialEq, Eq)]
pub struct SharedSecret([u8; SALT_SIZE_BYTES]);

/// Never shows the secret.
impl fmt::Debug for SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SharedSecret(secret)")
    }
}

impl SharedSecret {
    /// A new secret, from the randomness of the operating system.
    ///
    /// # Errors
    ///
    /// [`SaltError`], as for a salt.
    pub fn from_operating_system() -> Result<SharedSecret, SaltError> {
        Salt::from_operating_system().map(|Salt(bytes)| SharedSecret(bytes))
    }

    /// The secret that another program of yours drew, and gave you by [`SharedSecret::as_bytes`]. Never take bytes that somebody
    /// chose.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SALT_SIZE_BYTES]) -> SharedSecret {
        SharedSecret(bytes)
    }

    /// The secret itself, to write in a file that only its owner reads, for [`SharedSecret::from_bytes`].
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SALT_SIZE_BYTES] {
        &self.0
    }
}

#[cfg(not(windows))]
fn fill_with_randomness(bytes: &mut [u8]) -> io::Result<()> {
    File::open(OPERATING_SYSTEM_RANDOMNESS)?.read_exact(bytes)
}

#[cfg(windows)]
fn fill_with_randomness(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(io::Error::from)
}

/// The salted hash of one coin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinDigest(pub(crate) [u8; DIGEST_SIZE_BYTES]);

/// Hashes coins under one salt. A clone hashes the same: give one to each thread.
#[derive(Clone)]
pub struct CoinHasher {
    /// SHA-256 after the salt: the hash of every coin starts from here.
    after_salt: Sha256,
}

/// Never shows the state after the salt: it is worth the salt itself.
impl fmt::Debug for CoinHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CoinHasher(secret)")
    }
}

impl CoinHasher {
    /// A hasher for `salt`.
    #[must_use]
    pub fn new(salt: &Salt) -> CoinHasher {
        let mut after_salt = Sha256::new();
        after_salt.update(&salt.0);
        CoinHasher { after_salt }
    }

    /// The hash of the coin at `outpoint`. Every field counts.
    ///
    /// # Errors
    ///
    /// [`HeightBeyondCode`] above height 2,147,483,647.
    pub fn digest_of(
        &self,
        outpoint: &OutPoint,
        coin: &Coin,
    ) -> Result<CoinDigest, HeightBeyondCode> {
        let mut gathered = GatheredCoin::EMPTY;
        write_hashed_coin(outpoint, coin, &mut gathered)?;
        if let Some(whole_coin) = gathered.into_whole() {
            return Ok(CoinDigest(
                self.after_salt.digest_after(whole_coin.as_ref()),
            ));
        }
        let mut hasher = self.after_salt.clone();
        write_hashed_coin(outpoint, coin, &mut hasher)?;
        Ok(CoinDigest(hasher.finalize()))
    }

    /// The hash of anything else: a row of a table, a serial number. For the sums of two lists of your own, that hold no
    /// coin.
    #[must_use]
    pub fn digest_of_bytes(&self, thing: &[u8]) -> CoinDigest {
        CoinDigest(self.after_salt.digest_after(thing))
    }

    /// The sum of the hashes of many things, as [`CoinHasher::digest_of_bytes`] gives each. Several are hashed side by side
    /// where the processor gains from it: on x86-64 without instructions for SHA-256, a list takes several times less.
    ///
    /// ```
    /// use bitcoin2050_swiftsync::{CoinHasher, Salt};
    ///
    /// let hasher = CoinHasher::new(&Salt::from_operating_system()?);
    /// let here = hasher.sum_of(["1,apples", "2,pears"]);
    /// let there = hasher.sum_of(["2,pears", "1,apples"]);
    /// assert_eq!(here, there);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn sum_of<Thing: AsRef<[u8]>>(&self, things: impl IntoIterator<Item = Thing>) -> Aggregate {
        let mut sum = Aggregate::ZERO;
        let mut waiting = Vec::with_capacity(HASHED_TOGETHER);
        for thing in things {
            waiting.push(thing);
            if waiting.len() == HASHED_TOGETHER {
                self.add_all(&waiting, &mut sum);
                waiting.clear();
            }
        }
        self.add_all(&waiting, &mut sum);
        sum
    }

    fn add_all(&self, things: &[impl AsRef<[u8]>], sum: &mut Aggregate) {
        for digest in self.after_salt.digest_many_after(things) {
            sum.add(&CoinDigest(digest));
        }
    }
}

/// Hashes the lines of a list under a secret that two machines share. A clone hashes the same: give one to each thread.
///
/// A chain of blocks is validated with a [`CoinHasher`], whose salt nobody else has. This one is refused there:
///
/// ```compile_fail,E0308
/// use bitcoin2050_swiftsync::{HintedBlock, HintedOutcome, ListHasher, StepFault, apply_hints};
///
/// fn validate(block: &HintedBlock<'_>, hasher: &ListHasher) -> Result<HintedOutcome, StepFault> {
///     apply_hints(block, hasher)
/// }
/// ```
///
/// ```
/// use bitcoin2050_swiftsync::{CoinHasher, HintedBlock, HintedOutcome, StepFault, apply_hints};
///
/// fn validate(block: &HintedBlock<'_>, hasher: &CoinHasher) -> Result<HintedOutcome, StepFault> {
///     apply_hints(block, hasher)
/// }
/// ```
#[derive(Clone)]
pub struct ListHasher {
    hasher: CoinHasher,
}

/// Never shows the state after the secret: it is worth the secret itself.
impl fmt::Debug for ListHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ListHasher(secret)")
    }
}

impl ListHasher {
    /// A hasher for `secret`.
    #[must_use]
    pub fn new(secret: &SharedSecret) -> ListHasher {
        ListHasher {
            hasher: CoinHasher::new(&Salt(secret.0)),
        }
    }

    /// The hash of a coin: see [`CoinHasher::digest_of`].
    ///
    /// # Errors
    ///
    /// [`HeightBeyondCode`] above height 2,147,483,647.
    pub fn digest_of(
        &self,
        outpoint: &OutPoint,
        coin: &Coin,
    ) -> Result<CoinDigest, HeightBeyondCode> {
        self.hasher.digest_of(outpoint, coin)
    }

    /// The hash of a line: the SHA-256 of the secret, then of the line.
    #[must_use]
    pub fn digest_of_bytes(&self, thing: &[u8]) -> CoinDigest {
        self.hasher.digest_of_bytes(thing)
    }

    /// The sum of the hashes of many lines, in any order: see [`CoinHasher::sum_of`].
    #[must_use]
    pub fn sum_of<Thing: AsRef<[u8]>>(&self, things: impl IntoIterator<Item = Thing>) -> Aggregate {
        self.hasher.sum_of(things)
    }
}

/// Adds up the hashes of coins, several hashed side by side: what [`CoinHasher::digest_of`] and [`Aggregate::add`] give one
/// after the other.
pub(crate) struct CoinSum<'hasher> {
    hasher: &'hasher CoinHasher,
    waiting: Vec<WholeCoin>,
    sum: Aggregate,
}

impl<'hasher> CoinSum<'hasher> {
    pub(crate) fn new(hasher: &'hasher CoinHasher) -> CoinSum<'hasher> {
        CoinSum {
            hasher,
            waiting: Vec::with_capacity(HASHED_TOGETHER),
            sum: Aggregate::ZERO,
        }
    }

    /// Adds the coin at `outpoint`.
    pub(crate) fn add(&mut self, outpoint: &OutPoint, coin: &Coin) -> Result<(), HeightBeyondCode> {
        let mut gathered = GatheredCoin::EMPTY;
        write_hashed_coin(outpoint, coin, &mut gathered)?;
        let Some(whole_coin) = gathered.into_whole() else {
            self.sum.add(&self.hasher.digest_of(outpoint, coin)?);
            return Ok(());
        };
        self.waiting.push(whole_coin);
        if self.waiting.len() == HASHED_TOGETHER {
            self.hash_those_that_wait();
        }
        Ok(())
    }

    /// The sum of all of them.
    pub(crate) fn total(mut self) -> Aggregate {
        self.hash_those_that_wait();
        self.sum
    }

    fn hash_those_that_wait(&mut self) {
        self.hasher.add_all(&self.waiting, &mut self.sum);
        self.waiting.clear();
    }
}

/// How many are hashed together: enough to fill the lanes of a processor, few enough to stay in the memory next to it.
const HASHED_TOGETHER: usize = 64;
/// Room for a coin whose script has 79 bytes at most: nearly all of them.
const GATHERED_COIN_SIZE_BYTES: usize = 128;

/// The bytes of one coin side by side: hashed in one call, they take less time than piece after piece.
struct GatheredCoin {
    bytes: [u8; GATHERED_COIN_SIZE_BYTES],
    /// All that was written, what found no room included.
    written_len_bytes: usize,
}

impl GatheredCoin {
    const EMPTY: GatheredCoin = GatheredCoin {
        bytes: [0; GATHERED_COIN_SIZE_BYTES],
        written_len_bytes: 0,
    };

    /// The coin, or `None` when it is longer than the room.
    fn into_whole(self) -> Option<WholeCoin> {
        (self.written_len_bytes <= GATHERED_COIN_SIZE_BYTES).then_some(WholeCoin {
            bytes: self.bytes,
            len_bytes: self.written_len_bytes,
        })
    }
}

/// A coin that found room for all its bytes: a part of one would be hashed as another coin, in both sums, and nobody would see it.
struct WholeCoin {
    bytes: [u8; GATHERED_COIN_SIZE_BYTES],
    /// No more than there is room for.
    len_bytes: usize,
}

impl AsRef<[u8]> for WholeCoin {
    fn as_ref(&self) -> &[u8] {
        let (coin, _room_left) = self.bytes.split_at(self.len_bytes);
        coin
    }
}

impl ByteSink for GatheredCoin {
    fn write_bytes(&mut self, piece: &[u8]) {
        let end = self.written_len_bytes.saturating_add(piece.len());
        if let Some(place) = self.bytes.get_mut(self.written_len_bytes..end) {
            place.copy_from_slice(piece);
        }
        self.written_len_bytes = end;
    }
}

/// Writes what is hashed of a coin, as the top of this file says.
fn write_hashed_coin(
    outpoint: &OutPoint,
    coin: &Coin,
    sink: &mut impl ByteSink,
) -> Result<(), HeightBeyondCode> {
    let code = CoinCode::of_coin(coin)?;
    sink.write_bytes(&code.raw().to_le_bytes());
    write_compact_size(sink, size_as_u64(coin.script_pubkey.len()));
    sink.write_bytes(&coin.script_pubkey);
    sink.write_bytes(&coin.amount_sats.to_le_bytes());
    sink.write_bytes(&outpoint.txid);
    sink.write_bytes(&outpoint.output_index.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(height: u32, amount_sats: u64) -> Coin {
        Coin {
            height,
            is_coinbase: false,
            amount_sats,
            script_pubkey: vec![0x51].into(),
        }
    }

    fn outpoint(first_byte: u8, output_index: u32) -> OutPoint {
        let mut txid = [0_u8; 32];
        txid[0] = first_byte;
        OutPoint { txid, output_index }
    }

    fn hasher() -> CoinHasher {
        CoinHasher::new(&Salt::from_bytes([7; SALT_SIZE_BYTES]))
    }

    /// Lists of any length, with scripts that fit in the room and others that do not, as one coin after the other.
    #[test]
    fn neutral_a_sum_of_coins_hashed_together_is_that_of_each_alone() {
        let coins: Vec<(OutPoint, Coin)> = (0..3 * HASHED_TOGETHER)
            .map(|number| {
                let script_len = number * 7 % (GATHERED_COIN_SIZE_BYTES + 40);
                let one_coin = Coin {
                    script_pubkey: vec![0xac; script_len].into(),
                    ..coin(700_000, number as u64)
                };
                (outpoint(number.to_le_bytes()[0], 1), one_coin)
            })
            .collect();
        for count in [0, 1, 7, HASHED_TOGETHER, HASHED_TOGETHER + 1, coins.len()] {
            let hasher = hasher();
            let mut together = CoinSum::new(&hasher);
            let mut alone = Aggregate::ZERO;
            for (outpoint, coin) in coins.iter().take(count) {
                together.add(outpoint, coin).unwrap();
                alone.add(&hasher.digest_of(outpoint, coin).unwrap());
            }
            assert_eq!(together.total(), alone, "{count} coins");
        }
    }

    #[test]
    fn breaking_a_coin_too_high_is_refused_in_a_sum_too() {
        let hasher = hasher();
        let mut sum = CoinSum::new(&hasher);
        let height = 1 << 31;
        assert_eq!(
            sum.add(&outpoint(1, 0), &coin(height, 1)),
            Err(HeightBeyondCode { height })
        );
        assert_eq!(sum.total(), Aggregate::ZERO);
    }

    #[test]
    fn passing_the_sum_of_a_list_is_that_of_its_lines_in_any_order() {
        let lines: Vec<String> = (0..200).map(|number| format!("{number},apples")).collect();
        let mut one_by_one = Aggregate::ZERO;
        for line in &lines {
            one_by_one.add(&hasher().digest_of_bytes(line.as_bytes()));
        }
        assert_eq!(hasher().sum_of(&lines), one_by_one);
        assert_eq!(hasher().sum_of(lines.iter().rev()), one_by_one);
        assert_ne!(hasher().sum_of(lines.iter().skip(1)), one_by_one);
    }

    /// Below, at and above the room where the bytes of a coin are gathered, the hash is that of all its bytes.
    #[test]
    fn derived_a_coin_of_any_script_is_hashed_whole() {
        for script_len in (0..=GATHERED_COIN_SIZE_BYTES + 1).chain([252, 253, 10_000]) {
            let long_coin = Coin {
                script_pubkey: vec![0xac; script_len].into(),
                ..coin(840_000, 5_000)
            };
            let mut message = vec![7; SALT_SIZE_BYTES];
            write_hashed_coin(&outpoint(3, 9), &long_coin, &mut message).unwrap();
            assert_eq!(
                hasher().digest_of(&outpoint(3, 9), &long_coin).unwrap(),
                CoinDigest(Sha256::digest(&message)),
                "a script of {script_len} bytes"
            );
        }
    }

    /// The order of the fields in BIP457, byte for byte: code, script with its length, amount,
    /// outpoint.
    #[test]
    fn derived_what_is_hashed_follows_the_order_of_the_bip() {
        let spent_outpoint = OutPoint {
            txid: [0xaa; 32],
            output_index: 2,
        };
        let spent_coin = Coin {
            height: 0x0102,
            is_coinbase: true,
            amount_sats: 0x0304,
            script_pubkey: vec![0x51, 0x52].into(),
        };
        let mut hashed_bytes = Vec::new();

        write_hashed_coin(&spent_outpoint, &spent_coin, &mut hashed_bytes).unwrap();

        let mut expected = vec![0x05, 0x02, 0x00, 0x00, 0x02, 0x51, 0x52];
        expected.extend_from_slice(&0x0304_u64.to_le_bytes());
        expected.extend_from_slice(&[0xaa; 32]);
        expected.extend_from_slice(&2_u32.to_le_bytes());
        assert_eq!(hashed_bytes, expected);
    }

    /// The hash of the salt then the coin, computed in one go.
    #[test]
    fn passing_the_salt_is_hashed_before_the_coin() {
        let salt = [7; SALT_SIZE_BYTES];
        let mut salted = salt.to_vec();
        write_hashed_coin(&outpoint(1, 0), &coin(10, 5_000), &mut salted).unwrap();

        let digest = hasher()
            .digest_of(&outpoint(1, 0), &coin(10, 5_000))
            .unwrap();

        assert_eq!(digest, CoinDigest(Sha256::digest(&salted)));
    }

    #[test]
    fn derived_each_field_of_the_coin_changes_its_digest() {
        let base_outpoint = outpoint(9, 3);
        let base_coin = coin(100, 7_000);
        let base = hasher().digest_of(&base_outpoint, &base_coin).unwrap();
        let mut coinbase = base_coin.clone();
        coinbase.is_coinbase = true;
        let mut other_script = base_coin.clone();
        other_script.script_pubkey = vec![0x52].into();
        let variants = [
            (outpoint(9, 4), base_coin.clone()),
            (outpoint(8, 3), base_coin),
            (base_outpoint, coin(101, 7_000)),
            (base_outpoint, coin(100, 7_001)),
            (base_outpoint, coinbase),
            (base_outpoint, other_script),
        ];

        for (other_outpoint, other_coin) in variants {
            let other = hasher().digest_of(&other_outpoint, &other_coin).unwrap();
            assert_ne!(other, base, "{other_outpoint}: {other_coin:?}");
        }
    }

    #[test]
    fn passing_a_thing_that_is_no_coin_is_hashed_after_the_salt() {
        let salt = Salt::from_bytes([9; SALT_SIZE_BYTES]);
        let hasher = CoinHasher::new(&salt);
        let mut expected = Sha256::new();
        expected.update(&[9; SALT_SIZE_BYTES]);
        expected.update(b"1043,Lille,1250");
        let digest = hasher.digest_of_bytes(b"1043,Lille,1250");
        assert_eq!(digest, CoinDigest(expected.finalize()));
        assert_ne!(digest, hasher.digest_of_bytes(b"1043,Lille,1520"));
        assert_ne!(hasher.digest_of_bytes(b""), digest);
    }

    #[test]
    fn neutral_another_salt_gives_other_digests_for_the_same_coin() {
        let other = CoinHasher::new(&Salt::from_bytes([8; SALT_SIZE_BYTES]));

        let first = hasher().digest_of(&outpoint(1, 0), &coin(1, 1)).unwrap();
        let second = other.digest_of(&outpoint(1, 0), &coin(1, 1)).unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn inverse_a_clone_of_the_hasher_gives_the_same_digests() {
        let first = hasher();
        let second = first.clone();

        assert_eq!(
            first.digest_of(&outpoint(1, 0), &coin(1, 1)),
            second.digest_of(&outpoint(1, 0), &coin(1, 1))
        );
    }

    #[test]
    fn breaking_a_coin_too_high_to_be_written_has_no_digest() {
        let height = 1 << 31;

        assert_eq!(
            hasher().digest_of(&outpoint(1, 0), &coin(height, 1)),
            Err(HeightBeyondCode { height })
        );
    }

    #[test]
    fn derived_a_salt_is_never_printed() {
        let printed = format!("{:?}", Salt::from_bytes([0xab; SALT_SIZE_BYTES]));

        assert!(!printed.contains("ab"));
        assert!(!printed.contains("171"));
    }

    /// The state of SHA-256 after the salt is enough to compute every digest.
    #[test]
    fn derived_a_coin_hasher_prints_nothing_that_depends_on_its_salt() {
        let first = CoinHasher::new(&Salt::from_bytes([0x11; SALT_SIZE_BYTES]));
        let second = CoinHasher::new(&Salt::from_bytes([0x22; SALT_SIZE_BYTES]));

        assert_eq!(format!("{first:?}"), format!("{second:?}"));
    }

    #[test]
    fn derived_a_secret_says_that_it_is_one() {
        let salt = Salt::from_bytes([0xab; SALT_SIZE_BYTES]);

        assert_eq!(format!("{salt:?}"), "Salt(secret)");
        assert_eq!(format!("{:?}", hasher()), "CoinHasher(secret)");
        let shared = SharedSecret::from_bytes([0xab; SALT_SIZE_BYTES]);
        assert_eq!(format!("{shared:?}"), "SharedSecret(secret)");
        assert_eq!(
            format!("{:?}", ListHasher::new(&shared)),
            "ListHasher(secret)"
        );
    }

    /// The whole proof of a chain rests on this secret: a byte that is never drawn is one that everybody knows.
    #[test]
    fn breaking_no_byte_of_a_salt_is_always_the_same() {
        const SALTS: usize = 40;
        let salts: Vec<Salt> = (0..SALTS)
            .map(|_| Salt::from_operating_system().unwrap())
            .collect();
        for place in 0..SALT_SIZE_BYTES {
            let first = salts[0].0[place];
            let is_drawn = salts.iter().any(|salt| salt.0[place] != first);
            assert!(is_drawn, "byte {place}");
        }
    }

    /// Two machines make the sums that a validation would make with these bytes: only the types keep them apart.
    #[test]
    fn neutral_a_shared_secret_hashes_as_a_salt_of_the_same_bytes() {
        let secret = SharedSecret::from_bytes([7; SALT_SIZE_BYTES]);
        let list_hasher = ListHasher::new(&secret);
        let lines = ["apples,3", "pears,5"];
        assert_eq!(list_hasher.sum_of(lines), hasher().sum_of(lines));
        assert_eq!(
            list_hasher.digest_of_bytes(b"plums"),
            hasher().digest_of_bytes(b"plums")
        );
        let place = outpoint(1, 0);
        assert_eq!(
            list_hasher.digest_of(&place, &coin(10, 5_000)),
            hasher().digest_of(&place, &coin(10, 5_000))
        );
        assert_eq!(secret.as_bytes(), &[7; SALT_SIZE_BYTES]);
        assert_ne!(
            SharedSecret::from_operating_system(),
            SharedSecret::from_operating_system()
        );
    }

    #[test]
    fn passing_the_operating_system_gives_two_different_salts() {
        let first = Salt::from_operating_system().unwrap();
        let second = Salt::from_operating_system().unwrap();

        assert_ne!(first, second);
    }
}
