// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The scripts of BIP455: a byte that names a usual script, then its hash or its key; any other
//! script whole, after its size.
//!
//! A script is recognised by its bytes alone: a key on no point of the curve is sent as any other.

use bitcoin2050_compact_encoding::{
    OutputScriptKind, append_output_script, classify_output_script,
};
use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_primitives::{ByteReader, write_compact_size};

use super::error::SpentCoinsError;
use crate::sizes::size_as_u64;

/// The forms of a script in a message. The discriminant is the byte that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScriptForm {
    /// Any other script, whole.
    Unknown = 0x00,
    /// P2PKH: the 20-byte key hash.
    PayToKeyHash = 0x01,
    /// P2PK with a compressed key of even y: its x coordinate.
    PayToEvenKey = 0x02,
    /// P2PK with a compressed key of odd y: its x coordinate.
    PayToOddKey = 0x03,
    /// P2PK with an uncompressed key: x and y.
    PayToUncompressedKey = 0x04,
    /// P2SH: the 20-byte script hash.
    PayToScriptHash = 0x05,
    /// P2WSH: the 32-byte script hash.
    PayToWitnessScriptHash = 0x06,
    /// P2WPKH: the 20-byte key hash.
    PayToWitnessKeyHash = 0x07,
    /// P2TR: the 32-byte output key.
    PayToTaproot = 0x08,
}

impl ScriptForm {
    fn prefix(self) -> u8 {
        self as u8
    }

    fn from_prefix(prefix: u8) -> Option<ScriptForm> {
        match prefix {
            0x00 => Some(ScriptForm::Unknown),
            0x01 => Some(ScriptForm::PayToKeyHash),
            0x02 => Some(ScriptForm::PayToEvenKey),
            0x03 => Some(ScriptForm::PayToOddKey),
            0x04 => Some(ScriptForm::PayToUncompressedKey),
            0x05 => Some(ScriptForm::PayToScriptHash),
            0x06 => Some(ScriptForm::PayToWitnessScriptHash),
            0x07 => Some(ScriptForm::PayToWitnessKeyHash),
            0x08 => Some(ScriptForm::PayToTaproot),
            _ => None,
        }
    }

    /// The template of this form, and the size of what follows the prefix; `None` for a script sent
    /// whole.
    fn template(self) -> Option<(OutputScriptKind, usize)> {
        let kind = match self {
            ScriptForm::Unknown => return None,
            ScriptForm::PayToKeyHash => OutputScriptKind::PayToPublicKeyHash,
            ScriptForm::PayToEvenKey => OutputScriptKind::PayToEvenCompressedKey,
            ScriptForm::PayToOddKey => OutputScriptKind::PayToOddCompressedKey,
            ScriptForm::PayToUncompressedKey => OutputScriptKind::PayToUncompressedKey,
            ScriptForm::PayToScriptHash => OutputScriptKind::PayToScriptHash,
            ScriptForm::PayToWitnessScriptHash => OutputScriptKind::PayToWitnessScriptHash,
            ScriptForm::PayToWitnessKeyHash => OutputScriptKind::PayToWitnessPublicKeyHash,
            ScriptForm::PayToTaproot => OutputScriptKind::PayToTaproot,
        };
        kind.payload_size_bytes()
            .map(|size_bytes| (kind, size_bytes))
    }
}

/// The form of `script`, and what follows its prefix: a hash, a key, or the whole script.
fn form_of(script: &[u8]) -> (ScriptForm, &[u8]) {
    let classified = classify_output_script(script);
    let form = match classified.kind {
        OutputScriptKind::PayToPublicKeyHash => ScriptForm::PayToKeyHash,
        OutputScriptKind::PayToEvenCompressedKey => ScriptForm::PayToEvenKey,
        OutputScriptKind::PayToOddCompressedKey => ScriptForm::PayToOddKey,
        OutputScriptKind::PayToUncompressedKey => ScriptForm::PayToUncompressedKey,
        OutputScriptKind::PayToScriptHash => ScriptForm::PayToScriptHash,
        OutputScriptKind::PayToWitnessScriptHash => ScriptForm::PayToWitnessScriptHash,
        OutputScriptKind::PayToWitnessPublicKeyHash => ScriptForm::PayToWitnessKeyHash,
        OutputScriptKind::PayToTaproot => ScriptForm::PayToTaproot,
        // BIP455 has no form for a pay-to-anchor output.
        OutputScriptKind::PayToAnchor | OutputScriptKind::Verbatim => {
            return (ScriptForm::Unknown, script);
        }
    };
    (form, classified.stored_bytes)
}

pub(super) fn write_script(script: &[u8], message: &mut Vec<u8>) {
    let (form, bytes) = form_of(script);
    message.push(form.prefix());
    if form == ScriptForm::Unknown {
        write_compact_size(message, size_as_u64(bytes.len()));
    }
    message.extend_from_slice(bytes);
}

pub(super) fn read_script(reader: &mut ByteReader<'_>) -> Result<Vec<u8>, SpentCoinsError> {
    let position_bytes = reader.consumed_bytes();
    let prefix = reader.read_u8()?;
    let form = ScriptForm::from_prefix(prefix).ok_or(SpentCoinsError::UnknownScriptPrefix {
        prefix,
        position_bytes,
    })?;
    let Some((kind, payload_size_bytes)) = form.template() else {
        return read_whole_script(reader, position_bytes);
    };
    let payload = reader.read_bytes(payload_size_bytes)?;
    let mut script = Vec::new();
    append_output_script(kind, payload, &mut script).map_err(SpentCoinsError::Script)?;
    Ok(script)
}

/// Reads a script sent whole, whose prefix is at `prefix_position`.
fn read_whole_script(
    reader: &mut ByteReader<'_>,
    prefix_position: usize,
) -> Result<Vec<u8>, SpentCoinsError> {
    let size_position = reader.consumed_bytes();
    let size_bytes = reader.read_compact_size()?;
    if size_bytes > size_as_u64(MAX_SCRIPT_SIZE_BYTES) {
        return Err(SpentCoinsError::ScriptTooLong {
            size_bytes,
            position_bytes: size_position,
        });
    }
    let script = reader.read_bytes(usize::try_from(size_bytes).unwrap_or(usize::MAX))?;
    let (form, _) = form_of(script);
    if form != ScriptForm::Unknown {
        return Err(SpentCoinsError::NonCanonicalScript {
            form,
            position_bytes: prefix_position,
        });
    }
    Ok(script.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors of BIP455 (`bip-0455/test_vectors/reconstructable_script.json`): each script,
    /// and its form in a message.
    const VECTORS_OF_THE_BIP: [(&str, &str); 9] = [
        (
            "76a9142365e46227cc171083ea275f45ea8646c61d1fbb88ac",
            "012365e46227cc171083ea275f45ea8646c61d1fbb",
        ),
        (
            "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
            "05b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
        ),
        (
            "5120720b1ffb2c63684973c5e9898b188c9d367fa2bc1ce76b8ea02872b5e3ffe705",
            "08720b1ffb2c63684973c5e9898b188c9d367fa2bc1ce76b8ea02872b5e3ffe705",
        ),
        (
            "00146262b97a514ea54d12f51e0a4fe4c09fb74ff7bd",
            "076262b97a514ea54d12f51e0a4fe4c09fb74ff7bd",
        ),
        (
            "00200000000000000000000000000000000000000000000000000000000000000000",
            "060000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "210334ed84e3c579d5ff9122fb4215210ec5aaad51c3f60bf971d939db1c5b56a9fbac",
            "0334ed84e3c579d5ff9122fb4215210ec5aaad51c3f60bf971d939db1c5b56a9fb",
        ),
        (
            "210299745a46d9f42b4f578e32d5582120a4688b4224f7e20081f781efc198d11edeac",
            "0299745a46d9f42b4f578e32d5582120a4688b4224f7e20081f781efc198d11ede",
        ),
        (
            "410441a5367189b64cc1601c2a708556e37ade94ec808be746e45e35d86d2ee0cb9cd3b2e65ee51baf285cda78589605c3a59ba0492d577349ad3f0afaac862aa59eac",
            "0441a5367189b64cc1601c2a708556e37ade94ec808be746e45e35d86d2ee0cb9cd3b2e65ee51baf285cda78589605c3a59ba0492d577349ad3f0afaac862aa59e",
        ),
        ("6a", "00016a"),
    ];

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).unwrap())
            .collect()
    }

    fn written(script: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        write_script(script, &mut message);
        message
    }

    fn read_whole(message: &[u8]) -> Result<Vec<u8>, SpentCoinsError> {
        let mut reader = ByteReader::new(message);
        let script = read_script(&mut reader)?;
        assert_eq!(reader.unread_byte_count(), 0);
        Ok(script)
    }

    #[test]
    fn passing_every_vector_of_the_bip_is_written_as_it_says() {
        for (script, expected) in VECTORS_OF_THE_BIP {
            assert_eq!(written(&from_hex(script)), from_hex(expected), "{script}");
        }
    }

    #[test]
    fn inverse_every_vector_of_the_bip_reads_back_to_its_script() {
        for (script, message) in VECTORS_OF_THE_BIP {
            assert_eq!(read_whole(&from_hex(message)), Ok(from_hex(script)));
        }
    }

    #[test]
    fn inverse_every_prefix_names_its_form_back() {
        for prefix in 0..=u8::MAX {
            match ScriptForm::from_prefix(prefix) {
                Some(form) => assert_eq!(form.prefix(), prefix),
                None => assert!(prefix > 0x08),
            }
        }
    }

    #[test]
    fn passing_the_longest_script_that_can_be_spent_reads_back() {
        let longest = vec![0x51; MAX_SCRIPT_SIZE_BYTES];

        assert_eq!(read_whole(&written(&longest)), Ok(longest));
    }

    #[test]
    fn neutral_an_empty_script_reads_as_empty() {
        assert_eq!(written(&[]), [0x00, 0x00]);
        assert_eq!(read_whole(&[0x00, 0x00]), Ok(Vec::new()));
    }

    /// The other crates have a short form for it, the messages do not.
    #[test]
    fn neutral_a_pay_to_anchor_script_is_sent_whole() {
        let anchor = [0x51, 0x02, 0x4e, 0x73];

        assert_eq!(written(&anchor), [0x00, 0x04, 0x51, 0x02, 0x4e, 0x73]);
        assert_eq!(read_whole(&written(&anchor)), Ok(anchor.to_vec()));
    }

    /// The curve is not looked at: the key x = 5 has no point, and takes the form of a key.
    #[test]
    fn derived_a_key_on_no_point_takes_the_form_of_a_key() {
        let mut script = vec![0x21, 0x02];
        script.extend_from_slice(&[0; 31]);
        script.extend_from_slice(&[0x05, 0xac]);

        assert_eq!(form_of(&script).0, ScriptForm::PayToEvenKey);
        assert_eq!(read_whole(&written(&script)), Ok(script));
    }

    #[test]
    fn breaking_a_script_sent_whole_that_has_a_short_form_is_refused() {
        for (script, message) in &VECTORS_OF_THE_BIP[..8] {
            let script = from_hex(script);
            let mut whole = vec![ScriptForm::Unknown.prefix()];
            write_compact_size(&mut whole, size_as_u64(script.len()));
            whole.extend_from_slice(&script);

            let form = ScriptForm::from_prefix(from_hex(message)[0]).unwrap();
            assert_eq!(
                read_whole(&whole),
                Err(SpentCoinsError::NonCanonicalScript {
                    form,
                    position_bytes: 0,
                })
            );
        }
    }
}
