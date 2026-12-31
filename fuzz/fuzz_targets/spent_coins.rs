// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The two messages from arbitrary bytes: they never panic, and a message that is accepted is
//! written again to the same bytes.

#![no_main]

use bitcoin2050_swiftsync::{GetSpentCoins, SpentCoinsMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(answer) = SpentCoinsMessage::decode(bytes) {
        assert_eq!(answer.encode().as_deref(), Ok(bytes));
    }
    if let Ok(request) = GetSpentCoins::decode(bytes) {
        assert_eq!(request.encode(), bytes);
    }
});
