// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The masks that choose between two values without a branch.

use bitcoin2050_p521_schnorr::hazmat::Mask;

#[test]
fn passing_select_picks_the_first_value_on_yes() {
    assert_eq!(Mask::from_bit(1).select(7, 9), 7);
}

#[test]
fn breaking_the_zero_test_says_no_for_every_single_bit_value() {
    for bit_position in 0..64 {
        let mask = Mask::if_zero(1 << bit_position);
        assert!(!mask.is_yes(), "bit {bit_position}");
        assert_eq!(mask.select(u64::MAX, 0), 0, "bit {bit_position}");
    }
}

#[test]
fn neutral_selecting_between_equal_values_returns_that_value() {
    let words = [3, 5, 8];
    assert_eq!(Mask::from_bit(1).select_words(&words, &words), words);
    assert_eq!(Mask::from_bit(0).select_words(&words, &words), words);
}

#[test]
fn inverse_negating_a_mask_swaps_the_selected_value() {
    let mask = Mask::from_bit(1);
    assert_eq!(mask.negate().select(7, 9), 9);
    assert_eq!(mask.negate().negate().select(7, 9), 7);
}

#[test]
fn derived_the_zero_test_is_yes_only_for_zero_and_masks_are_all_or_nothing() {
    let bits = |mask: Mask| mask.select(u64::MAX, 0);
    assert_eq!(bits(Mask::if_zero(0)), u64::MAX);
    assert_eq!(bits(Mask::if_zero(u64::MAX)), 0);
    assert_eq!(bits(Mask::from_bit(1)), u64::MAX);
    assert_eq!(bits(Mask::from_bit(0)), 0);
    assert!(!Mask::from_bit(1).and(Mask::from_bit(0)).is_yes());
    assert!(Mask::from_bit(1).and(Mask::from_bit(1)).is_yes());
}
