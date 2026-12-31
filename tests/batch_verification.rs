// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Batch verification against the reference signer, its refusals, and its sum against OpenSSL.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, FieldElement, SCALAR_BYTES, Scalar, Term, batch_equation_holds, best_window,
    draw_weights, encode_point, join_equal_points, multi_scalar_sum, prepare_batch,
    sum_joined_terms,
};
use bitcoin2050_p521_schnorr::{
    BatchError, BatchItem, PublicKey, VerificationError, WeightSourceError,
};
use common::{OpensslCurve, SeededGenerator};

/// A source of weights that a test controls.
trait WeightSource {
    fn fill_weight(&mut self, weight: &mut [u8; SCALAR_BYTES]) -> Result<(), WeightSourceError>;
}

/// The batch verification of the crate, with such a source.
fn verify_batch(items: &[BatchItem<'_>], source: &mut impl WeightSource) -> Result<(), BatchError> {
    bitcoin2050_p521_schnorr::verify_batch(items, |weight| source.fill_weight(weight))
}

/// Whether the equation of the batch holds, without the verification one by one that would hide a
/// fault of the sum.
fn equation_holds(items: &[BatchItem<'_>], source: &mut impl WeightSource) -> bool {
    let prepared = prepare_batch(items).unwrap();
    let weights = draw_weights(items.len(), |weight| source.fill_weight(weight)).unwrap();
    batch_equation_holds(&prepared, &weights)
}

/// Weights from the test generator.
struct SeededWeights(SeededGenerator);

impl WeightSource for SeededWeights {
    fn fill_weight(&mut self, weight: &mut [u8; SCALAR_BYTES]) -> Result<(), WeightSourceError> {
        self.0.fill(weight);
        Ok(())
    }
}

/// Weights from the test generator, and how many were asked for. Below 64 signatures none is: a test of the batch itself
/// checks this number, or it would check signatures one by one without a word.
struct CountedWeights {
    generator: SeededGenerator,
    draws: usize,
}

impl CountedWeights {
    fn new(seed: u64) -> Self {
        Self {
            generator: SeededGenerator::new(seed),
            draws: 0,
        }
    }
}

impl WeightSource for CountedWeights {
    fn fill_weight(&mut self, weight: &mut [u8; SCALAR_BYTES]) -> Result<(), WeightSourceError> {
        self.draws += 1;
        self.generator.fill(weight);
        Ok(())
    }
}

/// A batch that goes through the equation, with a few signatures more than the least that does.
const BATCH_SIZE: usize = 70;
/// The first signature has the weight 1.
const BATCH_DRAWS: usize = BATCH_SIZE - 1;

/// A source that always fails.
struct BrokenWeights;

impl WeightSource for BrokenWeights {
    fn fill_weight(&mut self, _weight: &mut [u8; SCALAR_BYTES]) -> Result<(), WeightSourceError> {
        Err(WeightSourceError)
    }
}

/// A source that always gives the same bytes.
struct ConstantWeights(u8);

impl WeightSource for ConstantWeights {
    fn fill_weight(&mut self, weight: &mut [u8; SCALAR_BYTES]) -> Result<(), WeightSourceError> {
        weight.fill(self.0);
        Ok(())
    }
}

/// Signatures of the reference signer: keys, messages, signatures.
struct Signed {
    keys: Vec<PublicKey>,
    messages: Vec<Vec<u8>>,
    signatures: Vec<[u8; 131]>,
}

impl Signed {
    fn new(count: usize, seed: u64) -> Self {
        Self::by_secrets(count, seed, |generator, _index| {
            let mut secret_bytes = [0; SCALAR_BYTES];
            generator.fill(&mut secret_bytes);
            secret_bytes
        })
    }

    /// Keys whose secrets are `d`, `d + 1`, `d + 2`: their points are P, P + G, P + 2 G.
    fn with_keys_that_follow_each_other(count: u16, seed: u64) -> Self {
        Self::by_secrets(count.into(), seed, |_generator, index| {
            let mut secret_bytes = [0x5a; SCALAR_BYTES];
            let end = u16::try_from(index).unwrap().to_be_bytes();
            secret_bytes[SCALAR_BYTES - end.len()..].copy_from_slice(&end);
            secret_bytes
        })
    }

    fn by_secrets(
        count: usize,
        seed: u64,
        mut next_secret: impl FnMut(&mut SeededGenerator, usize) -> [u8; SCALAR_BYTES],
    ) -> Self {
        let mut generator = SeededGenerator::new(seed);
        let mut curve = OpensslCurve::new();
        let mut signed = Self {
            keys: Vec::new(),
            messages: Vec::new(),
            signatures: Vec::new(),
        };
        for index in 0..count {
            let secret = curve.reduce(&next_secret(&mut generator, index));
            let mut auxiliary = [0; 32];
            generator.fill(&mut auxiliary);
            let mut message = vec![0; 40];
            generator.fill(&mut message);
            let public_point = curve.multiply_generator(&secret);
            let key_bytes = curve.packed(&public_point);
            signed
                .signatures
                .push(curve.sign(&secret, &auxiliary, &message));
            signed.keys.push(PublicKey::from_bytes(&key_bytes).unwrap());
            signed.messages.push(message);
        }
        signed
    }

    fn items(&self) -> Vec<BatchItem<'_>> {
        self.keys
            .iter()
            .zip(&self.messages)
            .zip(&self.signatures)
            .map(|((public_key, message), signature)| BatchItem {
                public_key,
                message,
                signature,
            })
            .collect()
    }
}

#[test]
fn passing_valid_batches_of_every_size_verify() {
    let signed = Signed::new(64, 0x2761);
    let items = signed.items();
    for size in [2, 3, 8, 64] {
        let mut weights = SeededWeights(SeededGenerator::new(size as u64));
        assert_eq!(
            verify_batch(&items[..size], &mut weights),
            Ok(()),
            "size {size}"
        );
    }
}

#[test]
fn breaking_an_invalid_signature_is_named_with_its_exact_error() {
    let mut signed = Signed::new(BATCH_SIZE, 0x2762);
    signed.messages[65].push(1);
    let items = signed.items();
    let mut weights = CountedWeights::new(1);
    assert_eq!(
        verify_batch(&items, &mut weights),
        Err(BatchError::InvalidSignature {
            index: 65,
            error: VerificationError::EquationFails
        })
    );
    assert_eq!(weights.draws, BATCH_DRAWS);
}

#[test]
fn breaking_a_malformed_signature_is_refused_before_any_weight_is_drawn() {
    let mut signed = Signed::new(BATCH_SIZE, 0x2763);
    signed.signatures[41][0] |= 0x40;
    let first_byte = signed.signatures[41][0];
    let items = signed.items();
    let mut weights = CountedWeights::new(1);
    assert_eq!(
        verify_batch(&items, &mut weights),
        Err(BatchError::InvalidSignature {
            index: 41,
            error: VerificationError::SignatureReservedBitsSet { first_byte }
        })
    );
    assert_eq!(weights.draws, 0);
}

#[test]
fn breaking_an_empty_batch_and_bad_weights_are_refused() {
    // 64 items: from that size the weights are drawn.
    let signed = Signed::new(64, 0x2764);
    let items = signed.items();
    let mut weights = SeededWeights(SeededGenerator::new(2));
    assert_eq!(verify_batch(&[], &mut weights), Err(BatchError::Empty));
    assert_eq!(
        verify_batch(&items, &mut BrokenWeights),
        Err(BatchError::WeightSourceFailed { index: 1 })
    );
    // All ones with the top seven bits cleared is 2^521 - 1, above n.
    assert_eq!(
        verify_batch(&items, &mut ConstantWeights(0xff)),
        Err(BatchError::WeightOutOfRange { index: 1 })
    );
    assert_eq!(
        verify_batch(&items, &mut ConstantWeights(0)),
        Err(BatchError::WeightOutOfRange { index: 1 })
    );
}

#[test]
fn neutral_the_verdict_does_not_depend_on_the_weights() {
    let mut signed = Signed::new(BATCH_SIZE, 0x2765);
    let valid_items = signed.items();
    for seed in 0..10 {
        let mut weights = CountedWeights::new(seed);
        assert_eq!(verify_batch(&valid_items, &mut weights), Ok(()));
        assert_eq!(weights.draws, BATCH_DRAWS);
    }
    signed.signatures[52][100] ^= 1;
    let invalid_items = signed.items();
    for seed in 0..10 {
        let mut weights = CountedWeights::new(seed);
        let verdict = verify_batch(&invalid_items, &mut weights);
        assert_eq!(
            verdict,
            Err(BatchError::InvalidSignature {
                index: 52,
                error: VerificationError::EquationFails
            })
        );
        assert_eq!(weights.draws, BATCH_DRAWS);
    }
}

#[test]
fn neutral_a_singleton_batch_is_verified_directly_without_weights() {
    let signed = Signed::new(1, 0x2766);
    let items = signed.items();
    assert_eq!(verify_batch(&items, &mut BrokenWeights), Ok(()));
}

#[test]
fn inverse_breaking_then_restoring_a_signature_restores_the_verdict() {
    let mut signed = Signed::new(BATCH_SIZE, 0x2767);
    let original = signed.signatures[0];
    signed.signatures[0][70] ^= 0x10;
    let mut weights = CountedWeights::new(3);
    assert!(matches!(
        verify_batch(&signed.items(), &mut weights),
        Err(BatchError::InvalidSignature { index: 0, .. })
    ));
    signed.signatures[0] = original;
    assert_eq!(verify_batch(&signed.items(), &mut weights), Ok(()));
    assert_eq!(weights.draws, 2 * BATCH_DRAWS);
}

#[test]
fn derived_repeated_keys_and_signatures_still_verify() {
    // The same signature many times: equal points and equal digits meet in the batch sum.
    let signed = Signed::new(1, 0x2768);
    let repeated = vec![signed.items()[0]; BATCH_SIZE];
    let mut weights = CountedWeights::new(4);
    assert!(equation_holds(&repeated, &mut weights));
    assert_eq!(verify_batch(&repeated, &mut weights), Ok(()));
    assert_eq!(weights.draws, 2 * BATCH_DRAWS);
}

#[test]
fn derived_the_batch_agrees_with_one_by_one_verification_on_mixed_batches() {
    let mut generator = SeededGenerator::new(0x2769);
    let mut signed = Signed::new(BATCH_SIZE, 0x276a);
    let batch_size = u64::try_from(BATCH_SIZE).unwrap();
    let mut batches_through_the_equation = 0;
    for round in 0..20 {
        let target = usize::try_from(generator.next_word() % batch_size).unwrap();
        let byte = usize::try_from(generator.next_word() % 131).unwrap();
        let saved = signed.signatures[target];
        signed.signatures[target][byte] ^= 1 << (round % 8);
        let items = signed.items();
        let first_invalid = items.iter().position(|item| {
            item.public_key
                .verify(item.message, item.signature)
                .is_err()
        });
        let mut weights = CountedWeights::new(round);
        let verdict = verify_batch(&items, &mut weights);
        batches_through_the_equation += usize::from(weights.draws == BATCH_DRAWS);
        match first_invalid {
            None => assert_eq!(verdict, Ok(())),
            Some(index) => assert!(matches!(
                verdict,
                Err(BatchError::InvalidSignature { index: found, .. }) if found == index
            )),
        }
        signed.signatures[target] = saved;
    }
    // The others hold a signature that is not well formed, which is refused before.
    assert!(batches_through_the_equation > 0);
}

/// Terms with random scalars below n and random points, and OpenSSL's value of their sum.
fn random_terms(
    generator: &mut SeededGenerator,
    curve: &mut OpensslCurve,
    count: usize,
) -> (Vec<Term>, [u8; 66]) {
    let mut terms = Vec::new();
    let mut total = curve.multiply_generator(&openssl::bn::BigNum::new().unwrap());
    for _ in 0..count {
        let mut scalar_bytes = [0; SCALAR_BYTES];
        generator.fill(&mut scalar_bytes);
        let scalar_number = curve.reduce(&scalar_bytes);
        let mut point_bytes = [0; SCALAR_BYTES];
        generator.fill(&mut point_bytes);
        let point_scalar = curve.reduce(&point_bytes);
        let point = curve.multiply_generator(&point_scalar);
        let (x_bytes, y_bytes) = curve.coordinates(&point);
        let mut product = openssl::ec::EcPoint::new(&curve.group).unwrap();
        product
            .mul2(&curve.group, &point, &scalar_number, &mut curve.context)
            .unwrap();
        total = curve.add(&total, &product);
        let scalar = Scalar::from_bytes(&common::OpensslField::bytes(&scalar_number)).unwrap();
        let our_point = AffinePoint::from_coordinates(
            FieldElement::from_bytes(&x_bytes).unwrap(),
            FieldElement::from_bytes(&y_bytes).unwrap(),
        )
        .unwrap();
        terms.push(Term::new(scalar, &our_point));
    }
    (terms, curve.packed(&total))
}

#[test]
fn passing_pippenger_sums_equal_openssl_at_every_window() {
    let mut generator = SeededGenerator::new(0x276b);
    let mut curve = OpensslCurve::new();
    for count in [1, 2, 5, 17, 40] {
        let (terms, expected) = random_terms(&mut generator, &mut curve, count);
        let joined = join_equal_points(terms);
        assert_eq!(joined.len(), count);
        for window in 2..=15 {
            let sum = sum_joined_terms(&joined, window);
            assert_eq!(
                encode_point(&sum.to_affine().unwrap()),
                expected,
                "{count} terms, window {window}"
            );
        }
        let sum = multi_scalar_sum(joined);
        assert_eq!(encode_point(&sum.to_affine().unwrap()), expected);
    }
}

/// The first window gives G, which the doublings bring to Q = 2^c G; the second window gives Q. The two are then the same
/// point, which the fast addition cannot add.
#[test]
fn derived_a_sum_that_meets_the_next_window_is_right_at_every_window() {
    let power_of_two = |exponent: usize| {
        let mut bytes = [0; SCALAR_BYTES];
        bytes[SCALAR_BYTES - 1 - exponent / 8] = 1 << (exponent % 8);
        Scalar::from_bytes(&bytes).unwrap()
    };
    let times_the_generator =
        |scalar: Scalar| multi_scalar_sum(vec![Term::new(scalar, &AffinePoint::GENERATOR)]);
    for window in 2..=15 {
        let doubled = times_the_generator(power_of_two(window))
            .to_affine()
            .unwrap();
        let terms = [
            Term::new(power_of_two(window), &AffinePoint::GENERATOR),
            Term::new(Scalar::ONE, &doubled),
        ];
        let sum = sum_joined_terms(&terms, window).to_affine().unwrap();
        let expected = times_the_generator(power_of_two(window + 1))
            .to_affine()
            .unwrap();
        assert_eq!(
            encode_point(&sum),
            encode_point(&expected),
            "window {window}"
        );
    }
}

#[test]
fn passing_equal_points_are_merged_and_summed_exactly() {
    // The same point five times with the same scalar: 5 k G, where k G is computed apart.
    let scalar = Scalar::from_bytes_reduced(&[0x5a; 66]);
    let five = Scalar::from_bytes_reduced(&[5]);
    let term = |factor: Scalar| Term::new(factor, &AffinePoint::GENERATOR);
    let repeated = (0..5).map(|_| term(scalar.clone())).collect();
    let joined = join_equal_points(repeated);
    assert_eq!(joined.len(), 1);
    let expected = multi_scalar_sum(vec![term(scalar.mul(&five))]);
    let merged = multi_scalar_sum(joined);
    assert_eq!(
        encode_point(&merged.to_affine().unwrap()),
        encode_point(&expected.to_affine().unwrap())
    );
}

#[test]
fn derived_valid_batches_pass_on_the_fast_path_without_the_fallback() {
    let signed = Signed::new(70, 0x276f);
    let items = signed.items();
    for size in [1, 2, 3, 7, 16, 40, 64, 70] {
        let mut weights = SeededWeights(SeededGenerator::new(size as u64));
        assert!(equation_holds(&items[..size], &mut weights), "size {size}");
    }
    // The same key signing many times merges into one term.
    let repeated = vec![items[0]; 6];
    let mut weights = SeededWeights(SeededGenerator::new(9));
    assert!(equation_holds(&repeated, &mut weights));
}

/// Such keys meet, in the sums, the additions that the fast formulas leave out. The batch then went through its
/// signatures one by one, and took two and a half times as long, without a word.
#[test]
fn derived_keys_that_follow_each_other_pass_on_the_fast_path_too() {
    const KEY_COUNT: u16 = 512;
    let signed = Signed::with_keys_that_follow_each_other(KEY_COUNT, 0x2774);
    let items = signed.items();
    for (size, seed) in [(64, 1), (200, 2), (512, 3), (512, 4), (512, 5)] {
        let mut weights = SeededWeights(SeededGenerator::new(seed));
        assert!(
            equation_holds(&items[..size], &mut weights),
            "{size} keys, seed {seed}"
        );
    }
}

/// `s + 1` in one signature and `s - 1` in another: without weights that nobody can guess, the two
/// errors would cancel.
#[test]
fn breaking_two_errors_that_cancel_are_caught() {
    let mut signed = Signed::new(64, 0x2773);
    let minus_one = Scalar::ONE.negate();
    for (index, error) in [(0, Scalar::ONE), (1, minus_one)] {
        let mut parts =
            bitcoin2050_p521_schnorr::hazmat::SignatureParts::split(&signed.signatures[index]);
        let response = Scalar::from_bytes(&parts.response).unwrap();
        parts.response = response.add(&error).to_bytes();
        signed.signatures[index] = parts.join();
    }
    let mut weights = SeededWeights(SeededGenerator::new(11));
    assert!(!equation_holds(&signed.items(), &mut weights));
    assert_eq!(
        verify_batch(&signed.items(), &mut weights),
        Err(BatchError::InvalidSignature {
            index: 0,
            error: VerificationError::EquationFails
        })
    );
}

#[test]
fn neutral_small_batches_are_verified_one_by_one_without_drawing_weights() {
    // Below the measured crossover the batch draws no weight at all: a failing weight
    // source changes nothing, and the verdict is the one-by-one verdict.
    let mut signed = Signed::new(63, 0x2770);
    assert_eq!(verify_batch(&signed.items(), &mut BrokenWeights), Ok(()));
    signed.messages[3].push(7);
    assert_eq!(
        verify_batch(&signed.items(), &mut BrokenWeights),
        Err(BatchError::InvalidSignature {
            index: 3,
            error: VerificationError::EquationFails
        })
    );
}

#[test]
fn derived_the_cost_model_picks_the_measured_best_window() {
    // 512 points of 521 bits: 7 was the best of the windows measured.
    assert_eq!(best_window(512), 7);
    // More points, wider windows; fewer points, narrower.
    assert!(best_window(2048) > best_window(512));
    assert!(best_window(64) < best_window(512));
}
