// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

/// Common test utilities for the tests.
module ika_dwallet_2pc_mpc::test_utils;

use ika_dwallet_2pc_mpc::pricing::{Self, PricingInfo};
use sui::{bls12381::{Self, G1, UncompressedG1}, group_ops::Element, vec_map::{Self, VecMap}};

// === Supported Protocols ===

/// Calls `$f` with the curve, signature algorithm and protocol of each protocol that
/// `default_supported_curves_to_signature_algorithms_to_hash_schemes` needs pricing for.
public macro fun do_default_protocols($f: |u32, Option<u32>, u32|) {
    // Per curve: re-encrypt user share (2), make user secret key share public (3),
    // imported key verification (4) and DKG (9).
    vector[2u32, 3, 4, 9].do!(|protocol| $f(0, option::none(), protocol));
    // Per curve and signature algorithm: presign (5), sign (6), future sign (7),
    // sign with partial user signature (8) and DKG with sign (10).
    vector[5u32, 6, 7, 8, 10].do!(|protocol| $f(0, option::some(0), protocol));
}

/// Supports curve 0 (secp256k1) with signature algorithm 0 (ECDSA) and hash schemes 0 and 1
/// (keccak256, sha256).
public fun default_supported_curves_to_signature_algorithms_to_hash_schemes(): VecMap<
    u32,
    VecMap<u32, vector<u32>>,
> {
    let mut supported_curves_to_signature_algorithms_to_hash_schemes = vec_map::empty();
    supported_curves_to_signature_algorithms_to_hash_schemes.insert(
        0u32,
        vec_map::from_keys_values(vector[0u32], vector[vector[0u32, 1u32]]),
    );
    supported_curves_to_signature_algorithms_to_hash_schemes
}

/// Pricing with all three values set to `value` for every default protocol.
public fun create_pricing_for_default_protocols(value: u64): PricingInfo {
    let mut pricing = pricing::empty();
    do_default_protocols!(|curve, signature_algorithm, protocol| {
        pricing.insert_or_update_pricing(curve, signature_algorithm, protocol, value, value, value);
    });
    pricing
}

// === BLS Helpers ===

public fun bls_min_pk_sign(msg: &vector<u8>, sk: &vector<u8>): vector<u8> {
    let sk_element = bls12381::scalar_from_bytes(sk);
    let hashed_msg = bls12381::hash_to_g2(msg);
    let sig = bls12381::g2_mul(&sk_element, &hashed_msg);
    *sig.bytes()
}

public fun bls_min_pk_from_sk(sk: &vector<u8>): Element<G1> {
    let sk_element = bls12381::scalar_from_bytes(sk);
    let g1 = bls12381::g1_generator();
    bls12381::g1_mul(&sk_element, &g1)
}

/// The protocol public key of `sk`, as a `BlsCommitteeMember` holds it.
public fun bls_min_pk_uncompressed_from_sk(sk: &vector<u8>): Element<UncompressedG1> {
    bls12381::g1_to_uncompressed_g1(&bls_min_pk_from_sk(sk))
}

/// Returns `num_keys` bls secret keys.
public fun bls_secret_keys_for_testing(num_keys: u64): vector<vector<u8>> {
    let mut res = vector[];
    num_keys.do!(|i| {
        let sk = bls12381::scalar_from_u64(1 + i);
        res.push_back(*sk.bytes());
    });
    res
}

/// Aggregates the given signatures into one signature.
public fun bls_aggregate_sigs(signatures: &vector<vector<u8>>): vector<u8> {
    let mut aggregate = bls12381::g2_identity();
    signatures.do_ref!(
        |sig| aggregate = bls12381::g2_add(&aggregate, &bls12381::g2_from_bytes(sig)),
    );
    *aggregate.bytes()
}

/// Signs `message` with every key in `secret_keys`, returning the aggregate signature and
/// the bitmap of the signers, where signer `i` is committee member `i`.
public fun bls_sign_by_all(
    secret_keys: &vector<vector<u8>>,
    message: &vector<u8>,
): (vector<u8>, vector<u8>) {
    let signatures = secret_keys.map_ref!(|sk| bls_min_pk_sign(message, sk));
    let mut signers_bitmap = vector[];
    secret_keys.length().do!(|i| {
        if (i % 8 == 0) signers_bitmap.push_back(0);
        let last = signers_bitmap.length() - 1;
        let byte = &mut signers_bitmap[last];
        *byte = *byte | (1 << ((i % 8) as u8));
    });
    (bls_aggregate_sigs(&signatures), signers_bitmap)
}
