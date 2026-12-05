// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

/// Holds the package `Publisher` for Sui Object Display.
///
/// Sui no longer allows creating Display V1 objects: from the 1.85 framework on,
/// `sui::display::new` aborts with `ENoLongerSupported`. A new deployment
/// therefore creates no `Display` here and keeps only the `Publisher`, which is
/// what `sui::display_registry` needs to create a Display V2 for a type of this
/// package, or to claim the one Sui migrates from an existing V1 `Display`.
/// Deployments initialized before that keep their V1 displays in `inner`.
module ika_dwallet_2pc_mpc::ika_dwallet_2pc_mpc_display;

use std::string::String;
use sui::{object_bag::{Self, ObjectBag}, package::Publisher};

// === Structs ===

/// The wrapper that stores the objects.
public struct ObjectDisplay has key {
    id: UID,
    inner: ObjectBag,
}

/// The dynamic field key to use
public struct PublisherKey() has copy, drop, store;

// === Package Functions ===

/// Creates the `ObjectDisplay` instance holding the `Publisher`. The image URLs
/// are no longer used, since no V1 `Display` can be created; the parameters stay
/// because `ika_dwallet_2pc_mpc_init::initialize` passes them through from its
/// public signature.
public(package) fun create(
    p: Publisher,
    _dwallet_cap_image_url: String,
    _imported_key_dwallet_cap_image_url: String,
    _unverified_presign_cap_image_url: String,
    _verified_presign_cap_image_url: String,
    _unverified_partial_user_signature_cap_image_url: String,
    _verified_partial_user_signature_cap_image_url: String,
    ctx: &mut TxContext,
) {
    let mut inner = object_bag::new(ctx);
    inner.add(PublisherKey(), p);

    transfer::share_object(ObjectDisplay { id: object::new(ctx), inner })
}
