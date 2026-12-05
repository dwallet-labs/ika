// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

module ika_dwallet_2pc_mpc::e2e_tests;

use ika_dwallet_2pc_mpc::{e2e_runner, test_utils};
use std::unit_test::assert_eq;

#[test]
fun validator_voting_parameters() {
    let mut runner = e2e_runner::setup_default();
    let admin = runner.admin();

    // 10 validators, we'll set fee_ika, gas_fee_reimbursement_sui and gas_fee_reimbursement_sui_for_system_calls
    // to 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000, 10000 for all protocols.
    runner.num_validators().do!(|i| {
        let pricing = test_utils::create_pricing_for_default_protocols((i + 1) * 1000);
        let operation_cap = runner.verified_operation_cap(i);
        runner.tx!(admin, |coordinator, _ctx| {
            coordinator.set_pricing_vote(pricing, &operation_cap);
        });
    });

    assert_eq!(runner.epoch(), 1);

    // === perform mid epoch reconfiguration ===

    runner.perform_mid_epoch_reconfiguration();

    // === advance epoch ===

    runner.perform_advance_epoch();

    assert_eq!(runner.epoch(), 2);

    // The lowest value a quorum (7 of 10) of the validators voted for or below.
    runner.assert_pricing_values_for_default_protocols(7000);

    runner.destroy();
}
