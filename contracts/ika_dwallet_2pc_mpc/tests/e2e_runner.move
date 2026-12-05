// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

/// Runs the dWallet coordinator through epochs in tests.
///
/// The Ika system lives in the `ika_system` package, which this package does not depend
/// on. The runner stands in for it: it holds a `SystemObjectCap` to create the
/// `SystemCurrentStatusInfo` and `AdvanceEpochApprover` objects the system hands the
/// coordinator, and a committee of test validators that signs the coordinator's
/// checkpoint messages.
module ika_dwallet_2pc_mpc::e2e_runner;

use ika_common::{
    advance_epoch_approver::{Self, AdvanceEpochApprover},
    bls_committee::{Self, BlsCommittee},
    system_current_status_info::{Self, SystemCurrentStatusInfo},
    system_object_cap::{Self, SystemObjectCap},
    validator_cap::{Self, ValidatorOperationCap, VerifiedValidatorOperationCap}
};
use ika_dwallet_2pc_mpc::{
    coordinator::DWalletCoordinator,
    coordinator_inner::DWalletCoordinatorWitness,
    dwallet_checkpoint::{Self, MessageKind},
    ika_dwallet_2pc_mpc_init::{Self, InitCap},
    pricing::PricingInfo,
    test_utils
};
use std::{type_name, unit_test::{Self, assert_eq}};
use sui::{balance, test_scenario::{Self, Scenario}, vec_map::VecMap};

const DEFAULT_NUM_VALIDATORS: u64 = 10;

// === Tests Runner ===

public struct TestRunner {
    scenario: Scenario,
    admin: address,
    /// The capability of the Ika system, which creates the objects it passes the coordinator.
    system_object_cap: SystemObjectCap,
    /// The BLS secret keys of the committee members, in committee order.
    validator_secret_keys: vector<vector<u8>>,
    /// The operation caps of the committee members, in committee order.
    validator_operation_caps: vector<ValidatorOperationCap>,
    /// The committee, the same in every epoch.
    committee: BlsCommittee,
}

/// Publishes the coordinator with a committee of `num_validators` test validators, as the
/// Ika system does when it initializes, which takes the coordinator to epoch 1.
public fun setup(
    admin: address,
    num_validators: u64,
    pricing: PricingInfo,
    supported_curves_to_signature_algorithms_to_hash_schemes: VecMap<u32, VecMap<u32, vector<u32>>>,
): TestRunner {
    let mut scenario = test_scenario::begin(admin);
    ika_dwallet_2pc_mpc_init::init_for_testing(scenario.ctx());
    system_object_cap::init_for_testing(scenario.ctx());

    scenario.next_tx(admin);
    let init_cap = scenario.take_from_sender<InitCap>();
    let system_object_cap = scenario.take_from_sender<SystemObjectCap>();
    let ctx = scenario.ctx();

    let validator_secret_keys = test_utils::bls_secret_keys_for_testing(num_validators);
    let mut members = vector[];
    let mut validator_operation_caps = vector[];
    validator_secret_keys.do_ref!(|sk| {
        let validator_id = ctx.fresh_object_address().to_id();
        members.push_back(
            bls_committee::new_bls_committee_member(
                validator_id,
                test_utils::bls_min_pk_uncompressed_from_sk(sk),
            ),
        );
        validator_operation_caps.push_back(
            validator_cap::new_validator_operation_cap(validator_id, ctx, &system_object_cap),
        );
    });
    let committee = bls_committee::new_bls_committee(members);

    // At initialization the system is at epoch 0 with no active committee, and has
    // selected the committee of epoch 1.
    let system_current_status_info = system_current_status_info::create(
        0,
        false,
        false,
        bls_committee::empty(),
        option::some(committee),
        &system_object_cap,
    );
    let mut advance_epoch_approver = new_advance_epoch_approver(1, &system_object_cap);
    ika_dwallet_2pc_mpc_init::initialize_for_testing(
        init_cap,
        &mut advance_epoch_approver,
        &system_current_status_info,
        pricing,
        supported_curves_to_signature_algorithms_to_hash_schemes,
        ctx,
    );
    finish_advance_epoch(advance_epoch_approver, &system_object_cap);

    scenario.next_tx(admin);

    TestRunner {
        scenario,
        admin,
        system_object_cap,
        validator_secret_keys,
        validator_operation_caps,
        committee,
    }
}

/// `setup` with `DEFAULT_NUM_VALIDATORS` validators, the pricing of every default protocol
/// set to 0 and the default supported curves.
public fun setup_default(): TestRunner {
    setup(
        @0xA11CE,
        DEFAULT_NUM_VALIDATORS,
        test_utils::create_pricing_for_default_protocols(0),
        test_utils::default_supported_curves_to_signature_algorithms_to_hash_schemes(),
    )
}

/// Get the admin address that published the coordinator.
public fun admin(self: &TestRunner): address { self.admin }

/// Access runner's `Scenario`.
public fun scenario(self: &mut TestRunner): &mut Scenario { &mut self.scenario }

/// The number of validators in the committee.
public fun num_validators(self: &TestRunner): u64 { self.validator_secret_keys.length() }

/// The verified operation cap of the committee member at `index`, as the system creates it.
public fun verified_operation_cap(self: &TestRunner, index: u64): VerifiedValidatorOperationCap {
    self
        .validator_operation_caps[index]
        .create_verified_validator_operation_cap(&self.system_object_cap)
}

/// Access the current epoch of the coordinator.
public fun epoch(self: &mut TestRunner): u64 {
    self.scenario.next_tx(self.admin);
    let coordinator = self.scenario.take_shared<DWalletCoordinator>();
    let epoch = coordinator.inner().epoch();
    test_scenario::return_shared(coordinator);
    epoch
}

/// Access the current pricing of the coordinator.
public fun current_pricing(self: &mut TestRunner): PricingInfo {
    self.scenario.next_tx(self.admin);
    let coordinator = self.scenario.take_shared<DWalletCoordinator>();
    let pricing = coordinator.current_pricing();
    test_scenario::return_shared(coordinator);
    pricing
}

/// Run a transaction as a `sender`, and call the function `f` with the `DWalletCoordinator`
/// and `TxContext` as arguments.
public macro fun tx(
    $runner: &mut TestRunner,
    $sender: address,
    $f: |&mut DWalletCoordinator, &mut TxContext|,
) {
    let runner = $runner;
    let scenario = runner.scenario();
    scenario.next_tx($sender);
    let mut coordinator = scenario.take_shared<DWalletCoordinator>();
    let ctx = scenario.ctx();

    $f(&mut coordinator, ctx);

    test_scenario::return_shared(coordinator);
}

/// Destroy the test runner and all resources.
public fun destroy(self: TestRunner) {
    unit_test::destroy(self)
}

/// The status the system reports in the coordinator's current epoch once it has selected
/// the committee of the next epoch, which it does in the middle of the epoch.
public fun system_current_status_info(
    self: &mut TestRunner,
    is_end_epoch_time: bool,
): SystemCurrentStatusInfo {
    let epoch = self.epoch();
    system_current_status_info::create(
        epoch,
        false,
        is_end_epoch_time,
        self.committee,
        option::some(self.committee),
        &self.system_object_cap,
    )
}

/// Builds a dWallet checkpoint for the current epoch from `messages`, signs it with the
/// whole committee and submits it with `process_checkpoint_message_by_quorum`.
public fun submit_dwallet_checkpoint(self: &mut TestRunner, messages: vector<MessageKind>) {
    let admin = self.admin;
    let epoch = self.epoch();
    let validator_secret_keys = self.validator_secret_keys;
    self.tx!(admin, |coordinator, ctx| {
        let sequence_number = coordinator.last_processed_checkpoint_sequence_number() + 1;
        let message = dwallet_checkpoint::dwallet_checkpoint_message_bytes(
            dwallet_checkpoint::dwallet_checkpoint_message(epoch, sequence_number, messages),
        );
        let (signature, signers_bitmap) = test_utils::bls_sign_by_all(
            &validator_secret_keys,
            &dwallet_checkpoint::dwallet_checkpoint_message_intent(message, epoch),
        );
        let gas_fee_reimbursement_sui = coordinator.process_checkpoint_message_by_quorum(
            signature,
            signers_bitmap,
            message,
            ctx,
        );
        gas_fee_reimbursement_sui.destroy_zero();
    });
}

/// Hands the coordinator the committee of the next epoch, and has it calculate the
/// pricing of every default protocol from the validators' votes, as the system does in
/// the middle of the epoch.
public fun perform_mid_epoch_reconfiguration(self: &mut TestRunner) {
    let admin = self.admin;
    let system_current_status_info = self.system_current_status_info(false);
    self.tx!(admin, |coordinator, _ctx| {
        coordinator.initiate_mid_epoch_reconfiguration(&system_current_status_info);
        test_utils::do_default_protocols!(|curve, signature_algorithm, protocol| {
            coordinator.calculate_pricing_votes(curve, signature_algorithm, protocol);
        });
    });
}

/// Ends the coordinator's epoch: submits the `EndOfPublish` checkpoint message, locks the
/// epoch sessions and has the coordinator approve advancing to the next epoch.
public fun perform_advance_epoch(self: &mut TestRunner) {
    let admin = self.admin;
    self.submit_dwallet_checkpoint(vector[dwallet_checkpoint::end_of_publish()]);
    let system_current_status_info = self.system_current_status_info(true);
    let mut advance_epoch_approver = new_advance_epoch_approver(
        system_current_status_info.current_epoch() + 1,
        &self.system_object_cap,
    );
    self.tx!(admin, |coordinator, _ctx| {
        coordinator.request_lock_epoch_sessions(&system_current_status_info);
        coordinator.advance_epoch(&mut advance_epoch_approver);
    });
    finish_advance_epoch(advance_epoch_approver, &self.system_object_cap);
}

/// Asserts that the current pricing of every default protocol has all values set to
/// `expected_pricing_value`.
public fun assert_pricing_values_for_default_protocols(
    self: &mut TestRunner,
    expected_pricing_value: u64,
) {
    let current_pricing = self.current_pricing();
    test_utils::do_default_protocols!(|curve, signature_algorithm, protocol| {
        let value = current_pricing
            .try_get_pricing_value(curve, signature_algorithm, protocol)
            .destroy_some();
        assert_eq!(value.fee_ika(), expected_pricing_value);
        assert_eq!(value.gas_fee_reimbursement_sui(), expected_pricing_value);
        assert_eq!(value.gas_fee_reimbursement_sui_for_system_calls(), expected_pricing_value);
    });
}

// === Internals ===

/// The approver the system creates to advance to `new_epoch`, waiting for the coordinator's
/// approval.
fun new_advance_epoch_approver(
    new_epoch: u64,
    system_object_cap: &SystemObjectCap,
): AdvanceEpochApprover {
    let coordinator_witness_type = type_name::with_original_ids<DWalletCoordinatorWitness>()
        .into_string()
        .to_string();
    advance_epoch_approver::create(
        new_epoch,
        vector[coordinator_witness_type],
        balance::zero(),
        system_object_cap,
    )
}

/// Checks the coordinator approved the epoch advance and destroys the approver, as the
/// system does when it advances the epoch.
fun finish_advance_epoch(
    advance_epoch_approver: AdvanceEpochApprover,
    system_object_cap: &SystemObjectCap,
) {
    advance_epoch_approver.assert_all_witnesses_approved();
    let _ = advance_epoch_approver.destroy(system_object_cap).destroy_for_testing();
}
