// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

#[allow(unused_mut_ref)]
module ika_system::e2e_runner;

use ika_common::{
    bls_committee::BlsCommittee,
    protocol_cap::ProtocolCap,
    system_object_cap::{Self, SystemObjectCap}
};
use ika_system::{
    init,
    system::System,
    system_checkpoint::{Self, SystemCheckpointMessageKind},
    test_utils as ika_test_utils,
    test_validator::{Self, TestValidator}
};
use std::unit_test;
use sui::{clock::{Self, Clock}, test_scenario::{Self, Scenario}};

const DEFAULT_PROTOCOL_VERSION: u64 = 1;
const DEFAULT_CHAIN_START_TIMESTAMP_MS: u64 = 1717244800000; // 2024-05-31 00:00:00 UTC
const DEFAULT_EPOCH_DURATION_MS: u64 = 24 * 60 * 60 * 1000; // 1 day
const DEFAULT_MID_CONFIGURATION_DELTA_MS: u64 = 24 * 60 * 60 * 1000 / 2; // 1 day / 2
const DEFAULT_STAKE_SUBSIDY_START_EPOCH: u64 = 1;
const DEFAULT_STAKE_SUBSIDY_RATE: u16 = 1000; // 1000 BPS = 10%
const DEFAULT_STAKE_SUBSIDY_PERIOD_LENGTH: u64 = 365; // 1 year
const DEFAULT_MIN_VALIDATOR_COUNT: u64 = 4;
const DEFAULT_MAX_VALIDATOR_COUNT: u64 = 115;
const DEFAULT_MAX_VALIDATOR_CHANGE_COUNT: u64 = 10;
const DEFAULT_MIN_VALIDATOR_JOINING_STAKE: u64 = 30_000_000 * 1_000_000_000; // 30 million IKA (value is in INKU)
const DEFAULT_REWARD_SLASHING_RATE: u16 = 100;

// === Tests Runner ===

/// The test runner for end-to-end tests.
public struct TestRunner {
    scenario: Scenario,
    /// The time the next transaction runs at, unless the test `Clock` is already past it.
    /// See `next_tx`.
    timestamp_ms: u64,
    admin: address,
    /// The sequence number of the last system checkpoint submitted by the runner.
    last_system_checkpoint_sequence_number: u64,
}

/// Add any parameters to the initialization, such as the protocol version and epoch duration.
/// They will be used by the e2e runner admin during the initialization.
public struct InitBuilder {
    protocol_version: Option<u64>,
    chain_start_timestamp_ms: Option<u64>,
    epoch_duration_ms: Option<u64>,
    // Stake Subsidy parameters
    stake_subsidy_start_epoch: Option<u64>,
    stake_subsidy_rate: Option<u16>,
    stake_subsidy_period_length: Option<u64>,
    // Validator committee parameters
    min_validator_count: Option<u64>,
    max_validator_count: Option<u64>,
    min_validator_joining_stake: Option<u64>,
    reward_slashing_rate: Option<u16>,
    admin: address,
}

/// Prepare the test runner with the given admin address. Returns a builder to
/// set optional parameters.
///
/// Example:
/// ```move
/// let admin = 0xA11CE;
/// let mut runner = e2e_runner::prepare(admin)
///    .protocol_version(1)
///    .chain_start_timestamp_ms(1717622400000)
///    .epoch_duration_ms(100000000)
///    .stake_subsidy_start_epoch(1)
///    .stake_subsidy_rate(100)
///    .stake_subsidy_period_length(100)
///    .min_validator_count(100)
///    .max_validator_count(100)
///    .build();
///
/// runner.tx!(admin, |system, clock, ctx| { /* ... */ });
/// ```
public fun prepare(admin: address): InitBuilder {
    InitBuilder {
        protocol_version: option::none(),
        chain_start_timestamp_ms: option::none(),
        epoch_duration_ms: option::none(),
        stake_subsidy_start_epoch: option::none(),
        stake_subsidy_rate: option::none(),
        stake_subsidy_period_length: option::none(),
        min_validator_count: option::none(),
        max_validator_count: option::none(),
        min_validator_joining_stake: option::none(),
        reward_slashing_rate: option::none(),
        admin,
    }
}

/// Change the protocol version.
public fun protocol_version(mut self: InitBuilder, version: u64): InitBuilder {
    self.protocol_version = option::some(version);
    self
}

/// Change the chain start timestamp.
public fun chain_start_timestamp_ms(mut self: InitBuilder, timestamp: u64): InitBuilder {
    self.chain_start_timestamp_ms = option::some(timestamp);
    self
}

/// Change the epoch duration.
public fun epoch_duration_ms(mut self: InitBuilder, duration: u64): InitBuilder {
    self.epoch_duration_ms = option::some(duration);
    self
}

/// Change the stake subsidy start epoch.
public fun stake_subsidy_start_epoch(mut self: InitBuilder, epoch: u64): InitBuilder {
    self.stake_subsidy_start_epoch = option::some(epoch);
    self
}

/// Change the stake subsidy rate.
public fun stake_subsidy_rate(mut self: InitBuilder, rate: u16): InitBuilder {
    self.stake_subsidy_rate = option::some(rate);
    self
}

/// Change the stake subsidy period length.
public fun stake_subsidy_period_length(mut self: InitBuilder, length: u64): InitBuilder {
    self.stake_subsidy_period_length = option::some(length);
    self
}

/// Change the minimum validator count.
public fun min_validator_count(mut self: InitBuilder, count: u64): InitBuilder {
    self.min_validator_count = option::some(count);
    self
}

/// Change the maximum validator count.
public fun max_validator_count(mut self: InitBuilder, count: u64): InitBuilder {
    self.max_validator_count = option::some(count);
    self
}

/// Change the minimum validator joining stake.
public fun min_validator_joining_stake(mut self: InitBuilder, stake: u64): InitBuilder {
    self.min_validator_joining_stake = option::some(stake);
    self
}

/// Change the reward slashing rate.
public fun reward_slashing_rate(mut self: InitBuilder, rate: u16): InitBuilder {
    self.reward_slashing_rate = option::some(rate);
    self
}

/// Build the test runner with the given parameters.
public fun build(self: InitBuilder): TestRunner {
    let InitBuilder {
        admin,
        protocol_version,
        chain_start_timestamp_ms,
        epoch_duration_ms,
        stake_subsidy_start_epoch,
        stake_subsidy_rate,
        stake_subsidy_period_length,
        min_validator_count,
        max_validator_count,
        min_validator_joining_stake,
        reward_slashing_rate,
    } = self;
    let protocol_version = protocol_version.destroy_or!(DEFAULT_PROTOCOL_VERSION);
    let chain_start_timestamp_ms = chain_start_timestamp_ms.destroy_or!(
        DEFAULT_CHAIN_START_TIMESTAMP_MS,
    );
    let epoch_duration_ms = epoch_duration_ms.destroy_or!(DEFAULT_EPOCH_DURATION_MS);
    let stake_subsidy_start_epoch = stake_subsidy_start_epoch.destroy_or!(
        DEFAULT_STAKE_SUBSIDY_START_EPOCH,
    );
    let stake_subsidy_rate = stake_subsidy_rate.destroy_or!(DEFAULT_STAKE_SUBSIDY_RATE);
    let stake_subsidy_period_length = stake_subsidy_period_length.destroy_or!(
        DEFAULT_STAKE_SUBSIDY_PERIOD_LENGTH,
    );
    let min_validator_count = min_validator_count.destroy_or!(DEFAULT_MIN_VALIDATOR_COUNT);
    let max_validator_count = max_validator_count.destroy_or!(DEFAULT_MAX_VALIDATOR_COUNT);
    let min_validator_joining_stake = min_validator_joining_stake.destroy_or!(
        DEFAULT_MIN_VALIDATOR_JOINING_STAKE,
    );
    let reward_slashing_rate = reward_slashing_rate.destroy_or!(DEFAULT_REWARD_SLASHING_RATE);

    let mut scenario = test_scenario::begin(admin);
    let ctx = scenario.ctx();

    init::init_for_testing(ctx);
    system_object_cap::init_for_testing(ctx);

    // We need an upgrade cap for package with address 0x0
    let ika_upgrade_cap = sui::package::test_publish(ctx.fresh_object_address().to_id(), ctx);
    let ika_system_upgrade_cap = sui::package::test_publish(
        ctx.fresh_object_address().to_id(),
        ctx,
    );
    let mut ika_treasury_cap = ika_test_utils::ika_treasury_for_testing(ctx);
    let _ = ika_treasury_cap
        .supply_mut()
        .increase_supply(10_000_000_000 * 1_000_000_000)
        .destroy_for_testing();

    scenario.next_tx(admin);
    let cap = scenario.take_from_sender<init::InitCap>();
    let system_object_cap = scenario.take_from_sender<SystemObjectCap>();
    let ctx = scenario.ctx();
    let protocol_cap = init::initialize_for_testing(
        cap,
        system_object_cap,
        ika_upgrade_cap,
        ika_system_upgrade_cap,
        ika_treasury_cap,
        protocol_version,
        chain_start_timestamp_ms,
        epoch_duration_ms,
        stake_subsidy_start_epoch,
        stake_subsidy_rate,
        stake_subsidy_period_length,
        min_validator_count,
        max_validator_count,
        min_validator_joining_stake,
        reward_slashing_rate,
        ctx,
    );

    transfer::public_transfer(protocol_cap, admin);
    scenario.next_tx(admin);

    TestRunner { scenario, timestamp_ms: 0, admin, last_system_checkpoint_sequence_number: 0 }
}

/// Get the admin address that published the Ika system.
public fun admin(self: &TestRunner): address { self.admin }

/// Access runner's `Scenario`.
public fun scenario(self: &mut TestRunner): &mut Scenario { &mut self.scenario }

public fun increment_timestamp_ms(self: &mut TestRunner, tick: u64) {
    self.timestamp_ms = self.timestamp_ms + tick;
}

public fun set_timestamp_ms(self: &mut TestRunner, timestamp_ms: u64) {
    assert!(timestamp_ms >= self.timestamp_ms);
    self.timestamp_ms = timestamp_ms;
}

/// Access the current timestamp.
public fun timestamp_ms(self: &mut TestRunner): u64 { self.timestamp_ms }

/// Starts a new transaction sent by `sender`.
///
/// The test `Clock` (`clock::borrow()`) advances by 1 ms with every transaction. When the
/// runner's timestamp is ahead of it, as after `increment_timestamp_ms`, the transaction
/// runs exactly at the runner's timestamp, so the steps of a test happen at the times it
/// sets, and transactions in between do not shift them.
public fun next_tx(self: &mut TestRunner, sender: address) {
    self.scenario.next_tx(sender);
    if (self.timestamp_ms > clock::borrow().timestamp_ms()) {
        let ctx_builder = self.scenario.ctx_builder().set_clock_timestamp(self.timestamp_ms);
        self.scenario.next_with_context(ctx_builder);
    };
}

/// Access the current epoch of the system.
public fun epoch(self: &mut TestRunner): u64 {
    self.scenario.next_tx(self.admin);
    let system = self.scenario.take_shared<System>();
    let epoch = system.epoch();
    test_scenario::return_shared(system);
    epoch
}

/// Access the active committee of the system.
public fun active_committee(self: &mut TestRunner): BlsCommittee {
    self.scenario.next_tx(self.admin);
    let system = self.scenario.take_shared<System>();
    let committee = system.active_committee();
    test_scenario::return_shared(system);
    committee
}

public fun next_epoch_active_committee(self: &mut TestRunner): Option<BlsCommittee> {
    self.scenario.next_tx(self.admin);
    let system = self.scenario.take_shared<System>();
    let committee = system.next_epoch_active_committee();
    test_scenario::return_shared(system);
    committee
}

/// Returns the default epoch duration.
public fun default_epoch_duration_ms(): u64 { DEFAULT_EPOCH_DURATION_MS }

/// Returns the default chain start timestamp.
public fun default_chain_start_timestamp_ms(): u64 { DEFAULT_CHAIN_START_TIMESTAMP_MS }

/// Returns the default max validator change count.
public fun default_max_validator_change_count(): u64 { DEFAULT_MAX_VALIDATOR_CHANGE_COUNT }

/// Run a transaction as a `sender`, and call the function `f` with the `System`,
/// `Clock` and `TxContext` as arguments.
public macro fun tx(
    $runner: &mut TestRunner,
    $sender: address,
    $f: |&mut System, &Clock, &mut TxContext|,
) {
    let runner = $runner;
    runner.next_tx($sender);
    let scenario = runner.scenario();
    let mut system = scenario.take_shared<System>();
    let ctx = scenario.ctx();

    $f(&mut system, clock::borrow(), ctx);

    test_scenario::return_shared(system);
}

/// Run a transaction as a `sender`, and call the function `f` with the `System`,
/// `ProtocolCap`, `Clock` and `TxContext` as arguments.
public macro fun tx_with_protocol_cap(
    $runner: &mut TestRunner,
    $sender: address,
    $f: |&mut System, &ProtocolCap, &Clock, &mut TxContext|,
) {
    let runner = $runner;
    runner.next_tx($sender);
    let scenario = runner.scenario();
    let mut system = scenario.take_shared<System>();
    let protocol_cap = scenario.take_from_sender<ProtocolCap>();
    let ctx = scenario.ctx();

    $f(&mut system, &protocol_cap, clock::borrow(), ctx);

    test_scenario::return_shared(system);
    scenario.return_to_sender(protocol_cap);
}

/// Returns TransactionEffects of the last transaction.
public fun last_tx_effects(runner: &mut TestRunner): test_scenario::TransactionEffects {
    runner.scenario().next_tx(@1)
}

/// Destroy the test runner and all resources.
public fun destroy(self: TestRunner) {
    unit_test::destroy(self)
}

public fun setup_default_test_runner_and_validators(): (TestRunner, vector<TestValidator>) {
    let admin = @0xA11CE;
    let validators = test_validator::test_validators(10);
    let runner = prepare(admin).build();
    (runner, validators)
}

/// Registers, stakes with and adds `validators`, then initializes the system, which selects
/// them as the committee of epoch 1, and advances to epoch 1.
public fun initialize_committee_for_epoch_one(
    runner: &mut TestRunner,
    validators: &mut vector<TestValidator>,
    initial_timestamp_ms: Option<u64>,
    increment_timestamp_ms_before_initialization: Option<u64>,
) {
    let admin = runner.admin();
    runner.set_timestamp_ms(initial_timestamp_ms.destroy_or!(DEFAULT_CHAIN_START_TIMESTAMP_MS));

    // === register candidates ===

    validators.do_mut!(|validator| {
        runner.tx!(validator.sui_address(), |system, _clock, ctx| {
            let (cap, operation_cap, commission_cap) = system.request_add_validator_candidate(
                validator.name(),
                validator.protocol_pubkey_bytes(),
                validator.network_pubkey_bytes(),
                validator.consensus_pubkey_bytes(),
                validator.mpc_data(ctx),
                validator.create_proof_of_possession(),
                validator.network_address(),
                validator.p2p_address(),
                validator.consensus_address(),
                validator.commission_rate(),
                validator.metadata(),
                ctx,
            );
            validator.set_validator_cap(cap);
            validator.set_validator_operation_cap(operation_cap);
            validator.set_validator_commission_cap(commission_cap);
        });
    });

    // === stake with each validator ===

    validators.do_mut!(|validator| {
        runner.tx!(validator.sui_address(), |system, _clock, ctx| {
            let coin = ika_test_utils::mint_inku(validator.stake_amount(), ctx);
            let staked_ika = system.request_add_stake(coin, validator.validator_id(), ctx);
            validator.staked_ika().push_back(staked_ika);
        });
    });

    // === join committee each validator ===

    validators.do_ref!(|validator| {
        runner.tx!(validator.sui_address(), |system, _clock, _ctx| {
            system.request_add_validator(validator.cap());
        });
    });

    // === advance clock and initialize ===
    // === check if epoch state is changed correctly ==

    runner.increment_timestamp_ms(increment_timestamp_ms_before_initialization.destroy_or!(
        DEFAULT_EPOCH_DURATION_MS,
    ));
    runner.tx_with_protocol_cap!(admin, |system, protocol_cap, clock, ctx| {
        let advance_epoch_approver = system.initialize(
            DEFAULT_MAX_VALIDATOR_CHANGE_COUNT,
            protocol_cap,
            clock,
        );
        system.advance_epoch(advance_epoch_approver, clock, ctx);
        validators.do_ref!(
            |validator| assert!(system.active_committee().contains(&validator.validator_id())),
        );
    });
}

/// Builds a system checkpoint for the current epoch from `messages`, signs it with all of
/// `validators` and submits it with `process_checkpoint_message_by_quorum`.
///
/// `validators` must be the active committee of the current epoch.
public fun submit_system_checkpoint(
    runner: &mut TestRunner,
    validators: &vector<TestValidator>,
    messages: vector<SystemCheckpointMessageKind>,
) {
    let admin = runner.admin();
    let epoch = runner.epoch();
    let sequence_number = runner.last_system_checkpoint_sequence_number + 1;
    runner.last_system_checkpoint_sequence_number = sequence_number;

    let message = system_checkpoint::system_checkpoint_message_bytes(
        system_checkpoint::system_checkpoint_message(epoch, sequence_number, messages),
    );
    let (signature, members_bitmap) = test_validator::sign(
        validators,
        system_checkpoint::system_checkpoint_message_intent(message, epoch),
    );

    runner.tx!(admin, |system, _clock, ctx| {
        system.process_checkpoint_message_by_quorum(signature, members_bitmap, message, ctx);
    });
}

/// Submits the `EndOfPublish` system checkpoint message, which the system requires
/// before it advances the epoch.
public fun send_end_of_publish(runner: &mut TestRunner, validators: &vector<TestValidator>) {
    runner.submit_system_checkpoint(validators, vector[system_checkpoint::end_of_publish()]);
}

/// Advances the clock to the middle of the epoch and selects the committee of the next epoch.
public fun perform_mid_epoch_reconfiguration(
    runner: &mut TestRunner,
    increment_timestamp_ms: Option<u64>,
) {
    let admin = runner.admin();
    runner.increment_timestamp_ms(increment_timestamp_ms.destroy_or!(
        DEFAULT_MID_CONFIGURATION_DELTA_MS,
    ));
    runner.tx!(admin, |system, clock, _ctx| {
        system.initiate_mid_epoch_reconfiguration(clock);
    });
}

/// Submits the `EndOfPublish` message signed by `validators` (the active committee),
/// advances the clock to the end of the epoch and advances the epoch.
///
/// No witness approval is needed, as the tests register no witnesses unless they say so.
public fun perform_advance_epoch(
    runner: &mut TestRunner,
    validators: &vector<TestValidator>,
    increment_timestamp_ms: Option<u64>,
) {
    let admin = runner.admin();
    runner.send_end_of_publish(validators);
    runner.increment_timestamp_ms(increment_timestamp_ms.destroy_or!(
        DEFAULT_EPOCH_DURATION_MS - DEFAULT_MID_CONFIGURATION_DELTA_MS,
    ));
    runner.tx!(admin, |system, clock, ctx| {
        let advance_epoch_approver = system.initiate_advance_epoch(clock);
        system.advance_epoch(advance_epoch_approver, clock, ctx);
    });
}
