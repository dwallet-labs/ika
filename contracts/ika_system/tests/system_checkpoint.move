// Copyright (c) dWallet Labs, Ltd.
// SPDX-License-Identifier: BSD-3-Clause-Clear

/// Builds system checkpoint messages, as the Ika network submits them to
/// `system::process_checkpoint_message_by_quorum`.
///
/// The types mirror `SystemCheckpointMessage` and `SystemCheckpointMessageKind` in
/// `crates/ika-types/src/messages_system_checkpoints.rs`: the variant order and the
/// field layout are part of the BCS wire format that `system_inner` parses.
module ika_system::system_checkpoint;

use std::{bcs, string::String};

/// The intent prefix of a system checkpoint message (`PARAMS_MESSAGE_INTENT` in `system_inner`).
const SYSTEM_CHECKPOINT_MESSAGE_INTENT: vector<u8> = vector[2, 0, 0];

public enum SystemCheckpointMessageKind has copy, drop {
    SetNextConfigVersion(u64),
    SetEpochDurationMs(u64),
    SetStakeSubsidyStartEpoch(u64),
    SetStakeSubsidyRate(u16),
    SetStakeSubsidyPeriodLength(u64),
    SetMinValidatorCount(u64),
    SetMaxValidatorCount(u64),
    SetMinValidatorJoiningStake(u64),
    SetMaxValidatorChangeCount(u64),
    SetRewardSlashingRate(u16),
    EndOfPublish,
    SetApprovedUpgrade { package_id: vector<u8>, digest: Option<vector<u8>> },
    SetOrRemoveWitnessApprovingAdvanceEpoch { witness_type: String, remove: bool },
}

public struct SystemCheckpointMessage has copy, drop {
    epoch: u64,
    sequence_number: u64,
    messages: vector<SystemCheckpointMessageKind>,
}

public fun set_next_config_version(protocol_version: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetNextConfigVersion(protocol_version)
}

public fun set_epoch_duration_ms(epoch_duration_ms: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetEpochDurationMs(epoch_duration_ms)
}

public fun set_stake_subsidy_start_epoch(epoch: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetStakeSubsidyStartEpoch(epoch)
}

public fun set_stake_subsidy_rate(rate: u16): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetStakeSubsidyRate(rate)
}

public fun set_stake_subsidy_period_length(length: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetStakeSubsidyPeriodLength(length)
}

public fun set_min_validator_count(count: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetMinValidatorCount(count)
}

public fun set_max_validator_count(count: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetMaxValidatorCount(count)
}

public fun set_min_validator_joining_stake(stake: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetMinValidatorJoiningStake(stake)
}

public fun set_max_validator_change_count(count: u64): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetMaxValidatorChangeCount(count)
}

public fun set_reward_slashing_rate(rate: u16): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetRewardSlashingRate(rate)
}

public fun end_of_publish(): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::EndOfPublish
}

public fun set_approved_upgrade(
    package_id: vector<u8>,
    digest: Option<vector<u8>>,
): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetApprovedUpgrade { package_id, digest }
}

public fun set_or_remove_witness_approving_advance_epoch(
    witness_type: String,
    remove: bool,
): SystemCheckpointMessageKind {
    SystemCheckpointMessageKind::SetOrRemoveWitnessApprovingAdvanceEpoch { witness_type, remove }
}

public fun system_checkpoint_message(
    epoch: u64,
    sequence_number: u64,
    messages: vector<SystemCheckpointMessageKind>,
): SystemCheckpointMessage {
    SystemCheckpointMessage { epoch, sequence_number, messages }
}

public fun system_checkpoint_message_bytes(message: SystemCheckpointMessage): vector<u8> {
    bcs::to_bytes(&message)
}

/// The bytes the committee signs for a system checkpoint message.
public fun system_checkpoint_message_intent(message: vector<u8>, epoch: u64): vector<u8> {
    let mut intent_bytes = SYSTEM_CHECKPOINT_MESSAGE_INTENT;
    intent_bytes.append(message);
    intent_bytes.append(bcs::to_bytes(&epoch));
    intent_bytes
}
