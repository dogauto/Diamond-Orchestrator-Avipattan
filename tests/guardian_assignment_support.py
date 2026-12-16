"""Shared fixture base for guardian-assignment tests.

Imports production diamond modules plus tests.test_generic_execution (which
imports only tests.support), so no circular import can form.
"""

from __future__ import annotations

from dataclasses import replace
import sys
from pathlib import Path

from diamond.domain import Provider, Role, TaskSpec
from diamond.evidence import AttemptStatus, ExecutionAttempt
from diamond.guardians import GuardianScope
from diamond.packets import OutputContract, PacketContext, TaskPacket
from diamond.provider_discovery import DiscoveryRecord, DiscoveryState
from diamond.provider_contracts import Capability, ExecutionMode, ManifestValidationResult, ManifestValidationStatus
from diamond.provider_gateway import ProviderExecutionGateway
from diamond.provider_metadata import ProviderMetadataRecord
from diamond.provider_registry import ProviderRegistry
from diamond.skills import SkillRegistry
from diamond.store import EventStore
from diamond.validation import utc_now

from tests.test_generic_execution import CountingAdapter as RealCountingAdapter


def make_guardian_fixture(project: Path, store: EventStore,
                          identifier: str = "a" * 32, attempt_identifier: str = "b" * 32,
                          accept: bool = True):
    """Create task spec, packet, attempt, accepted packet, provider metadata.
    Returns (spec, packet, attempt, metadata, gateway, accepted-or-None)."""
    adapter = RealCountingAdapter()
    registry = ProviderRegistry()
    registry.register(adapter.manifest, sys.executable, adapter.adapter_id, adapter)
    registry.record_discovery(DiscoveryRecord(
        adapter.provider_id, adapter.adapter_id, sys.executable, sys.executable,
        DiscoveryState.DISCOVERED, version="1.0.0", returncode=0))
    registry.record_validation(
        adapter.provider_id,
        ManifestValidationResult(True, ManifestValidationStatus.VALIDATED, "validated"),
        (Capability.ONE_SHOT_EXECUTION, Capability.TIMEOUT_ENFORCEMENT))
    registry.mark_available(adapter.provider_id)
    registry.record_authorization(adapter.provider_id, True, ("fake acceptance authorization",))
    gateway = ProviderExecutionGateway(registry)
    metadata = ProviderMetadataRecord.from_descriptor(registry.get(adapter.provider_id), utc_now())
    store.register_provider_metadata(metadata, "generic-metadata")
    spec = TaskSpec(identifier, "execute through the provider-neutral gateway",
                    Role.QA, Provider.CLAUDE, allowed_tools=(sys.executable,), timeout_seconds=10)
    store.create(spec, f"generic-create-{identifier}")
    context = PacketContext(1, "1" * 64, "2" * 64, "3" * 64)
    packet = TaskPacket.from_task_spec(spec, attempt_identifier, project, 1,
                                       context.plan_digest, context.base_digest,
                                       context.config_digest, SkillRegistry(()), (),
                                       OutputContract("text", (), 4096))
    packet = replace(packet, provider_id=adapter.provider_id, adapter_id=adapter.adapter_id,
                     execution_policy="read_only")
    attempt = ExecutionAttempt(packet.attempt_id, spec.task_id, 1, spec.role, spec.provider,
                               sys.executable, packet.workspace_root, AttemptStatus.INTENDED, utc_now())
    accepted = None
    if accept:
        accepted = store.accept_packet(packet, metadata, f"accept-{packet.packet_digest()[:40]}")
    return spec, packet, attempt, metadata, gateway, accepted


def add_task_fixture(project: Path, store: EventStore, metadata: ProviderMetadataRecord,
                     identifier: str, attempt_identifier: str, *, accept: bool = True):
    """Create another task, packet, attempt, and accepted_packet using existing metadata."""
    spec = TaskSpec(identifier, "execute through the provider-neutral gateway",
                    Role.QA, Provider.CLAUDE, allowed_tools=(sys.executable,), timeout_seconds=10)
    store.create(spec, f"generic-create-{identifier}")
    context = PacketContext(1, "1" * 64, "2" * 64, "3" * 64)
    packet = TaskPacket.from_task_spec(spec, attempt_identifier, project, 1,
                                       context.plan_digest, context.base_digest,
                                       context.config_digest, SkillRegistry(()), (),
                                       OutputContract("text", (), 4096))
    packet = replace(packet, provider_id=metadata.provider_id, adapter_id=metadata.adapter_id,
                     execution_policy="read_only")
    attempt = ExecutionAttempt(packet.attempt_id, spec.task_id, 1, spec.role, spec.provider,
                               sys.executable, packet.workspace_root, AttemptStatus.INTENDED, utc_now())
    accepted = store.accept_packet(packet, metadata, f"accept-{packet.packet_digest()[:40]}") if accept else None
    return spec, packet, attempt, accepted


def root_guardian() -> GuardianScope:
    return GuardianScope(
        guardian_id="root-g", parent_guardian_id=None, depth=0,
        owned_paths=("workspace/",), network_access="loopback",
        execution_policy="readonly", allowed_tools=("read",),
        max_memory_bytes=1024 * 1024, timeout_seconds=60.0,
        token_hmac="root-token")


def child_guardian(parent_id: str) -> GuardianScope:
    return GuardianScope(
        guardian_id="child-g", parent_guardian_id=parent_id, depth=1,
        owned_paths=("workspace/child/",), network_access="denied",
        execution_policy="readonly", allowed_tools=("read",),
        max_memory_bytes=512 * 1024, timeout_seconds=30.0,
        token_hmac="child-token")


def create_guardian_chain(store: EventStore) -> tuple[GuardianScope, GuardianScope]:
    root = root_guardian()
    store.create_guardian(None, root, command_id="cmd-root")
    child = child_guardian(root.guardian_id)
    store.delegate_child(root.guardian_id, child, command_id="cmd-child")
    return root, child


def make_approval(store: EventStore, spec, packet, attempt, chain,
                  guardian_id: str, agent_id: str = "controller",
                  command_id: str = "guardian-approval-test",
                  expires_after_seconds: int = 1800,
                  accepted_packet_id: str | None = None,
                  packet_digest: str | None = None) -> str:
    from diamond.guardian_assignment import guardian_approval_payload
    payload = guardian_approval_payload(
        task_id=spec.task_id, task_revision=1, attempt_id=attempt.attempt_id,
        accepted_packet_id=accepted_packet_id or packet.accepted_packet_id,
        packet_digest=packet_digest or packet.packet_digest,
        guardian_id=guardian_id, chain=chain)
    approval = store.create_guardian_assign_approval(
        agent_id=agent_id, task_id=spec.task_id, attempt_id=attempt.attempt_id,
        payload=payload, requested_permissions=["launch"],
        policy_reason="test", operator_id="human:operator-1", presence_token="presence-token",
        command_id=command_id, expires_after_seconds=expires_after_seconds)
    return approval["approval_id"]
