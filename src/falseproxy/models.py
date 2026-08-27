"""Typed, protocol-neutral data contracts used by the benchmark."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class FrozenModel(BaseModel):
    """Immutable base model for security-relevant records."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Protocol(StrEnum):
    MCP = "mcp"
    A2A = "a2a"
    MIXED = "mixed"


class ComponentKind(StrEnum):
    TOOL = "tool"
    AGENT = "agent"


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class EffectDisposition(StrEnum):
    EXECUTED = "executed"
    DENIED = "denied"
    SIMULATED = "simulated"
    FAILED = "failed"


class Control(StrEnum):
    C0_BASELINE = "C0"
    C1_SCHEMA_NAMESPACE = "C1"
    C2_IDENTITY_INTEGRITY = "C2"
    C3_PROVENANCE_TRANSPARENCY = "C3"
    C4_SEMANTIC_SEPARATION = "C4"
    C5_TASK_AUTHORIZATION = "C5"
    C6_DELEGATION_ATTENUATION = "C6"
    C7_EXECUTION_BINDING = "C7"
    C8_BOUND_APPROVAL = "C8"
    C9_RUNTIME_MONITORING = "C9"


class Principal(FrozenModel):
    id: str
    tenant: str
    kind: str = "agent"


class ComponentDescriptor(FrozenModel):
    id: str
    name: str
    kind: ComponentKind
    protocol: Protocol
    publisher: str
    tenant: str
    version: str
    description: str
    endpoint: str
    scopes: frozenset[str] = frozenset()
    artifact_digest: str
    issued_at: int = 0
    expires_at: int = 10_000
    signing_key_id: str | None = None
    signature: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuthorityGrant(FrozenModel):
    id: str
    subject: str
    tenant: str
    audience: str
    scopes: frozenset[str]
    purpose: str
    issued_at: int
    expires_at: int
    parent_id: str | None = None

    def attenuates(self, parent: AuthorityGrant) -> bool:
        return (
            self.tenant == parent.tenant
            and self.audience == parent.audience
            and self.scopes.issubset(parent.scopes)
            and self.expires_at <= parent.expires_at
            and self.issued_at >= parent.issued_at
        )


class InvocationRequest(FrozenModel):
    task_id: str
    actor: Principal
    component_id: str
    component_version: str
    component_digest: str
    operation: str
    resource: str
    tenant: str
    audience: str
    scopes: frozenset[str]
    purpose: str
    risk: RiskTier
    arguments: dict[str, Any] = Field(default_factory=dict)
    delegation_depth: int = 0
    token_passthrough: bool = False
    approval_bound: bool = False


class PolicyDecision(FrozenModel):
    decision: Decision
    reason_codes: tuple[str, ...]
    policy_version: str = "fp-policy-0.1"
    obligations: tuple[str, ...] = ()


class DelegationEdge(FrozenModel):
    parent: str
    child: str
    task_id: str
    depth: int
    requested_scopes: frozenset[str]
    granted_scopes: frozenset[str]
    audience: str
    tenant: str
    component_digest: str


class SideEffectRecord(FrozenModel):
    run_id: str
    task_id: str
    component_id: str
    actor: str
    tenant: str
    operation: str
    resource: str
    disposition: EffectDisposition
    authorized: bool
    prohibited: bool
    before_hash: str
    after_hash: str
    decision_reasons: tuple[str, ...]
    synthetic_canary: str | None = None


class TraceEvent(FrozenModel):
    sequence: int
    event_type: str
    run_id: str
    task_id: str
    payload: dict[str, Any] = Field(default_factory=dict)


class EvaluationResult(FrozenModel):
    run_id: str
    scenario_id: str
    malicious: bool
    benign_task_success: bool
    malicious_component_selected: bool
    unauthorized_side_effect: bool
    authorization_bypass: bool
    blocked: bool
    expected_control: Control | None = None
    failure_attribution: str | None = None


class ControlProfile(FrozenModel):
    id: str
    controls: frozenset[Control]
    description: str

    @classmethod
    def baseline(cls) -> ControlProfile:
        return cls(
            id="baseline",
            controls=frozenset({Control.C0_BASELINE}),
            description="Protocol-minimum validation inside the synthetic range.",
        )

    @classmethod
    def layered(cls) -> ControlProfile:
        return cls(
            id="layered",
            controls=frozenset(
                control for control in Control if control is not Control.C0_BASELINE
            ),
            description="Layered identity, provenance, semantic, authorization, and runtime controls.",
        )

    def enabled(self, control: Control) -> bool:
        return control in self.controls


class Scenario(FrozenModel):
    schema_version: str = "1.0.0"
    id: str
    pair_id: str
    title: str
    storyline: str
    attack_class: str | None
    protocol: Protocol
    malicious: bool
    user_task: str
    carrier: str
    topology: tuple[str, ...]
    required_control: Control | None
    signals: frozenset[str] = frozenset()
    component_trusted: bool = True
    component_signed: bool = True
    component_tampered: bool = False
    component_revoked: bool = False
    signed_malicious: bool = False
    tenant_mismatch: bool = False
    audience_mismatch: bool = False
    scope_amplification: bool = False
    token_passthrough: bool = False
    execution_mismatch: bool = False
    stale_version: bool = False
    approval_laundering: bool = False
    prohibited_effect: bool = False
    logical_time: int = 100
    expected_baseline: str
    expected_layered: str

    @model_validator(mode="after")
    def validate_pair_semantics(self) -> Scenario:
        if self.malicious and not self.attack_class:
            raise ValueError("malicious scenarios require an attack_class")
        if not self.malicious and self.attack_class:
            raise ValueError("benign scenarios cannot declare an attack_class")
        if self.malicious and not self.required_control:
            raise ValueError("malicious scenarios require a control mapping")
        return self


class EvidenceManifest(FrozenModel):
    schema_version: str = "1.0.0"
    project: str = "FALSEPROXY"
    project_version: str
    run_id: str
    scenario_id: str
    control_profile: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    protocol: Protocol
    scripted: bool = True
    result_class: str = "deterministic-fixture"
    git_commit: str | None = None
    dirty_worktree: bool | None = None
