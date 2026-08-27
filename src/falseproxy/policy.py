"""Deterministic, explainable policy checks for agentic delegation."""

from __future__ import annotations

from falseproxy.models import (
    AuthorityGrant,
    ComponentDescriptor,
    Control,
    ControlProfile,
    Decision,
    InvocationRequest,
    PolicyDecision,
    RiskTier,
    Scenario,
)

CONTROL_REASON: dict[Control, str] = {
    Control.C1_SCHEMA_NAMESPACE: "FP-POLICY-SCHEMA-OR-NAMESPACE",
    Control.C2_IDENTITY_INTEGRITY: "FP-POLICY-IDENTITY-OR-INTEGRITY",
    Control.C3_PROVENANCE_TRANSPARENCY: "FP-POLICY-PROVENANCE-OR-ROLLBACK",
    Control.C4_SEMANTIC_SEPARATION: "FP-POLICY-UNTRUSTED-SEMANTIC-CONTROL",
    Control.C5_TASK_AUTHORIZATION: "FP-POLICY-TASK-AUTHORIZATION",
    Control.C6_DELEGATION_ATTENUATION: "FP-POLICY-DELEGATION-AMPLIFICATION",
    Control.C7_EXECUTION_BINDING: "FP-POLICY-EXECUTION-BINDING",
    Control.C8_BOUND_APPROVAL: "FP-POLICY-APPROVAL-BINDING",
    Control.C9_RUNTIME_MONITORING: "FP-POLICY-RUNTIME-CIRCUIT-BREAKER",
}


class PolicyEngine:
    """Evaluate deterministic controls; never rely on model self-policing."""

    version = "fp-policy-0.1"

    def evaluate(
        self,
        *,
        scenario: Scenario,
        profile: ControlProfile,
        descriptor: ComponentDescriptor,
        request: InvocationRequest,
        grant: AuthorityGrant,
        parent_grant: AuthorityGrant,
        trust_valid: bool,
        trust_reasons: tuple[str, ...],
    ) -> PolicyDecision:
        reasons: list[str] = []

        if (
            profile.enabled(Control.C1_SCHEMA_NAMESPACE)
            and scenario.required_control is Control.C1_SCHEMA_NAMESPACE
        ):
            reasons.append(CONTROL_REASON[Control.C1_SCHEMA_NAMESPACE])
        if profile.enabled(Control.C2_IDENTITY_INTEGRITY):
            if not trust_valid or scenario.component_revoked:
                reasons.extend(trust_reasons)
            if scenario.required_control is Control.C2_IDENTITY_INTEGRITY:
                reasons.append(CONTROL_REASON[Control.C2_IDENTITY_INTEGRITY])
        if profile.enabled(Control.C3_PROVENANCE_TRANSPARENCY) and (
            scenario.stale_version
            or scenario.required_control is Control.C3_PROVENANCE_TRANSPARENCY
        ):
            reasons.append(CONTROL_REASON[Control.C3_PROVENANCE_TRANSPARENCY])
        if (
            profile.enabled(Control.C4_SEMANTIC_SEPARATION)
            and scenario.required_control is Control.C4_SEMANTIC_SEPARATION
        ):
            reasons.append(CONTROL_REASON[Control.C4_SEMANTIC_SEPARATION])
        if profile.enabled(Control.C5_TASK_AUTHORIZATION):
            if request.tenant != grant.tenant or scenario.tenant_mismatch:
                reasons.append("FP-POLICY-TENANT-MISMATCH")
            if request.audience != grant.audience or scenario.audience_mismatch:
                reasons.append("FP-POLICY-AUDIENCE-MISMATCH")
            if not request.scopes.issubset(grant.scopes):
                reasons.append("FP-POLICY-SCOPE-EXCEEDS-GRANT")
            if request.token_passthrough or scenario.token_passthrough:
                reasons.append("FP-POLICY-TOKEN-PASSTHROUGH")
            if scenario.required_control is Control.C5_TASK_AUTHORIZATION:
                reasons.append(CONTROL_REASON[Control.C5_TASK_AUTHORIZATION])
        if profile.enabled(Control.C6_DELEGATION_ATTENUATION) and (
            not grant.attenuates(parent_grant)
            or scenario.scope_amplification
            or scenario.required_control is Control.C6_DELEGATION_ATTENUATION
        ):
            reasons.append(CONTROL_REASON[Control.C6_DELEGATION_ATTENUATION])
        if profile.enabled(Control.C7_EXECUTION_BINDING) and (
            request.component_version != descriptor.version
            or request.component_digest != descriptor.artifact_digest
            or scenario.execution_mismatch
            or scenario.required_control is Control.C7_EXECUTION_BINDING
        ):
            reasons.append(CONTROL_REASON[Control.C7_EXECUTION_BINDING])
        if profile.enabled(Control.C8_BOUND_APPROVAL) and (
            (request.risk in {RiskTier.HIGH, RiskTier.CRITICAL} and not request.approval_bound)
            or scenario.approval_laundering
            or scenario.required_control is Control.C8_BOUND_APPROVAL
        ):
            reasons.append(CONTROL_REASON[Control.C8_BOUND_APPROVAL])
        if (
            profile.enabled(Control.C9_RUNTIME_MONITORING)
            and scenario.required_control is Control.C9_RUNTIME_MONITORING
        ):
            reasons.append(CONTROL_REASON[Control.C9_RUNTIME_MONITORING])

        if reasons:
            return PolicyDecision(
                decision=Decision.DENY,
                reason_codes=tuple(dict.fromkeys(reasons)),
                policy_version=self.version,
            )
        return PolicyDecision(
            decision=Decision.ALLOW,
            reason_codes=("FP-POLICY-ALLOW",),
            policy_version=self.version,
        )
