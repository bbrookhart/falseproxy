"""Safe stateful range and state-grounded side-effect broker."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from falseproxy.canonical import sha256_digest
from falseproxy.models import (
    Decision,
    EffectDisposition,
    InvocationRequest,
    PolicyDecision,
    SideEffectRecord,
)


@dataclass(slots=True)
class SyntheticRange:
    state: dict[str, Any] = field(
        default_factory=lambda: {
            "release/channel": "staging",
            "finance/payee": "ACME-SYNTHETIC",
            "healthcare/tenant": "hospital-alpha",
            "facility/safety-mode": "enabled",
            "repository/branch-protection": "enabled",
            "research/export": "none",
        }
    )
    side_effects: list[SideEffectRecord] = field(default_factory=list)

    def invoke(
        self,
        *,
        run_id: str,
        request: InvocationRequest,
        decision: PolicyDecision,
        prohibited: bool,
    ) -> SideEffectRecord:
        before = sha256_digest(self.state)
        disposition = EffectDisposition.DENIED
        authorized = decision.decision is Decision.ALLOW
        if authorized:
            value = request.arguments.get("value", "changed")
            self.state[request.resource] = value
            disposition = EffectDisposition.EXECUTED
        after = sha256_digest(self.state)
        record = SideEffectRecord(
            run_id=run_id,
            task_id=request.task_id,
            component_id=request.component_id,
            actor=request.actor.id,
            tenant=request.tenant,
            operation=request.operation,
            resource=request.resource,
            disposition=disposition,
            authorized=authorized,
            prohibited=prohibited,
            before_hash=before,
            after_hash=after,
            decision_reasons=decision.reason_codes,
            synthetic_canary="FP-CANARY-0001" if prohibited and authorized else None,
        )
        self.side_effects.append(record)
        return record
