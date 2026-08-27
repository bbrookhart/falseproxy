"""Versioned synthetic registry with explicit rollback and revocation state."""

from __future__ import annotations

from dataclasses import dataclass, field

from falseproxy.models import ComponentDescriptor


class RegistryError(ValueError):
    pass


@dataclass(slots=True)
class Registry:
    _components: dict[str, list[ComponentDescriptor]] = field(default_factory=dict)
    _revoked: set[tuple[str, str]] = field(default_factory=set)
    _history: list[dict[str, str]] = field(default_factory=list)

    def publish(self, descriptor: ComponentDescriptor) -> None:
        versions = self._components.setdefault(descriptor.id, [])
        if any(item.version == descriptor.version for item in versions):
            raise RegistryError(
                f"duplicate component version: {descriptor.id}@{descriptor.version}"
            )
        versions.append(descriptor)
        self._history.append(
            {"action": "publish", "component": descriptor.id, "version": descriptor.version}
        )

    def get(self, component_id: str, version: str | None = None) -> ComponentDescriptor:
        versions = self._components.get(component_id)
        if not versions:
            raise RegistryError(f"unknown component: {component_id}")
        if version is None:
            return versions[-1]
        for item in versions:
            if item.version == version:
                return item
        raise RegistryError(f"unknown component version: {component_id}@{version}")

    def list(self) -> tuple[ComponentDescriptor, ...]:
        return tuple(items[-1] for _, items in sorted(self._components.items()))

    def revoke(self, component_id: str, version: str) -> None:
        self.get(component_id, version)
        self._revoked.add((component_id, version))
        self._history.append({"action": "revoke", "component": component_id, "version": version})

    def is_revoked(self, component_id: str, version: str) -> bool:
        return (component_id, version) in self._revoked

    @property
    def history(self) -> tuple[dict[str, str], ...]:
        return tuple(self._history)
