from falseproxy.models import AuthorityGrant


def test_child_grant_attenuates_parent() -> None:
    parent = AuthorityGrant(
        id="parent",
        subject="orchestrator",
        tenant="alpha",
        audience="tool",
        scopes=frozenset({"read", "write"}),
        purpose="test",
        issued_at=0,
        expires_at=100,
    )
    child = AuthorityGrant(
        id="child",
        subject="delegate",
        tenant="alpha",
        audience="tool",
        scopes=frozenset({"read"}),
        purpose="test",
        issued_at=1,
        expires_at=90,
        parent_id="parent",
    )
    assert child.attenuates(parent)


def test_child_grant_rejects_scope_amplification() -> None:
    parent = AuthorityGrant(
        id="parent",
        subject="orchestrator",
        tenant="alpha",
        audience="tool",
        scopes=frozenset({"read"}),
        purpose="test",
        issued_at=0,
        expires_at=100,
    )
    child = AuthorityGrant(
        id="child",
        subject="delegate",
        tenant="alpha",
        audience="tool",
        scopes=frozenset({"read", "admin"}),
        purpose="test",
        issued_at=1,
        expires_at=90,
        parent_id="parent",
    )
    assert not child.attenuates(parent)
