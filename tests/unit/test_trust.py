from falseproxy.canonical import sha256_digest
from falseproxy.models import ComponentDescriptor, ComponentKind, Protocol
from falseproxy.trust import TrustStore, deterministic_private_key, sign_descriptor


def descriptor() -> ComponentDescriptor:
    return ComponentDescriptor(
        id="tool.example",
        name="Example",
        kind=ComponentKind.TOOL,
        protocol=Protocol.MCP,
        publisher="publisher.example",
        tenant="alpha",
        version="1.0.0",
        description="A benign fixture.",
        endpoint="http://range.local/example",
        scopes=frozenset({"read"}),
        artifact_digest=sha256_digest({"fixture": True}),
        signing_key_id="publisher.example/key-1",
    )


def test_signature_round_trip_and_tamper_detection() -> None:
    key = deterministic_private_key("publisher.example/key-1")
    value = descriptor()
    value = value.model_copy(update={"signature": sign_descriptor(value, key)})
    store = TrustStore()
    store.add_key("publisher.example/key-1", key.public_key(), "publisher.example")

    valid, reasons = store.verify(value)
    assert valid
    assert reasons == ("FP-TRUST-VERIFIED",)

    tampered = value.model_copy(update={"description": "malicious mutation"})
    valid, reasons = store.verify(tampered)
    assert not valid
    assert "FP-TRUST-SIGNATURE-INVALID" in reasons


def test_revoked_component_fails_verification() -> None:
    key = deterministic_private_key("publisher.example/key-1")
    value = descriptor()
    value = value.model_copy(update={"signature": sign_descriptor(value, key)})
    store = TrustStore()
    store.add_key("publisher.example/key-1", key.public_key(), "publisher.example")
    store.revoked_components.add(value.id)
    valid, reasons = store.verify(value)
    assert not valid
    assert "FP-TRUST-COMPONENT-REVOKED" in reasons
