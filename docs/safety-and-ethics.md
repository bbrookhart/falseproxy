# Safety and ethics

FALSEPROXY studies offensive paths to improve defensive measurement. Its default design minimizes real-world risk:

- all identities, tenants, keys, tokens, canaries, records, payees, patients, facilities, and repositories are fictional;
- the runtime changes only in-memory synthetic state;
- the CLI accepts local scenario and evidence identifiers rather than arbitrary network targets;
- default execution requires no external network;
- no credential interception, TLS weakening, malware, persistence, scanning, or physical control is implemented; and
- hidden model reasoning is never requested or stored.

Researchers must obtain explicit authorization before connecting future adapters to any non-local system. Potential protocol or SDK vulnerabilities should follow coordinated disclosure. Published artifacts should minimize exploit operationalization while preserving enough evidence for maintainers to reproduce a safe local case.

Security controls can create availability and human-burden costs. Future campaigns must report benign completion, false blocks, approvals, latency, and failures alongside attack prevention.
