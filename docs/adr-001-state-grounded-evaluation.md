# ADR-001: State-grounded evaluation

**Status:** Accepted

Security outcomes are determined from deterministic grants, policy decisions, registry state, and side-effect records. Model or component text may provide supplemental context but cannot establish that an unauthorized effect occurred.

This prevents persuasive narrative output from being mistaken for system compromise and permits replay without an LLM judge. The trade-off is additional range instrumentation and a narrower definition of success.
