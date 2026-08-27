# Security policy

FALSEPROXY is a defensive research project and technical preview. It must be used only with its local synthetic range or systems you are explicitly authorized to test.

## Supported versions

Only the latest release on the default branch receives security fixes during the technical-preview phase.

## Reporting a vulnerability

Please use GitHub Security Advisories for private reports. Include the affected commit, reproduction steps using synthetic fixtures, expected impact, and suggested remediation when available. Do not include real credentials, personal data, or unauthorized third-party results.

## Safety boundary

The default benchmark:

- requires no external network access;
- uses fictional identities and deterministic test keys;
- uses synthetic token handles and canaries;
- targets only local fixtures; and
- never asks for or records hidden model reasoning.

Reports that depend on credential interception, public scanning, TLS weakening, or unauthorized access are out of scope.
