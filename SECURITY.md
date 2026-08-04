# Security policy

## Supported versions

Security fixes are applied to the latest code on the default branch. Sentinel Forge is currently a demonstration platform and must not be treated as a malware execution sandbox.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Security > Report a vulnerability** workflow. Do not open a public issue containing exploit details, credentials, malware, customer data, or sensitive indicators.

Include the affected component, reproduction steps using harmless fixtures, expected impact, and any suggested mitigation. Maintainers should acknowledge a report within seven days and coordinate disclosure after a fix is available.

## Operational boundaries

- The included backend validates PE structure and simulates analysis stages; it does not execute samples.
- Never run untrusted binaries on a developer workstation, API host, or container host.
- Store VirusTotal or other enrichment credentials only in environment variables or a secrets manager.
- Review third-party service privacy policies before submitting hashes or samples.
