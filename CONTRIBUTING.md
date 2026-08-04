# Contributing to Sentinel Forge

Thank you for helping improve Sentinel Forge. Keep contributions focused on authorized defensive security and safe sample handling.

## Development workflow

1. Fork the repository and create a focused branch.
2. Copy `.env.example` to `.env`; never commit the local file.
3. Add or update tests before changing behavior.
4. Run the backend tests and frontend checks documented in `README.md`.
5. Open a pull request describing the behavior change, security impact, and verification performed.

## Safety rules

- Never commit malware samples, API keys, analysis reports, customer information, internal hostnames, or proprietary tool binaries.
- Keep sample execution out of the API and developer workstation. Real tool execution belongs in an isolated, disposable Windows worker.
- Do not add public cloud submission for samples without explicit opt-in and a privacy warning.
- Preserve upload limits, filename normalization, allowlisted report formats, and server-side authorization controls.

## Code style

- Python changes should follow the existing typed FastAPI patterns.
- React changes should remain type-safe, accessible, and pass ESLint.
- Keep API responses inside the existing `{ "data": ... }` envelope, with structured errors.
- Add tests for successful behavior and failure boundaries.
