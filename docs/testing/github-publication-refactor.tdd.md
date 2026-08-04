# GitHub publication refactor verification

Date: 2026-08-05

## Red

The API test was changed first to require the health endpoint to disclose its runtime mode. The test failed with `KeyError: 'analysis_mode'`, confirming that deployments could not distinguish the simulator from a connected analysis worker.

## Green

The health endpoint now returns `{"status": "healthy", "analysis_mode": "simulated"}`. Publication metadata and documentation were then added without changing the analysis contracts.

## Verification

- Backend: `9 passed`
- Frontend: `4 passed`
- ESLint: passed
- TypeScript and Vite production build: passed
- Working-tree scan: no client name, personal analyst name, user-specific Windows path, legacy runner reference, or common committed secret pattern found in public source files
