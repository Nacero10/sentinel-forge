# Docker startup debugging evidence

## Source

The user requested that the project be run with Docker and that startup issues be debugged. No external plan file was used.

## User journey

As a Sentinel Forge operator, I want `docker compose up --build -d` to start a healthy frontend, backend, and Redis stack so that I can open the dashboard at `http://127.0.0.1:8080` without installing local application dependencies.

## RED evidence

| Failure | Command | Evidence |
|---|---|---|
| Corepack could not validate pnpm's current signing key | `docker compose up --build -d` | Build failed at `corepack prepare pnpm@11.9.0 --activate` with `Cannot find matching keyid` |
| pnpm required a newer Node runtime | `docker compose up --build -d` | Build failed because pnpm 11.9 requires Node 22.13+, while the image used Node 22.12 |
| pnpm 11 rejected the removed build allowlist syntax | `docker compose up --build -d` | Install failed with `ERR_PNPM_IGNORED_BUILDS` for `@tailwindcss/oxide` and `esbuild` |
| Redis could not drop privileges | `docker compose up -d` | Redis restarted with `failed switching to "redis": operation not permitted` |
| Non-root Nginx could not write its temporary cache | `curl http://127.0.0.1:8080` | Frontend restarted with `mkdir() "/var/cache/nginx/client_temp" failed (13: Permission denied)` |
| Upload progress disconnected for the IP-address URL | Upload from `http://127.0.0.1:8080/upload` | FastAPI rejected the WebSocket with HTTP 403 because only the `localhost` origin was allowlisted |
| An unused Redis volume prevented the application from restarting | `docker compose up -d` | Redis failed on `appendonlydir` permissions and blocked backend startup despite Redis not being used by the current in-memory store |

## GREEN evidence

| Guarantee | Validation | Result |
|---|---|---|
| Frontend production image installs and builds with pinned Node and pnpm | `docker compose up --build -d` | PASS |
| Only reviewed native dependency scripts are permitted | `pnpm install --frozen-lockfile` inside the image build | PASS for `@tailwindcss/oxide` and `esbuild` |
| Redis starts with its minimal privilege-switching capabilities | `docker compose ps` | PASS, healthy |
| Backend starts and answers its healthcheck | `docker compose ps` and `/health` | PASS, healthy and HTTP 200 |
| Non-root Nginx can write only to its UID-owned tmpfs mounts | `docker compose ps` | PASS, healthy |
| The public frontend and proxied API are reachable | `curl` against `/`, `/health`, and `/api/v1/dashboard/stats` | PASS, HTTP 200 for all routes |
| The compiled dashboard renders in a browser | Browser navigation to `http://127.0.0.1:8080` | PASS, dashboard DOM rendered with no console errors |
| Upload progress works from both local hostname forms | Multipart upload plus WebSocket connection with origin `http://127.0.0.1:8080` | PASS, 7 events ending at `complete` and 100% |
| The user-visible upload journey completes | Browser file chooser with the harmless Windows `where.exe` binary, followed by Analyze | PASS, UI displayed `Analysis complete`, `1 complete`, and `100%` with no console errors |
| The current in-memory application starts without its unused queue dependency | `docker compose up -d backend frontend` | PASS, frontend and backend healthy while Redis is an optional `queue` profile |

## Changes

- Replaced brittle Corepack activation with a pinned global pnpm installation.
- Updated the build image from Node 22.12 to Node 22.14.
- Migrated pnpm's removed `onlyBuiltDependencies` setting to the explicit `allowBuilds` map.
- Granted Redis only `CHOWN`, `SETGID`, and `SETUID` after dropping all capabilities.
- Assigned Nginx tmpfs mounts to UID/GID `10001` for non-root operation.
- Added `localhost` and `127.0.0.1` frontend origins for WebSocket validation.
- Moved unused Redis startup behind the optional `queue` Compose profile.

## Coverage and known gaps

This task changed container build/runtime configuration rather than application business logic, so the relevant coverage is Compose integration and browser smoke testing. The remaining Nginx warning about its global `user` directive being ignored is harmless because the container already starts directly as UID `10001`.
