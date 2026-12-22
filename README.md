# VoyaGo Auth Service

[![CI](https://github.com/rezinsaleem/VoyaGo-Auth-Service/actions/workflows/ci.yml/badge.svg)](https://github.com/rezinsaleem/VoyaGo-Auth-Service/actions/workflows/ci.yml)

Validates access tokens and role requirements for the gateway, and exchanges refresh tokens for new token pairs. Stateless; it has no database.

It is a gRPC service (contract in [`proto/`](proto/)) that the
[API Gateway](https://github.com/rezinsaleem/VoyaGo-ApiGateway) calls. Architecture, the
full stack and the roadmap are documented in
[VoyaGo-Infra](https://github.com/rezinsaleem/VoyaGo-Infra).

## Run locally

Needs: nothing (stateless).

```bash
cp .env.example .env   # see comments in the file
npm install
npm run dev            # gRPC on 0.0.0.0:50002
```

| Script                                  | What it does                                |
| --------------------------------------- | ------------------------------------------- |
| `npm run dev`                           | Watch mode with tsx                         |
| `npm run build` / `npm start`           | Compile to `dist/` / run the compiled build |
| `npm run typecheck` · `lint` · `format` | Type check, ESLint, Prettier                |
| `npm test`                              | Vitest suite (see below)                    |

The service validates its environment at startup and exits with a list of anything that is
missing or invalid.

## Tests

```bash
npm test
```

No database needed. Covers the token contract: access vs refresh type and secret, expiry, missing claims, required role, refresh rotation, admin refresh refused.

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs type check, lint, format check,
tests, build and a Docker image build on every push and pull request.
