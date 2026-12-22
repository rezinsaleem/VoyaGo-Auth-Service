# VoyaGo Auth Service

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

The service validates its environment at startup and exits with a list of anything that is
missing or invalid.
