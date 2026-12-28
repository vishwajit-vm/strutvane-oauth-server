# CLAUDE.md: Strutvane OAuth server (`@strutvane/oauth-server`)

Project memory for Claude Code in this repository. Keep it short, accurate and current.

## Ecosystem memory (shared by every Strutvane repo)

@.claude/ECOSYSTEM.md

## What this repo is

An OAuth 2.1 authorization server for a Strutvane app (catalogue item 29), the Laravel Passport equivalent. Design: hub RFC-0031 (`docs/rfcs/0031-oauth-server.md`, branch `rfc/oauth-server`). An **add-on**: depends only on `@strutvane/framework` (peer `^0.5.0`, dev 0.5.8) through its public subpaths, never on another add-on (auth included), plus `jose` for JOSE/JWT.

## Status

- 0.1 = RFC-0031 **milestone A** on `feat/oauth-server-0.1` (version `0.0.0` + a minor changeset → `0.1.0`): client credentials, discovery, JWKS, revocation, introspection. Not on npm. See `NEXT.md` (framework gaps, milestone B) and `RELEASE-READINESS.md`.
- `RELEASE_ENABLED` is not set; never set it from an agent.

## Code map

| Path | What |
|---|---|
| `src/settings.ts` | `config/oauth-server.ts` validation; `issuerFrom` (the `APP_URL` origin, https outside local) |
| `src/scopes.ts` | scope map check (no `*`, protected resources only `operatorOnly`), scope parsing, `ceilingOf` |
| `src/credentials.ts`, `src/digest.ts` | client id / secret formats (checksummed), keyed HMAC digests under the app keyring |
| `src/db.ts`, `src/store/*` | direct statements on the platform tables (clients, secrets, grants, denylist) |
| `src/keys/*` | sealed signing keys: sealer seam, key rows and time rules, integrity-checked loading, rotation |
| `src/access-token.ts` | RFC 9068 JWT sign / verify (the key decides the algorithm) |
| `src/token-service.ts` | client credentials, full verification (grant + denylist), revocation, introspection |
| `src/client-auth.ts` | `client_secret_basic` / `client_secret_post`, one answer for every failure |
| `src/client-admin.ts` | create clients, rotate and revoke secrets and clients |
| `src/http/*` | the `oauth.endpoints` hook: strict form reader, OAuth wire-format answers, discovery |
| `src/bearer.ts`, `src/seams.ts` | the `oauth.bearer` hook, off until the framework enforces `Actor.ceiling` |
| `src/limiter.ts`, `src/events.ts` | rate limits on `RateLimitStoreToken`; audit events on the bus + log |
| `src/commands.ts` | `oauth:*` commands (secret shown once; `--secret-file` safety) |
| `src/provider.ts`, `src/installer.ts`, `src/install/stubs.ts` | wiring, `install:oauth-server`, config + migration sources |

## Rules that bite here

- Protocol endpoints answer in the OAuth wire format (RFC 6749 §5.2), the deliberate exception to RFC 9457 recorded in RFC-0031 §10.3. Messages still come from the catalog.
- Never log or return a token, secret, code or key; audit payloads hold identifiers only.
- Tests run against real SQLite and PGlite; no SQL mocks. Agents on this machine run only targeted tests under the hub's gate lock; GitHub CI runs the full gate.
