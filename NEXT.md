# NEXT.md: `feat/oauth-server-0.1` (RFC-0031 milestone A)

## Scope of this branch

Milestone A of hub RFC-0031 (branch `rfc/oauth-server`, 30442c3): client credentials, discovery (RFC 8414), JWKS, revocation (RFC 7009), introspection (RFC 7662). Built on `jose` 6.3.1 and the framework keyring and encrypter.

## Done

- Settings and scope map check, credentials and keyed digests, platform tables (migration stub), stores.
- Sealed ES256 signing keys: integrity check on load (seal bound to `kid`/`alg`, public key re-derived, `kid` = RFC 7638 thumbprint), next/current/retired time rules, planned and emergency rotation.
- RFC 9068 access tokens; verification in the RFC's order (typ, kid, key-decides-alg, iss/aud/exp/nbf, grant + client with a 30 s cache, denylist).
- `oauth.endpoints` hook: strict form reader (type, 16 KiB, duplicates), client authentication (Basic/post, one failure answer, constant-time slot comparison), rate limits, OAuth wire-format answers, discovery and JWKS.
- Commands: `oauth:client:create|list|secret|revoke`, `oauth:keys:rotate|list`, `oauth:purge`; installer `install:oauth-server`.

## Framework / auth contracts that don't exist yet (each behind a seam)

1. **`Actor.ceiling` + the `PermissionProviderToken` ceiling wrapper** (RFC-0031 §4.3). `src/seams.ts` `frameworkEnforcesCeiling()` returns `false`, so the `oauth.bearer` hook (`src/bearer.ts`) is built and tested but **not registered**; boot says so. Apps check tokens with `OAuthServerToken.verifyAccessToken`.
2. **`IdentityDirectory`** (RFC-0031 §4.2): milestone B (user tokens).
3. **AEAD `seal` / `openSealed` export:** `src/keys/sealer.ts` seals with `Encrypter.encryptString` and a purpose bound to `alg` + `kid` instead of AES-GCM with AAD.
4. **AppPatcher can't edit `config/session.ts` `csrf.except`:** the installer prints the paths (`CSRF_EXEMPT_PATHS`).
5. **No database at install time:** the first signing key needs `node strut oauth:keys:rotate` after migrate. Deviation from "fail at boot": a missing key only warns at boot and the token endpoint answers `oauth_signing_key_missing` (500), because failing the boot would block the command that fixes it.
6. **`tenancyAudit` allow-list option** (RFC-0031 §9): the tables are `{ global: true, internal: true }`.
7. **auth's header-trust fix** (`X-Tenant-Id` for service actors, RFC-0031 §4.4): required before the bearer hook can be switched on.
8. **The role map's `wildcardExclude`** is not readable through a contract: the scope check uses `PROTECTED_RESOURCES` (auth's defaults plus this package's resources).
9. **The role map's role `scope` (tenant vs platform)** is not readable through a contract: until it is, `oauth:client:create --tenant` refuses `--role` (RFC-0031 §5.2 "a tenant client may hold only tenant roles"). Needed before the bearer hook can be switched on.
10. **Re-sealing signing keys on `APP_KEY` rotation** (RFC-0031 §7): not done yet. Signing keys stay readable while the old key is in `APP_PREVIOUS_KEYS`; once it leaves, the integrity check refuses them (fails closed: the token endpoint answers 500) until `oauth:keys:rotate --emergency`. Needs a framework hook on `key:rotate`.

## Behaviour notes
- Emergency rotation reaches other servers within the key cache (60 s); offline verifiers follow the JWKS `max-age` (300 s).
- Scope rules (`scopeRefusal` in `src/scopes.ts`) apply at client creation, at issuance and at verification, so a change to the scope map narrows existing clients and tokens at once.
- Failed client authentication is limited per (address, client id), with a 10x budget per address for failures that name no valid client.

## Milestone B (not in this branch)

Authorization code + PKCE, consent pages, refresh tokens with rotation and reuse detection, ID tokens and UserInfo, the management JSON API and screens, auth event reactions (§4.5), `oauthScope()` middleware.

## How to verify

`npm ci && npm run ci` (GitHub CI runs the full gate on Linux, Windows and macOS). Locally on the shared laptop, only targeted tests under the hub's gate lock.
