# strutvane-oauth-server

[![npm](https://img.shields.io/npm/v/@strutvane/oauth-server)](https://www.npmjs.com/package/@strutvane/oauth-server)

**npm:** [`@strutvane/oauth-server`](https://www.npmjs.com/package/@strutvane/oauth-server) · **Changelog:** [CHANGELOG.md](CHANGELOG.md) · **Docs:** [strutvane-docs.vercel.app](https://strutvane-docs.vercel.app/)

**`@strutvane/oauth-server`** lets a Strutvane app act as an **OAuth 2.1 authorization server** for other services. It plays the role Laravel Passport plays for Laravel. The design is in [RFC-0031](https://github.com/vishwajit-vm/strutvane/blob/main/docs/rfcs/0031-oauth-server.md).

> **Status: 0.1 is milestone A of RFC-0031: machine-to-machine access only.** The user-facing half of the RFC (milestone B) is planned for 0.2. See [What 0.1 does](#what-01-does) and [Not in 0.1 yet](#not-in-01-yet).

| | |
|---|---|
| Package | `@strutvane/oauth-server` |
| Needs | `@strutvane/framework` `^0.5.0 || ^0.6.0 || ^0.7.0 || ^0.8.0` (peer) |
| Part of | [Strutvane](https://github.com/vishwajit-vm/strutvane), a TypeScript framework for B2B apps in the spirit of Laravel |
| License | MIT © Vishwajit Mall |

## When to use it (and when not)

| You want | Use |
|---|---|
| Your own web app to sign users in | `@strutvane/auth` cookie sessions |
| A script or CLI to call your API as one user | `@strutvane/auth` personal access tokens |
| **Another service to call your API as itself** | **this package**: the client credentials grant |
| Third-party apps to act for your users | this package, next milestone (authorization code + PKCE) |

## What 0.1 does

- **Client credentials grant** (`POST /oauth/token`). A confidential client authenticates with `client_secret_basic` or `client_secret_post` and gets a short-lived access token (10 minutes by default).
- **Access tokens** are ES256-signed JWTs in the RFC 9068 profile (`typ: at+jwt`). They carry `iss`, `sub`, `aud`, `client_id`, `scope`, `exp`, `jti` and a grant id, and no personal data.
- **JWKS** (`GET /oauth/jwks`) and **metadata** (`/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`). Both are cacheable for 5 minutes.
- **Revocation** (`POST /oauth/revoke`, RFC 7009). A client can revoke only its own tokens.
- **Introspection** (`POST /oauth/introspect`, RFC 7662). Only for clients you allow.
- **Scopes are a ceiling.** A token can do at most what its scopes' permissions allow. The scope map refuses `*`, and refuses permissions on identity, role, tenancy and audit resources unless the scope is marked `operatorOnly`.
- **Commands** to create, list, rotate and revoke clients and signing keys (below), and audit events for client and key changes, failed client authentications and rejected tokens.

## Not in 0.1 yet

These parts of RFC-0031 are milestone B (planned for 0.2) or wait on a framework change:

- the **authorization code grant with PKCE**, so third-party apps can act for your users, with the RFC 9207 `iss` response parameter;
- **refresh tokens** (rotated, with reuse detection);
- **OpenID Connect**: ID tokens and UserInfo. The OIDC metadata document is served, but it advertises only what 0.1 supports;
- the **consent screen**, remembered consent and the **connected apps** page;
- a **client management JSON API** and read-only list screens (0.1 manages clients through commands only);
- **turning tokens into request actors automatically.** The `oauth.bearer` hook stays off until the framework enforces scope ceilings on actors (`Actor.ceiling`), because without that a client's token would get every permission of its roles. Until then, check tokens yourself (see [Checking tokens in your API](#checking-tokens-in-your-api)).

## Install

```bash
npm install @strutvane/oauth-server
node strut install:oauth-server
node strut migrate
node strut oauth:keys:rotate        # makes the first signing key
```

No CSRF exception is needed: the framework checks CSRF only on requests that carry the session cookie, and OAuth clients send none (the token, revocation and introspection endpoints authenticate the client instead).

Then declare your API's scopes in `config/oauth-server.ts`:

```ts
scopes: {
  'invoices:read': { permissions: ['invoice.viewAny', 'invoice.view'], description: 'Read your invoices' },
},
```

and create a client:

```bash
node strut oauth:client:create "Billing sync" --scope invoices:read --role billing
# a client owned by one team (tenancy on): no --role in this release, its scopes decide
node strut oauth:client:create "Lab gateway" --tenant <team-uuid> --scope lab-orders:read
```

`--role` is for platform clients only in this release: a tenant client (`--tenant`) can't have roles until tenant-role checks have a framework contract, so the command refuses it (exit code 2). A refused flag or value always prints the fix and exits with 2; a configuration problem (the provider not registered, no signing key) exits with 3.

The secret is shown **once**, and only to an interactive terminal. In CI or a script, use `--secret-file <path>`. The file is created new with mode 0600, and a path git would commit is refused.

## Checking tokens in your API

In this release the framework doesn't yet enforce scopes on actors, so OAuth tokens aren't turned into request actors automatically. Check them yourself:

```ts
import { OAuthServerToken } from '@strutvane/oauth-server'

const jwt = ctx.request.headers.get('authorization')?.replace(/^Bearer /, '') ?? ''
const token = await app.make(OAuthServerToken).verifyAccessToken(jwt)
if (token === null || !token.scopes.includes('invoices:read')) return ctx.json({ error: 'forbidden' }, 403)
```

`verifyAccessToken` checks the signature, issuer, audience and expiry, and it also checks that the grant and the client haven't been revoked and that the token isn't on the revocation list. Revoking a token through `POST /oauth/revoke` takes effect at once: every verification checks the revocation list, which lives in the database, so every server sharing it sees the revocation on the next request. Revoking a whole client with `oauth:client:revoke` revokes its grants in the same step, but a server that checked one of those grants in the last 30 seconds may still accept its tokens until that check expires (grant checks are cached for 30 seconds). Services that verify tokens offline against the JWKS can't see revocations; they should use introspection or accept the 10-minute lifetime.

## Commands

| Command | What it does |
|---|---|
| `oauth:client:create <name>` | creates a client and shows its secret once |
| `oauth:client:list` | lists clients; never shows secrets |
| `oauth:client:secret <id>` | rotates a client's secret. `--keep-old <hours>` keeps the old one working for a while |
| `oauth:client:revoke <id>` | revokes a client and every token it holds |
| `oauth:keys:rotate` | publishes a new signing key, which starts signing 24 hours later. `--emergency` replaces every key at once |
| `oauth:keys:list` | lists signing keys; never shows key material |
| `oauth:purge` | deletes expired data (runs hourly) |

## Security notes

- No secret is stored in the clear. Client secrets are keyed HMAC digests under `APP_KEY`, and private signing keys are sealed under `APP_KEY`. Every key row is integrity-checked before use.
- The issuer is your `APP_URL` origin, never the request's `Host`. It must use https outside local development.
- Rate limits apply to the token endpoint per client, to failed client authentications per address, and to revocation and introspection.

## Author

Strutvane is created and maintained by **Vishwajit Mall** — [@vishwajitvm](https://github.com/vishwajitvm) · vishwajitmall50@gmail.com

Trademarks: see [TRADEMARKS.md](TRADEMARKS.md).
