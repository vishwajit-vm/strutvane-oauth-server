# strutvane-oauth-server

**`@strutvane/oauth-server`** lets a Strutvane app act as an **OAuth 2.1 authorization server** for other services. It plays the role Laravel Passport plays for Laravel. The design is in [RFC-0031](https://github.com/vishwajit-vm/strutvane/blob/rfc/oauth-server/docs/rfcs/0031-oauth-server.md).

> **Status: 0.1 in development, not published yet.** This release covers machine-to-machine access. Signing in users with authorization code + PKCE, consent screens, refresh tokens and OpenID Connect ID tokens come in the next milestone.

| | |
|---|---|
| Package | `@strutvane/oauth-server` |
| Needs | `@strutvane/framework` ^0.5 |
| Part of | [Strutvane](https://github.com/vishwajit-vm/strutvane), a TypeScript framework for B2B apps in the spirit of Laravel |
| License | MIT |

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

## Install

```bash
npm install @strutvane/oauth-server
node strut install:oauth-server
node strut migrate
node strut oauth:keys:rotate        # makes the first signing key
```

The installer prints one line to add yourself: the three protocol paths go into `csrf.except` in `config/session.ts`. These endpoints authenticate clients and never read cookies.

Then declare your API's scopes in `config/oauth-server.ts`:

```ts
scopes: {
  'invoices:read': { permissions: ['invoice.viewAny', 'invoice.view'], description: 'Read your invoices' },
},
```

and create a client:

```bash
node strut oauth:client:create "Billing sync" --scope invoices:read --role billing
```

The secret is shown **once**, and only to an interactive terminal. In CI or a script, use `--secret-file <path>`. The file is created new with mode 0600, and a path git would commit is refused.

## Checking tokens in your API

In this release the framework doesn't yet enforce scopes on actors, so OAuth tokens aren't turned into request actors automatically. Check them yourself:

```ts
import { OAuthServerToken } from '@strutvane/oauth-server'

const jwt = ctx.request.headers.get('authorization')?.replace(/^Bearer /, '') ?? ''
const token = await app.make(OAuthServerToken).verifyAccessToken(jwt)
if (token === null || !token.scopes.includes('invoices:read')) return ctx.json({ error: 'forbidden' }, 403)
```

`verifyAccessToken` checks the signature, issuer, audience and expiry, and it also checks that the grant and the client haven't been revoked and that the token isn't on the revocation list. On this server a revoked token stops working within 30 seconds. Services that verify tokens offline against the JWKS can't see revocations; they should use introspection or accept the 10-minute lifetime.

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
