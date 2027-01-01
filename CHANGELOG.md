# @strutvane/oauth-server

## 0.1.4

### Patch Changes

- 7b45665: Accepts @strutvane/framework 0.8: the peer range and `strutvane.compat` add `^0.8.0` (now `^0.5.0 || ^0.6.0 || ^0.7.0 || ^0.8.0`), so the package installs next to framework 0.8.0 and the 0.8 CLI loads it. The lower bound is unchanged.

## 0.1.3

### Patch Changes

- 841d77f: Accepts @strutvane/framework 0.7: the peer range and `strutvane.compat` become `^0.5.0 || ^0.6.0 || ^0.7.0`, so the package installs next to framework 0.7.0 and the 0.7 CLI loads it. The lower bound is unchanged.
- c5f616c: The `oauth:*` commands now report refusals as normal CLI errors instead of "Unexpected error … report the bug" (#23): a refused flag or value (for example `--role` on a tenant client, which takes no roles in this release) prints the fix and exits with code 2, and a configuration problem (the provider not registered) exits with 3. The tenant-client message now says to drop `--role`, and the README shows a tenant client without it.
  
  The installer no longer tells you to add the OAuth endpoints to `csrf.except` in `config/session.ts`: that setting doesn't exist there, and no CSRF exception is needed (the framework checks CSRF only on requests that carry the session cookie, and OAuth clients send none).

## 0.1.2

### Patch Changes

- 84179ee: Accepts `@strutvane/framework` 0.6. The peer range and `strutvane.compat` are now `^0.5.0 || ^0.6.0`, so the package installs next to framework 0.6 and the 0.6 CLI loads it (the CLI refuses a package whose compat range does not accept its version). No code change: framework 0.5 keeps working as before.

## 0.1.1

### Patch Changes

- 987cbd6: `node strut oauth:*` works (acceptance A-14): `oauth:keys:rotate`, `oauth:client:create` and the other commands answered "Unknown command" because package.json had no `strutvane.commands` entry. Each command now boots the app and runs the one the provider registered, so the installer's next steps can issue the first signing key and client.
- 98c7e76: README corrections. Revoking a token through `POST /oauth/revoke` takes effect at once (every verification checks the revocation list); only revoking a whole client can take up to 30 seconds to reach a server that checked its grant recently. The README now states that 0.1 is milestone A of RFC-0031 and lists what is not in it yet (authorization code + PKCE, refresh tokens, OpenID Connect ID tokens and UserInfo, consent and connected apps, a client management API, automatic request actors), and links the accepted RFC on the hub's `main`.
- 987cbd6: The package.json `strutvane` block now gives each `installs.env` setting its default as `example` (`OAUTH_SERVER_ENABLED=true`, `OAUTH_SERVER_ACCESS_TOKEN_TTL=600`, `OAUTH_SERVER_KEY_ROTATION_DAYS=90`), and says that the token lifetime and key rotation period are settings, not credentials (`"secret": false`); the package keeps no credential in `.env` (signing keys are sealed in the database). The one-line `description` fits the catalogue's 60 characters. The installer is unchanged; a new test checks the block against the catalogue rules and against what the installer really writes to `.env` and `.env.example`.

## 0.1.0

### Minor Changes

- 59d5193: First release (RFC-0031 milestone A): an OAuth 2.1 authorization server for Strutvane apps. The client credentials grant issues short-lived ES256 JWT access tokens (RFC 9068), with JWKS, authorization server metadata (RFC 8414), revocation (RFC 7009) and introspection (RFC 7662). Client secrets are stored as keyed digests and signing keys sealed under `APP_KEY`, with planned and emergency key rotation. Commands: `oauth:client:create`, `oauth:client:list`, `oauth:client:secret`, `oauth:client:revoke`, `oauth:keys:rotate`, `oauth:keys:list`, `oauth:purge`. Install with `node strut install:oauth-server`.
