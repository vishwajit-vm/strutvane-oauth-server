---
"@strutvane/oauth-server": patch
---

The package.json `strutvane` block now gives each `installs.env` setting its default as `example` (`OAUTH_SERVER_ENABLED=true`, `OAUTH_SERVER_ACCESS_TOKEN_TTL=600`, `OAUTH_SERVER_KEY_ROTATION_DAYS=90`), and says that the token lifetime and key rotation period are settings, not credentials (`"secret": false`); the package keeps no credential in `.env` (signing keys are sealed in the database). The one-line `description` fits the catalogue's 60 characters. The installer is unchanged; a new test checks the block against the catalogue rules and against what the installer really writes to `.env` and `.env.example`.
