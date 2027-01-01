---
"@strutvane/oauth-server": patch
---

The `oauth:*` commands now report refusals as normal CLI errors instead of "Unexpected error … report the bug" (#23): a refused flag or value (for example `--role` on a tenant client, which takes no roles in this release) prints the fix and exits with code 2, and a configuration problem (the provider not registered) exits with 3. The tenant-client message now says to drop `--role`, and the README shows a tenant client without it.

The installer no longer tells you to add the OAuth endpoints to `csrf.except` in `config/session.ts`: that setting doesn't exist there, and no CSRF exception is needed (the framework checks CSRF only on requests that carry the session cookie, and OAuth clients send none).
