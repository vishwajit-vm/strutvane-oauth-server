---
"@strutvane/oauth-server": patch
---

`node strut oauth:*` works (acceptance A-14): `oauth:keys:rotate`, `oauth:client:create` and the other commands answered "Unknown command" because package.json had no `strutvane.commands` entry. Each command now boots the app and runs the one the provider registered, so the installer's next steps can issue the first signing key and client.
