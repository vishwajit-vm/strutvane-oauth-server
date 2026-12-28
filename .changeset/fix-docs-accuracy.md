---
'@strutvane/oauth-server': patch
---

README corrections. Revoking a token through `POST /oauth/revoke` takes effect at once (every verification checks the revocation list); only revoking a whole client can take up to 30 seconds to reach a server that checked its grant recently. The README now states that 0.1 is milestone A of RFC-0031 and lists what is not in it yet (authorization code + PKCE, refresh tokens, OpenID Connect ID tokens and UserInfo, consent and connected apps, a client management API, automatic request actors), and links the accepted RFC on the hub's `main`.
