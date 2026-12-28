# @strutvane/oauth-server

## 0.1.0

### Minor Changes

- 59d5193: First release (RFC-0031 milestone A): an OAuth 2.1 authorization server for Strutvane apps. The client credentials grant issues short-lived ES256 JWT access tokens (RFC 9068), with JWKS, authorization server metadata (RFC 8414), revocation (RFC 7009) and introspection (RFC 7662). Client secrets are stored as keyed digests and signing keys sealed under `APP_KEY`, with planned and emergency key rotation. Commands: `oauth:client:create`, `oauth:client:list`, `oauth:client:secret`, `oauth:client:revoke`, `oauth:keys:rotate`, `oauth:keys:list`, `oauth:purge`. Install with `node strut install:oauth-server`.
