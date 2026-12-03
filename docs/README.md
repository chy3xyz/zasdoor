# Zasdoor documentation

Start with the [project README](../README.md). These documents go deeper on individual areas:

| Document | Contents |
| --- | --- |
| [iam.md](iam.md) | Organizations, projects, applications, roles, sessions, the authorization endpoint |
| [oauth.md](oauth.md) | OAuth2 / OIDC: grants, PKCE, EdDSA signing, public JWKS, consent, discovery, introspection, revocation |
| [mfa.md](mfa.md) | TOTP enrollment and verification, recovery codes, per-tenant MFA policy, federated (social) login |
| [webauthn.md](webauthn.md) | WebAuthn / passkey registration and login (ES256), configuration and limitations |
| [auth.md](auth.md) | Password policy and per-account login lockout |
| [web3.md](web3.md) | Sign-In With Ethereum: EIP-4361 messages, nonces, wallet binding |
| [agent.md](agent.md) | Machine identities: capabilities, scopes, and the per-period budget ledger |
| [orgstruct.md](orgstruct.md) | Instance, groups and domain verification (P1 domain layer) |
| [authz.md](authz.md) | Authorization kernel: policies, conditions, decision audit, role fallback, deny-by-default |
| [saml.md](saml.md) | SAML 2.0 SP design: endpoints, assertion validation, XML/c14n plan, phased delivery |
| [eventstore.md](eventstore.md) | Append-only domain events |
| [development-guide.md](development-guide.md) | How to add a business module (zent / zmodu conventions, transactions, security, testing) |
| [backup.md](backup.md) | Backup and restore playbook |
| [streaming.md](streaming.md) | Streaming chat contract (SSE) for the AI assistant |
| [sdk.md](sdk.md) | Consume the HTTP API: bearer auth, `{code,msg,data}` envelope, pagination, error codes, TypeScript/Python/Zig clients, and SDK regeneration from the spec (openapi-generator / orval) |
| [api-examples.md](api-examples.md) | 13 end-to-end curl flows: register/login, MFA step-up, OAuth code+PKCE, client credentials, device flow, token exchange/refresh, passkeys, IAM, authz policies, orgstruct, agents, audit logs, health/metrics |
| [scim.md](scim.md) | SCIM 2.0 user provisioning (bearer tokens, User CRUD, limitations) |
| [benchmark.md](benchmark.md) | Local HTTP performance baseline (wrk) and reproduction script |
| [openapi.yaml](openapi.yaml) | OpenAPI 3.1 specification of the complete HTTP API (admin `/api/v1` endpoints + root-level OAuth2/OIDC, health and metrics) |

See also [SECURITY.md](../SECURITY.md) for the vulnerability-reporting process and a deployment hardening checklist.