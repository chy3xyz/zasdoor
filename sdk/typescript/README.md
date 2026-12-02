# @zasdoor/sdk

Tiny, generated-style TypeScript SDK for the [Zasdoor HTTP API](../../docs/openapi.yaml). It uses only `fetch` — no axios, no runtime dependencies.

## Install

```bash
npm install @zasdoor/sdk
```

Or build locally:

```bash
cd sdk/typescript
npm install
npm run build      # emits dist/ with .d.ts declarations
npm run typecheck  # tsc --noEmit
```

Requires Node.js 18+ (or any runtime with Web Fetch).

## Quick start

```ts
import { ZasdoorSDK, ZasdoorError } from '@zasdoor/sdk';

const sdk = new ZasdoorSDK({
  baseUrl: 'http://127.0.0.1:8000', // default
});

// Public login; the returned JWT is stored on the client automatically.
const { token, user } = await sdk.auth.login({ email: 'admin@example.com', password: 'secret' });
console.log(user.name, token);

// Authenticated calls now carry Authorization: Bearer <token>.
const me = await sdk.auth.me();
const orgs = await sdk.iam.listOrganizations({ page: 1, pageSize: 20 });
const info = await sdk.system.info();

try {
  await sdk.system.dashboard(); // admin-only
} catch (error) {
  if (error instanceof ZasdoorError) {
    console.error(error.status, error.code, error.message); // 403, 403, "Forbidden"
  }
}
```

### Use an existing token

```ts
const sdk = new ZasdoorSDK({ baseUrl: 'https://zasdoor.example.com', token: process.env.ZASDOOR_TOKEN });
sdk.setToken('another-jwt');
```

### Custom fetch (e.g. Node < 18 or test mocks)

```ts
import { ZasdoorClient } from '@zasdoor/sdk';

const client = new ZasdoorClient({
  fetch: myFetch,
  baseUrl: 'https://zasdoor.example.com',
  headers: { 'X-Trace-Id': 'abc' },
  timeoutMs: 5000,
});
```

## API surface

| Group | Accessor | Endpoints (abridged) |
| --- | --- | --- |
| Auth | `sdk.auth` | `register`, `login`, `logout`, `me`, `forgotPassword`, `resetPassword`, `verifyEmail`, `sendVerification`, `updateProfile`, `changePassword`, `finishMfaLogin`, `exchangeSamlTicket` |
| IAM | `sdk.iam` | Organization / project / application / role list + create + get + delete, `assignRole`, session listing & revocation, `checkAuthorization` |
| OAuth | `sdk.oauth` | `token`, `introspect`, `revoke`, `userInfo`, `discovery`, `jwks` (raw OAuth JSON, no envelope) |
| MFA | `sdk.mfa` | TOTP enroll/verify, login finish, factor verify, recovery codes, tenant policy, IdP flows, WebAuthn credentials |
| Agents | `sdk.agents` | `list`, `create`, `get`, `deactivate`, `issueToken`, `verifyToken`, `invoke` |
| Web3 | `sdk.web3` | `nonce`, `verify`, `bindWallet`, `listWallets`, `resolveDid` |
| System | `sdk.system` | `live`, `liveV1`, `ready`, `info`, `dashboard` |

Every group is also exported as a standalone class that accepts a `ZasdoorClient`:

```ts
import { ZasdoorClient, IamApi } from '@zasdoor/sdk';
const iam = new IamApi(new ZasdoorClient({ token }));
```

## Conventions

- All methods unwrap `{code, msg, data}` and return `data` directly. `code !== 0`, non-2xx HTTP, or a timeout throws `ZasdoorError` (with `status`, `code`, and raw `body`).
- OAuth2/OIDC protocol endpoints (`sdk.oauth`) and health probes return raw JSON and never require a bearer token unless explicitly noted.
- Path parameters are percent-encoded; pagination uses `{page, pageSize}` mapped to the wire `page` / `page_size` query parameters.
- Snake_case field names match the wire format exactly; all models live in `src/types.ts`.

## Regenerating from OpenAPI

This SDK is a hand-maintained, generated-style client derived from [`docs/openapi.yaml`](../../docs/openapi.yaml). When the spec changes, use one of the following to scaffold an updated client and then reconcile it with these hand-written wrappers:

### openapi-generator-cli

```bash
npx @openapitools/openapi-generator-cli generate \
  -i ../../docs/openapi.yaml \
  -g typescript-fetch \
  -o .generated \
  --additional-properties=supportsES6=true,typescriptThreePlus=true,useSingleRequestParameter=false
# Review .generated/ output, then port model/type changes into src/types.ts
# and endpoint changes into src/api/*.ts. Do not overwrite hand-written logic blindly.
```

### Orval

Create an `orval.config.ts`:

```ts
export default {
  zasdoor: {
    input: '../../docs/openapi.yaml',
    output: {
      mode: 'tags-split',
      target: '.generated/api.ts',
      schemas: '.generated/schemas',
      client: 'fetch',
    },
  },
};
```

Then:

```bash
npx orval --config ./orval.config.ts
npm run typecheck
```

After regeneration, diff the generated models against `src/types.ts` and update only the files under `sdk/typescript/src/`; never edit `src/` (the Zig server) or `docs/openapi.yaml` from this SDK workspace.

## License

MIT — same as the Zasdoor project.
