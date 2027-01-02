# @kamaalio/kamaal-auth-core

Framework-agnostic authentication engine for applications that provide their own auth implementation. It owns the HTTP-neutral auth contract: hook types, request validation, session resolution, JWT verification, credential headers, error mapping, and OpenAPI schemas.

It does not depend on an auth library, a server framework, or a database. Use this package directly when you are building a server adapter or need to run the engine against plain `Request` objects. Hono applications should normally install [`@kamaalio/kamaal-auth-hono`](https://www.npmjs.com/package/@kamaalio/kamaal-auth-hono), which re-exports this package.

## Install

```sh
npm install @kamaalio/kamaal-auth-core jose
```

Node.js 24 or newer is required. Zod is not required — the package ships its own default schemas built with it
internally, but `payloadSchemas`, `errorSchemas`, and `sessionExtras` each take any
[Standard Schema](https://standardschema.dev) library.

## Define your hooks

Your application implements the operations that talk to its auth library and database. Hooks return `authHookSuccess` or `authHookFailure`, so the engine can turn known upstream failures into consistent HTTP responses without owning the underlying auth implementation.

```ts
import { authHookFailure, authHookSuccess, createAuthEngine, defineAuthHooks } from '@kamaalio/kamaal-auth-core';

const hooks = defineAuthHooks({
  async signUp(c, input) {
    const result = await appAuth.signUp(c.request, input);
    return result.ok ? authHookSuccess(result.value) : authHookFailure(result.error);
  },
  async signIn(c, input) {
    const result = await appAuth.signIn(c.request, input);
    return result.ok ? authHookSuccess(result.value) : authHookFailure(result.error);
  },
  async signOut(c) {
    return authHookSuccess({ headers: await appAuth.signOut(c.request) });
  },
  async getSession(c) {
    const session = await appAuth.getSession(c.request);
    return authHookSuccess(session);
  },
  async issueToken(c) {
    const result = await appAuth.issueToken(c.request);
    return result.ok ? authHookSuccess(result.value) : authHookFailure(result.error);
  },
  async jwks(c) {
    return appAuth.jwks(c.request);
  },
});

const engine = createAuthEngine({
  hooks,
  config: {
    basePath: '/api/auth',
    trustedOrigins: ['myapp://'],
    session: { expiresInSeconds: 60 * 60 * 24 * 30, updateAgeSeconds: 60 * 60 * 24 },
    jwt: {
      issuer: 'https://api.example.com',
      audience: 'myapp',
      expiresInSeconds: 60 * 60,
      jwksUrl: new URL('https://api.example.com/api/auth/jwks'),
    },
  },
});
```

An adapter creates an `AuthHookContext` from its incoming request, calls an engine operation such as `engine.signIn(context, input)`, and converts the returned `AuthResponsePayload` into its framework's response. Expected failures are returned as `AuthOutcome`; unexpected exceptions continue to throw.

## Contract

The default email/password operations are sign-up, sign-in, sign-out, session lookup, token issuance, and JWKS. Successful sign-in and sign-up responses include the user and opaque session token, and return credentials in these headers:

| Header                   | Meaning                       |
| ------------------------ | ----------------------------- |
| `set-auth-token`         | Short-lived bearer JWT        |
| `set-auth-token-expiry`  | JWT lifetime in seconds       |
| `set-session-token`      | Opaque session token          |
| `set-session-update-age` | Session update age in seconds |

`resolveSession` first verifies a bearer JWT against the configured JWKS and falls back to `getSession` for an opaque bearer token or cookie-based session.
Remote verification uses `jwt.jwksUrl` by default. For local verification, replace that URL with
`verification: { strategy: 'local' }` inside `jwt` and implement `hooks.verificationKeys(context, kid)`.
Return `{ keys }` with trusted public JWKs, including overlapping keys during rotation. Treat the optional
unverified key ID only as a cache hint. Core calls the hook per JWT and shares no keys between requests.
Local JWTs require expiration and fail with 401 on key or verification errors. Supply
`validateVerifiedSession` for live revocation. Explicit strategies override `config.isTest`, which still
selects local keys in legacy tests.

Use `payloadSchemas` when your sign-in or sign-up hook accepts fields beyond the built-in email/password payloads. `sessionExtras` adds app-owned fields to session and authenticated responses while preserving their schema in generated OpenAPI. The schema output is inferred on the user returned by `resolveSession`, `sessionResponse`, `signIn`, and completed `signUp` calls. Supply the resolver whenever you specify a concrete extras schema.

`resolve(context, { userId, enabledFeatures })` receives a request-local `ReadonlySet<string>` from the successful authentication hook, `getSession`, or live `validateVerifiedSession` result. Return `enabledFeatures` alongside the user and credentials in custom authentication hooks. Omitted assignments and JWTs without live validation yield an empty set. Feature IDs stay private unless your resolver returns them. Existing resolvers that only use `userId` continue to work.

## Exports

The primary exports are `createAuthEngine`, `defineAuthHooks`, `authHookSuccess`, `authHookFailure`, `resolveSession`, credential-header helpers, OpenAPI schema builders, and the auth constants/types. `@kamaalio/kamaal-auth-core/testing` provides an in-memory auth implementation for adapter tests.

## License

MIT
