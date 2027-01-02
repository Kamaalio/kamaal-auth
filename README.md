# Kamaal Auth

Kamaal Auth provides a framework-independent authentication engine, optional server integrations and a Swift client.
All four npm packages and the Swift package share a release version.

| Package                                                     | When to use it                                                                                |
| ----------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| [`@kamaalio/kamaal-auth-core`](packages/core)               | Resolve sessions, verify JWTs and enforce sign-in policy in any Request-based runtime.        |
| [`@kamaalio/kamaal-auth-better-auth`](packages/better-auth) | Configure Better Auth and get ready-to-use hooks for email, Apple, sessions, tokens and JWKS. |
| [`@kamaalio/kamaal-auth-hono`](packages/hono)               | Mount OpenAPI routes and protect Hono handlers with session middleware.                       |
| [`@kamaalio/kamaal-auth-testing`](packages/testing)         | Run shared Vitest contracts against your adapters and repositories.                           |
| [`KamaalAuth`](#swift-usage)                                | Add credential storage, networking and SwiftUI sign-in screens to a Swift app.                |

## Server usage

Hono re-exports Core. You can use either with the Better Auth adapter or supply your own
[`AuthHooks`](packages/core/src/hooks/types.ts) with `defineAuthHooks`. Core has no dependency on Better Auth or Hono.

### Better Auth with Hono

```sh
pnpm add @kamaalio/kamaal-auth-hono @kamaalio/hono-standard-openapi hono jose
pnpm add @kamaalio/kamaal-auth-better-auth better-auth
```

Supply a Better Auth database adapter and a server-side secret. For example, with Drizzle use
`drizzleAdapter(db, { provider: 'pg', schema })` for PostgreSQL or
`drizzleAdapter(db, { provider: 'sqlite', schema })` for Cloudflare D1.
Your app owns the schema, migrations and database connection.

```ts
import { StandardOpenAPIHono } from '@kamaalio/hono-standard-openapi';
import { createBetterAuthIntegration, type BetterAuthIntegrationOptions } from '@kamaalio/kamaal-auth-better-auth';
import { createAuthModule, type AuthHonoEnv } from '@kamaalio/kamaal-auth-hono';

export function createApp(database: BetterAuthIntegrationOptions['database'], secret: string) {
  const app = new StandardOpenAPIHono<AuthHonoEnv>();
  const issuer = 'https://api.example.com';
  const basePath = '/app-api/auth';
  const day = 86_400;
  const { config, hooks } = createBetterAuthIntegration({
    database,
    secret,
    config: {
      basePath,
      trustedOrigins: ['myapp://'],
      allowedSignInMethods: ['email'],
      session: { expiresInSeconds: 30 * day, updateAgeSeconds: day },
      jwt: {
        issuer,
        audience: 'myapp',
        expiresInSeconds: 900,
        jwksUrl: new URL(basePath + '/jwks', issuer),
      },
    },
  });

  const auth = createAuthModule({ config, hooks });
  app.route(config.basePath, auth.router);
  return app;
}
```

For a Worker or another runtime without Hono, install `@kamaalio/kamaal-auth-core` and `jose`.
Pass the same `{ config, hooks }` to Core's `createAuthEngine`. Use `createAuthPolicy(config)` for standalone
`allowsSignIn` and `allowsSession` checks. Only configure `trustedClientIpHeaders` for headers your ingress overwrites.

### Verify a bearer JWT without a session lookup

For a read-only route that tolerates delayed revocation, use the helper returned by `createAuthModule`.

```ts
app.get('/feed', async c => {
  const claims = await auth.verifyBearerJwt(c);
  return c.json(await getFeed(claims.sub));
});
```

Core callers use `await engine.verifyBearerJwt(context)` and receive an `AuthOutcome<VerifiedBearerJwtClaims>`.
Both paths check the signature, issuer, audience, sign-in policy, subject, session ID and expiry.
They also enforce `sessionExpiresAt` when present. Cookies and opaque credentials are rejected.

**Revoked tokens can remain usable until expiry.** Claims reflect the account when the token was issued.
Use `requireSessionMiddleware` or `engine.resolveSession` with live session validation for immediate
revocation, current permissions or session extras. The helper leaves Hono session and feature state untouched.

For shared data, use `requireJwtMiddleware` and `getVerifiedClaims(c)`. For immediate sign-out
without loading account data, use `requireActiveSessionMiddleware` and `getActiveSession(c)`.
See [choosing middleware per route](packages/hono/README.md#choosing-middleware-per-route).

### JWT verification on Cloudflare Workers

Remote verification is the default. Keep `jwt.jwksUrl` when the issuer exposes a reachable JWKS endpoint.
Existing configurations need no changes. You can also set `verification: { strategy: 'remote' }` explicitly.

For a Worker issuing its own tokens with D1, pass your D1 adapter and secret to the integration above.
Replace its `jwt` block with the following to avoid fetching the Worker's own origin.

```ts
jwt: {
  issuer,
  audience: 'myapp',
  expiresInSeconds: 900,
  verification: { strategy: 'local' },
},
```

Better Auth loads persisted public keys in process and checks the live session on every verified request.
No new migration or custom key hook is needed with the existing JWT plugin tables. Tokens without a signed
`sid` or `exp` require signing in again. Explicit strategies override the legacy `isTest` shortcut.
See the [Better Auth guide](packages/better-auth/README.md) for key rotation and caching.

### Migrating custom Better Auth hooks

1. Add the nullable text field `signInMethod` to the Better Auth session schema and migrate the JWT plugin tables.
2. Replace custom provider initialization, signed cookie handling, token issuance and JWKS queries with
   `createBetterAuthIntegration`. Expose the Kamaal Auth routes and keep the provider handler private.
3. Choose `['email']` (the default), `['apple']` or both. For Apple, set `config.appleAudiences` and pass an
   `appleRepository` implementing Core's `AppleIdentityRepository`. The repository reserves nonces and atomically
   creates users and accounts. Core resolves returning users by verified Apple subject, even without an email.
   Sessions remain valid while their sign-in method is allowed. See the [Apple setup guide](docs/sign-in-with-apple.md).
4. For immediate revocation with remote verification and no features plugin, set `hooks.validateVerifiedSession = (_, { sid }) => sessions.findById(sid)`
   before creating the module. Return the live `{ id, userId, expiresAt }` or `null`. Core verifies the JWT once,
   then rejects missing, expired or mismatched sessions and failed lookups. Deploy tokens with `sid` before
   enabling this check. Without it, a valid JWT can remain usable until expiry.

See the [Better Auth guide](packages/better-auth/README.md) for repository and migration details.

### Contract tests

```sh
pnpm add -D @kamaalio/kamaal-auth-testing vitest
```

Register the suites you need in a Vitest test file. In this example, the local fixture module supplies
fresh storage and a `close()` callback for each test.

```ts
import {
  registerAppleRepositoryTests,
  registerAppleSignInTests,
  registerAuthTests,
} from '@kamaalio/kamaal-auth-testing';
import { postgres, d1 } from './fixtures.js';

for (const provider of [postgres, d1]) {
  registerAuthTests(provider.name, () => provider.emailFixture());
  registerAppleRepositoryTests(provider.name, () => provider.repositoryFixture());
  registerAppleSignInTests(provider.name, () => provider.appleFixture());
}
```

The email suite checks credentials, JWT renewal, ownership, expiry and revocation. The Apple suites cover
nonce replay, concurrent sign-ins, returning users and account isolation.
See the [fixture guide](packages/testing/README.md) and the [SQLite examples](packages/hono/src/tests/integration/contracts.test.ts).

### Application-specific session data

Apps with extra per-user state extend the session response without the package knowing what it is:

```ts
sessionExtras: {
  schema: z.object({ preferred_currency: CurrencyShape, has_preferred_currency_preference: z.boolean() }),
  resolve: async (c, { userId }) => ({ /* … */ }),
},
extraRoutes: (router, deps) => router.openapi(preferencesRoute(deps.schemas.SessionResponseSchema), handler),
```

The same resolver works in the standalone engine and Hono. For example, with a boolean
`preview` field in your schema, use `resolve: async (_, { enabledFeatures }) => ({ preview: enabledFeatures.has('earlyAccess') })`.
Only values you return are added to the user. Missing assignments produce an empty set.

Both `deps.schemas.SessionResponseSchema` and `deps.schemas.AuthResponseSchema` implement Standard Schema
and include the configured user fields.

The schema output flows through sign-in, completed sign-up, and resolved sessions. Read it directly
from the Hono module or the `getSession` dependency provided to `extraRoutes`. Both reuse the session
resolved by the middleware.

```ts
app.get('/preferences', auth.requireSessionMiddleware, c => {
  const { user } = auth.getSession(c);
  const configured: boolean = user.has_preferred_currency_preference;
  return c.json({ currency: user.preferred_currency, configured });
});
```

### Provider failures and credential safety

All hook failures, including `getSession` and `issueToken`, use `config.errorStatuses`.
`SESSION_NOT_FOUND` defaults to 401; unknown codes default to 500. Return a successful
`getSession` result containing `null` only when the session is actually missing. A database
outage or signing-key failure should return a failure with its own code instead:

```ts
return { ok: false, error: { code: 'TOKEN_ISSUANCE_FAILED', message: 'Authentication temporarily unavailable' } };
```

Map any provider-specific session rejection codes to 401 through `errorStatuses`. The Hono
OpenAPI routes document 500 responses so generated clients can handle them. Native request
hooks must preserve the HTTP status when constructing `AuthRequestFailure`; the Swift client
keeps stored credentials on server failures and clears them on authentication rejection.
Consumers upgrading from versions that converted every lookup or refresh failure to 401
should check their provider's rejection codes and add these mappings explicitly.

Hook error messages are returned to clients, so keep them safe and generic. The package's
failure logs include only event, error code, credential kind, and status, never upstream
messages or credential values. Consumer HTTP logging should omit authentication request and
response bodies, authorization headers, cookies, and auth query parameters: those can contain
passwords, email addresses, or tokens. Signing-key storage and recovery remain app-owned.

## Releasing

All artifacts use one version line. GitHub Actions publishes the npm packages after a bare semver tag (`<version>`) is
pushed, and SwiftPM resolves that same tag directly from the repository.

To release all packages, create and push one tag:

```sh
git tag <version>
git push origin <version>
```

## Development

```sh
just            # list commands
just prepare    # install modules
just ready      # quality + tests, both languages
```

## Swift usage

Same idea as the server: you supply the requests, the package supplies everything worth sharing. `import KamaalAuth`
is the only import an app needs — it re-exports the credential storage layer, the networking client, the OpenAPI
middleware, and the SwiftUI screens as one module. Test targets additionally import `KamaalAuthTestSupport` for
`MockAuthRequestHooks`.

Implement `AuthRequestHooks` with your own generated client, and the client layer owns credential storage, the
refresh policy, expiry rules, session modelling and error semantics.

```swift
struct MyAuthHooks: AuthRequestHooks {
    let client: Client  // your generated OpenAPI client

    func signIn(_ payload: SignInPayload) async -> AuthRequestOutcome<AuthCredentialHeaders> {
        // call your client, then hand the response headers over
        guard let headers = AuthCredentialHeaders(headers: response.headers) else {
            return .failure(AuthRequestFailure(status: 500))
        }
        return .success(headers)
    }
    // signUp, signOut, session, issueToken likewise
}

let auth = KamaalAuthClientImpl(hooks: MyAuthHooks(client: client), credentialsKey: "\(bundleID).credentials")
```

`KamaalAuthUI` provides the shared sign-in/sign-up flow and gates app content until authentication completes:

```swift
@State private var auth = KamaalAuth(
    client: client,
    configuration: KamaalAuthConfiguration(appName: "My App")
)

Text("Signed in")
    .kamaalAuth(auth)
```

To show a full-color logo on both sign-in and sign-up, add a regular image set named `MintomoLogo` to the app's
asset catalog and supply the logo where you present the authentication flow:

```swift
import KamaalAuth
import SwiftUI

Text("Signed in").kamaalAuth(auth) {
    Image("MintomoLogo")
        .renderingMode(.original)
        .resizable()
        .scaledToFit()
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .frame(width: 72, height: 72)
        .accessibilityHidden(true)
}
```

For a Swift package asset, use `Image("MintomoLogo", bundle: .module)` inside the target that owns the image.
The trailing view builder controls sizing and styling on both screens. Omit it to keep the default tinted SF Symbol.
To migrate from `symbolName: "star"`, supply `{ Image(systemName: "star").font(.system(size: 52)).foregroundStyle(.tint) }`.

Because the requests live in your app, this package has no HTTP stack, no transport, and no knowledge of your code
generation. Its only dependency is `KamaalSwift`.

`AuthErrorBody.failure(status:body:)` turns an error response into an `AuthRequestFailure`, including the field-level
validations, so each app does not re-derive the envelope.

To authenticate your app's other requests, ask for a token that is guaranteed fresh — it refreshes first when the
stored one is stale or nearly expired:

```swift
if let token = await auth.validAuthToken() {
    request.headerFields[.authorization] = "Bearer \(token)"
}
```

App-specific user fields ride along untouched. Anything the package does not model is preserved on
`AuthSession.extras`:

```swift
let currency = session.extras["preferred_currency"]?.stringValue
let preferences = try session.decodeExtras(as: Preferences.self)
```

When implementing custom request hooks, pass the app-specific part of your response directly
to `AuthSession.encodeExtras`. Supply the result as the `extras:` argument of `AuthSession`.
The model must encode as a JSON object. Only include fields intended for the live session.

```swift
let extras = try AuthSession.encodeExtras(response.preferences)
```

The SwiftUI state and authenticated session stream also expose live extras. Use the server's field names
in your model's coding keys.

```swift
struct Preferences: Decodable {
    let preferredCurrency: String

    enum CodingKeys: String, CodingKey {
        case preferredCurrency = "preferred_currency"
    }
}

let preferences = try auth.session?.decodeExtras(as: Preferences.self)
```

`UserSession.decodeExtras` returns `nil` when extras are absent, including when restoring the same-day
cache. It throws if the available fields do not decode into the requested type. Fetch a fresh session
with the client when current fields are required. The cache stores only the name, email and expiration.

> Credentials stored in an older shape fail to decode, which reads as signed out. Adopting this package costs each app
> one forced re-login.
