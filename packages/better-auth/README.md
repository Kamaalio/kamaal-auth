# Better Auth integration

Install Better Auth and this adapter alongside Core. Replace TCG's provider setup, hook forwarding, cookie parsing, JWT minting and key queries with one integration per database and policy.

```ts
const { config, hooks } = createBetterAuthIntegration({
  database: drizzleAdapter(db, { provider: 'sqlite', schema }),
  secret,
  config: { ...authPolicy(env), trustedClientIpHeaders: ['cf-connecting-ip'] },
});
const engine = createAuthEngine({ config, hooks });
```

Only trust headers overwritten by your ingress. Omit the list for untrusted clients. Set baseURL separately if the issuer differs from the public origin. Mount the Core adapter at config.basePath and point jwt.jwksUrl at its /jwks endpoint for default remote verification. Keep provider endpoints private. Core verifies the JWT and Apple audiences. Supply appleRepository to enable verified Apple sign-in. Keep preferences and Pro access in session extras.

Add the nullable text field `signInMethod` to the Better Auth session schema. Older `signInMethods` columns can be removed once all servers have upgraded. Use Better Auth migrations for your adapter including the JWT plugin tables. Existing email-only sessions can retain null fields. As in Better Auth, opaque session tokens are bearer secrets even without the cookie signature.

## Claims-only verification

`engine.verifyBearerJwt(context)` shares the local signing-key cache with session resolution.
Cold keys, cache expiry and a new key ID can trigger a JWKS read. A warm, matching key requires
no storage reads. This path skips session, user and feature lookups. Revoked tokens can remain
usable until expiry. Use `engine.resolveSession(context)` with live validation for current access.

## Optional user features

Pass the application's definitions to the integration. The IDs remain literal types.

```ts
import { defineFeature } from '@kamaalio/better-auth-features';

const preview = defineFeature({ id: 'earlyAccess', title: 'Preview', description: 'Try upcoming releases' });
const { auth, config, hooks, featureIsEnabled } = createBetterAuthIntegration({
  database,
  secret,
  config: policy,
  features: [preview],
});
const { requireSessionMiddleware } = createAuthModule({ config, hooks });
app.get('/preview', requireSessionMiddleware, c => c.json({ enabled: featureIsEnabled(c, preview.id) }));
```

Add `enabledFeatures` to the user model as a private JSON array with a default of `[]`. If your database already stores assignments in `enabled_features`, map `enabledFeatures` to that column in your adapter before upgrading. Configure the adapter's session-to-user relation for native joins. Workers need AsyncLocalStorage support. Omit `features` to keep the existing schema and session behavior.

Use the server-only API from trusted management code.

```ts
const body = { email, featureId: preview.id };
await auth.api.listFeatures();
await auth.api.assignFeature({ body });
await auth.api.listUserFeatures({ body: { email } });
await auth.api.removeFeature({ body });
```

Opaque sessions and verified JWTs load assignments with the live session. Each check reads the request's set synchronously and defaults to false. Changes apply on the next request without refreshing the JWT. Adapters without native joins may issue separate reads. Assignments stay out of public session responses and JWT claims.

Set `jwt.verification` to `{ strategy: 'local' }` and omit `jwksUrl` to use the JWT plugin's in-process
JWKS handler. Each integration caches public keys for up to 30 seconds. An unknown or absent key ID triggers
a fresh read. Rotate with a new key ID and keep previous public keys until their tokens expire. Removed keys
can remain usable for the cache lifetime. Recreate the integration to clear its cache immediately.
Local verification automatically checks the live session even without features.

Feature support installs `validateVerifiedSession` automatically. Keep that hook in place. Applications previously verifying JWTs offline gain a live lookup. The manual hook below is for remote verification without features.

## Revocation in a Worker

Remove TCG's second verifyJWT call. Read the current session by primary key on every request, returning null when revoked. Use a consistent read. Core requires signed sid, sub and exp, checks ownership and expiry and denies lookup errors before loading extras.

```ts
hooks.validateVerifiedSession = (_, { sid }) => sessions.findById(sid);
const engine = createAuthEngine({ config, hooks });
const policy = createAuthPolicy(config);
policy.allowsSignIn(SignInMethod.Email);
policy.allowsSession(session.signInMethod);
```

Without the hook, JWTs retain their original lifetime. Deploy sid issuance before requiring live checks or plan for sign-in again.

## Apple persistence

Pass `appleRepository: new D1AppleRepository(db)` alongside database and remove TCG's claimApple and session-signing functions. Implement Core's AppleIdentityRepository with constructor-injected storage. Only the original identity from the verified hook is accepted. A returning subject needs no email.

Reserve the nonce digest with a unique insert that checks expiry. Keep it reserved even if account creation fails. Enforce unique normalized emails and unique (providerId, accountId). Insert the new user and Apple account in one D1 batch or PostgreSQL transaction, rolling both back on conflict. Return null on uniqueness conflicts and propagate other errors. Use a consistent read for findBySubject. The service retries by subject only.

## Active-session verification

`engine.verifyActiveSession(context)` verifies a bearer JWT and selects only `id`, `userId`
and `expiresAt` from the session, even with features enabled. Sign-out invalidates that session
immediately. User data, feature assignments and extras are skipped. Keep any application-specific
admission checks in the active-session hook or use full validation on those routes.

Full JWT validation with features selects the same session columns and joins the user for
current assignments. Better Auth's join options do not support selecting individual user fields.
