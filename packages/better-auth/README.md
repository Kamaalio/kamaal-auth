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

Only trust headers overwritten by your ingress. Omit the list for untrusted clients. Set baseURL separately if the issuer differs from the public origin. Mount the Core adapter at config.basePath and point jwt.jwksUrl at its /jwks endpoint. Keep provider endpoints private. Core verifies the JWT and Apple audiences. Supply appleRepository to enable verified Apple sign-in. Keep preferences and Pro access in session extras.

Before rollout add nullable text columns signInMethod and signInMethods to the Better Auth session schema. The latter stores the JSON policy at creation. Use Better Auth migrations for your adapter including the JWT plugin tables. Existing email-only sessions can retain null fields. As in Better Auth, opaque session tokens are bearer secrets even without the cookie signature.

## Revocation in a Worker

Remove TCG's second verifyJWT call. Read the current session by primary key on every request, returning null when revoked. Use a consistent read. Core requires signed sid, sub and exp, checks ownership and expiry and denies lookup errors before loading extras.

```ts
hooks.validateVerifiedSession = (_, { sid }) => sessions.findById(sid);
const engine = createAuthEngine({ config, hooks });
const policy = createAuthPolicy(config);
policy.allowsSignIn(SignInMethod.Email);
policy.allowsSession(session.signInMethod, session.signInMethods);
```

Without the hook, JWTs retain their original lifetime. Deploy sid issuance before requiring live checks or plan for sign-in again.

## Apple persistence

Pass `appleRepository: new D1AppleRepository(db)` alongside database and remove TCG's claimApple and session-signing functions. Implement Core's AppleIdentityRepository with constructor-injected storage. Only the original identity from the verified hook is accepted. A returning subject needs no email.

Reserve the nonce digest with a unique insert that checks expiry. Keep it reserved even if account creation fails. Enforce unique normalized emails and unique (providerId, accountId). Insert the new user and Apple account in one D1 batch or PostgreSQL transaction, rolling both back on conflict. Return null on uniqueness conflicts and propagate other errors. Use a consistent read for findBySubject. The service retries by subject only.
