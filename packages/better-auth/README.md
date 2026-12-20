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

Only trust headers overwritten by your ingress. Omit the list for untrusted clients. Set baseURL separately if the issuer differs from the public origin. Mount the Core adapter at config.basePath and point jwt.jwksUrl at its /jwks endpoint. Keep provider endpoints private. Core verifies the JWT and Apple audiences. Supply claimApple to enable verified Apple sign-in. Keep preferences and Pro access in session extras.

Before rollout add nullable text columns signInMethod and signInMethods to the Better Auth session schema. The latter stores the JSON policy at creation. Use Better Auth migrations for your adapter including the JWT plugin tables. Existing email-only sessions can retain null fields. As in Better Auth, opaque session tokens are bearer secrets even without the cookie signature.
