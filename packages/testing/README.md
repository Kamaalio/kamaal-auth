# Kamaal Auth Vitest contracts

Install this package and Vitest as dev dependencies. Register suites independently in a test file. For example, replace the shared authentication assertions in TCG's identity contract while retaining preference and entitlement tests locally.

```ts
for (const provider of [postgres, miniflareD1]) {
  registerAppleRepositoryTests(provider.name, async () => {
    const fixture = await provider.openEmptyDatabase();
    return {
      repository: new provider.AppleRepository(fixture.db),
      countUsers: () => fixture.countUsers(),
      close: () => fixture.close(),
    };
  });
  registerAuthTests(provider.name, () => provider.emailFixture());
  registerAppleSignInTests(provider.name, () => provider.appleFixture());
}
```

Each setup creates isolated empty storage. Vitest calls close after each test, including assertion failures. The email fixture uses immediate registration, email-only policy and live session validation. Provide a fresh hook context for each bearer, plus functions to expire all sessions and transfer them to a supplied user ID. The Apple-only fixture mints signed credentials with fresh nonces against test-only Apple keys. Keep the real Core verifier in the loop. Never install test keys in production.

See packages/hono/src/tests/integration/contracts.test.ts and apple-contract.test.ts in the repository for complete SQLite fixtures. Run against your actual providers to exercise their transaction and uniqueness semantics.
