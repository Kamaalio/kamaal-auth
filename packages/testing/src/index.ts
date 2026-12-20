import {
  type AppleSignInInput,
  type AppleIdentityRepository,
  type AuthUser,
  type AuthEngine,
  type AuthHookContext,
  parseCredentialHeaders,
  AUTH_ERROR_CODES,
} from '@kamaalio/kamaal-auth-core';
import { describe, it, expect } from 'vitest';

export interface ContractFixture {
  close(): void | Promise<void>;
}
export interface AppleFixture extends ContractFixture {
  repository: AppleIdentityRepository;
  countUsers(): Promise<number>;
}
export interface AuthFixture extends ContractFixture {
  engine: AuthEngine;
  context(bearer?: string): AuthHookContext;
  expireSessions(): Promise<void>;
  changeOwner(userId: string): Promise<void>;
}

function candidate(email: string): AuthUser {
  return { email, id: crypto.randomUUID(), name: 'Ada', emailVerified: true, createdAt: new Date() };
}

export function registerAppleRepositoryTests(name: string, setup: () => Promise<AppleFixture>) {
  describe(name, () => {
    it('reserves a nonce exactly once and rejects expired nonces', async ({ onTestFinished }) => {
      const fixture = await setup();
      onTestFinished(() => fixture.close());
      const nonce = 'a'.repeat(64);
      const reserve = () => fixture.repository.consumeNonce(nonce, new Date(Date.now() + 60000));
      expect((await Promise.all([reserve(), reserve()])).sort((a, b) => Number(a) - Number(b))).toEqual([false, true]);
      expect(await fixture.repository.consumeNonce('b'.repeat(64), new Date(0))).toBe(false);
    });
    it('binds one user per subject under contention and never links by email', async ({ onTestFinished }) => {
      const fixture = await setup();
      onTestFinished(() => fixture.close());
      const repo = fixture.repository;
      const email = 'ada@example.com';
      const results = await Promise.all([
        repo.createAccount('one', candidate(email)),
        repo.createAccount('one', candidate('race@example.com')),
      ]);
      const winners = results.filter(user => user !== null);
      expect(winners).toHaveLength(1);
      const owner = await repo.findBySubject('one');
      expect(owner?.id).toBe(winners[0]?.id);
      if (!owner) {
        throw new Error('Missing returning owner');
      }
      expect(await repo.createAccount('two', candidate(owner.email))).toBeNull();
      expect(await repo.findBySubject('two')).toBeNull();
      expect(await fixture.countUsers()).toBe(1);
    });
  });
}

export function registerAuthTests(name: string, setup: () => Promise<AuthFixture>) {
  const input = { name: 'Ada', email: 'ada@example.com', password: 'SecurePassword123!' };
  async function signup(fixture: AuthFixture, email = input.email) {
    const result = await fixture.engine.signUp(fixture.context(), { ...input, email });
    if (!result.ok || result.value.status !== 201) {
      throw new Error('Expected authenticated registration');
    }
    const credentials = parseCredentialHeaders(result.value.headers ?? new Headers());
    if (!credentials) {
      throw new Error('Missing credentials');
    }
    return credentials;
  }
  describe(name, () => {
    it('authenticates, rejects bad credentials and enforces the email-only policy', async ({ onTestFinished }) => {
      const f = await setup();
      onTestFinished(() => f.close());
      await signup(f);
      expect((await f.engine.signIn(f.context(), input)).ok).toBe(true);
      expect((await f.engine.signIn(f.context(), { ...input, password: 'WrongPassword123!' })).ok).toBe(false);
      const denied = await f.engine.apple(f.context(), { identity_token: 'unused', nonce: 'a'.repeat(32) });
      expect(denied).toMatchObject({ ok: false, error: { code: AUTH_ERROR_CODES.signInMethodNotAllowed } });
    });
    it('verifies renewed JWTs and revokes both credentials on sign-out', async ({ onTestFinished }) => {
      const f = await setup();
      onTestFinished(() => f.close());
      const { sessionToken } = await signup(f);
      const issued = await f.engine.issueToken(f.context(sessionToken));
      if (!issued.ok) {
        throw issued.error;
      }
      const token = issued.value.body.token;
      expect(await f.engine.resolveSession(f.context(token))).toMatchObject({
        ok: true,
        value: { user: { email: input.email } },
      });
      expect((await f.engine.resolveSession(f.context(token + 'invalid'))).ok).toBe(false);
      expect((await f.engine.signOut(f.context(sessionToken))).ok).toBe(true);
      expect((await f.engine.resolveSession(f.context(token))).ok).toBe(false);
      expect((await f.engine.issueToken(f.context(sessionToken))).ok).toBe(false);
    });
    it('rejects expired sessions even while JWTs are valid', async ({ onTestFinished }) => {
      const f = await setup();
      onTestFinished(() => f.close());
      const credentials = await signup(f);
      await f.expireSessions();
      expect((await f.engine.resolveSession(f.context(credentials.authToken))).ok).toBe(false);
      expect((await f.engine.issueToken(f.context(credentials.sessionToken))).ok).toBe(false);
    });
    it('isolates accounts when session ownership changes', async ({ onTestFinished }) => {
      const f = await setup();
      onTestFinished(() => f.close());
      const first = await signup(f);
      const second = await signup(f, 'second@example.com');
      const other = await f.engine.resolveSession(f.context(second.authToken));
      if (!other.ok) {
        throw other.error;
      }
      await f.changeOwner(other.value.user.id);
      expect((await f.engine.resolveSession(f.context(first.authToken))).ok).toBe(false);
      expect((await f.engine.resolveSession(f.context(second.authToken))).ok).toBe(true);
    });
  });
}

export interface AppleSignInFixture extends ContractFixture {
  engine: AuthEngine;
  context(bearer?: string): AuthHookContext;
  /** Mint a test credential with a fresh nonce and a key trusted only by the fixture. */
  credential(subject: string, email?: string): Promise<AppleSignInInput>;
}
export function registerAppleSignInTests(name: string, setup: () => Promise<AppleSignInFixture>) {
  describe(name, () => {
    it('converges on one Apple owner, rejects replay and returns without email', async ({ onTestFinished }) => {
      const f = await setup();
      onTestFinished(() => f.close());
      const email = 'alice@example.com';
      const first = await f.credential('alice', email);
      async function login(input: AppleSignInInput) {
        const result = await f.engine.apple(f.context(), input);
        if (!result.ok) {
          throw result.error;
        }
        const credentials = parseCredentialHeaders(result.value.headers ?? new Headers());
        if (!credentials) {
          throw new Error('Missing Apple credentials');
        }
        const resolved = await f.engine.resolveSession(f.context(credentials.authToken));
        if (!resolved.ok) {
          throw resolved.error;
        }
        expect(resolved.value.session.sign_in_method).toBe('apple');
        expect(resolved.value.user.email).toBe(email);
        return resolved.value.user.id;
      }
      const second = await f.credential('alice', email);
      const [a, b] = await Promise.all([login(first), login(second)]);
      expect(a).toBe(b);
      expect((await f.engine.apple(f.context(), first)).ok).toBe(false);
      expect(await login(await f.credential('alice'))).toBe(a);
      expect((await f.engine.apple(f.context(), await f.credential('other', email))).ok).toBe(false);
      expect(await f.engine.signIn(f.context(), { email, password: 'WrongPassword123!' })).toMatchObject({
        ok: false,
        error: { code: AUTH_ERROR_CODES.signInMethodNotAllowed },
      });
    });
  });
}
