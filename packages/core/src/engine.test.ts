import { beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { z } from 'zod';

import { AUTH_ERROR_CODES, AUTH_HEADER_NAMES, STATUS_CODES } from './constants.js';
import { createAuthEngine, type AuthEngine, type AuthOutcome, type SessionExtras } from './engine.js';
import { AuthError, type AuthErrorInfo } from './errors/index.js';
import { parseCredentialHeaders } from './headers/credentials.js';
import type { AuthCredentials, AuthHookContext } from './hooks/types.js';
import { AUTH_EVENTS, noopAuthLogger } from './logging/index.js';
import { SignInMethod } from './methods.js';
import { createInMemoryAuth, type InMemoryAuth } from './testing/index.js';

/**
 * The engine driven with nothing but a `Request` — no server library in sight.
 *
 * This is the whole point of the core/adapter split, so it is worth asserting directly rather than only through the
 * Hono package's router suite.
 */
describe('createAuthEngine', () => {
  const SIGN_UP_INPUT = { email: 'ada@example.com', password: 'SecurePassword123!', name: 'Ada Lovelace' };

  let auth: InMemoryAuth;
  let engine: AuthEngine;

  beforeEach(async () => {
    auth = await createInMemoryAuth();
    engine = createAuthEngine({ hooks: auth.hooks, config: auth.config });
  });

  function contextOf(headers: Record<string, string> = {}): AuthHookContext {
    const request = new Request('https://kamaal-auth.test/app-api/auth/session', { headers });

    return { request, headers: request.headers, requestId: 'request-1', logger: noopAuthLogger, locals: undefined };
  }

  function expectOk<T>(outcome: AuthOutcome<T>): T {
    if (!outcome.ok) {
      throw new Error(`Expected an ok outcome, got ${outcome.error.code}`);
    }

    return outcome.value;
  }

  function expectError(outcome: AuthOutcome<unknown>): AuthError {
    if (outcome.ok) {
      throw new Error('Expected a failed outcome');
    }

    return outcome.error;
  }

  async function signUp(): Promise<AuthCredentials> {
    const payload = expectOk(await engine.signUp(contextOf(), SIGN_UP_INPUT));
    const credentials = parseCredentialHeaders(payload.headers ?? new Headers());
    if (credentials == null) {
      throw new Error('Sign up did not return credentials');
    }

    return credentials;
  }

  describe('JWT verification', () => {
    function local() {
      const { issuer, audience, expiresInSeconds } = auth.config.jwt;
      return createAuthEngine({
        hooks: auth.hooks,
        config: {
          ...auth.config,
          isTest: false,
          jwt: { issuer, audience, expiresInSeconds, verification: { strategy: 'local' } },
        },
      });
    }

    function bearer(token: string) {
      return contextOf({ Authorization: 'Bearer ' + token });
    }

    it('requires a bearer JWT and never falls back to a cookie or opaque credential', async () => {
      const fallback = vi.spyOn(auth.hooks, 'getSession');
      for (const c of [contextOf(), contextOf({ cookie: 'session=abc' }), bearer('opaque'), bearer('bad.bad.bad')]) {
        expect(expectError(await engine.verifyBearerJwt(c)).status).toBe(401);
      }
      expect(fallback).not.toHaveBeenCalled();
    });

    it('requires exact identifiers and unexpired JWT and session claims', async () => {
      const { authToken } = await signUp();
      const pair = await generateKeyPair('EdDSA');
      const key = { ...(await exportJWK(pair.publicKey)), kid: 'strict', alg: 'EdDSA' };
      auth.hooks.verificationKeys = async () => ({ keys: [key] });
      const resolver = local();
      const claims = { ...decodeJwt(authToken), sid: 'session-1' };
      for (const overrides of [
        { sid: undefined },
        { sid: '' },
        { sid: ' abc' },
        { sub: undefined },
        { sub: '' },
        { sub: 'abc ' },
        { exp: undefined },
        { exp: 1 },
        { sessionExpiresAt: 1 },
        { email: 42 },
        { iss: 'other' },
        { aud: 'other' },
      ]) {
        const token = await new SignJWT({ ...claims, ...overrides })
          .setProtectedHeader({ alg: 'EdDSA', kid: key.kid })
          .sign(pair.privateKey);
        expect(expectError(await resolver.verifyBearerJwt(bearer(token))).status).toBe(401);
      }
    });

    it('uses the remote endpoint by default and honors explicit remote over isTest', async () => {
      const { authToken, sessionToken } = await signUp();
      using fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(() => auth.hooks.jwks(contextOf()));
      const keys = vi.spyOn(auth.hooks, 'verificationKeys');
      const jwksUrl = new URL('/jwks', auth.config.jwt.issuer);
      for (const isTest of [false, true]) {
        const jwt = { ...auth.config.jwt, jwksUrl, verification: isTest ? { strategy: 'remote' as const } : undefined };
        const remote = createAuthEngine({ hooks: auth.hooks, config: { ...auth.config, jwt, isTest } });
        const token = await auth.store.signToken(sessionToken, { claims: { sid: 'remote' } });
        expect(expectOk(await remote.verifyBearerJwt(bearer(token))).sid).toBe('remote');
        expectOk(await remote.resolveSession(bearer(authToken)));
      }
      expect(fetch).toHaveBeenCalledTimes(2);
      expect(keys).not.toHaveBeenCalled();
    });

    it('rejects malformed, expired, foreign and incorrectly signed tokens without falling back', async () => {
      const { authToken, sessionToken } = await signUp();
      const fallback = vi.spyOn(auth.hooks, 'getSession');
      const resolver = local();
      const expired = await auth.store.signToken(sessionToken, { expiresInSeconds: -1 });
      const other = await generateKeyPair('EdDSA');
      const forged = await new SignJWT(decodeJwt(authToken))
        .setProtectedHeader({ alg: 'EdDSA', kid: 'test-key' })
        .sign(other.privateKey);
      for (const token of ['bad.bad.bad', expired, forged]) {
        expect(expectError(await resolver.verifyBearerJwt(bearer(token))).status).toBe(401);
        expect(expectError(await resolver.resolveSession(bearer(token))).status).toBe(401);
      }
      for (const field of ['issuer', 'audience'] as const) {
        const previous = auth.config.jwt[field];
        auth.config.jwt[field] = 'https://other.example';
        expect(expectError(await local().resolveSession(bearer(authToken))).status).toBe(401);
        auth.config.jwt[field] = previous;
      }
      expect(fallback).not.toHaveBeenCalled();
    });

    it('fails closed for missing, empty, malformed and incompatible keys', async () => {
      const { authToken, sessionToken } = await signUp();
      const resolver = local();
      for (const keys of [[], [{ kty: 'OKP' }], [{ ...auth.store.publicJwk, alg: 'RS256' }]]) {
        auth.hooks.verificationKeys = async () => ({ keys });
        expect(expectError(await resolver.resolveSession(bearer(authToken))).status).toBe(401);
      }

      const token = await auth.store.signToken(sessionToken, { claims: { sid: 'key-test' } });
      auth.hooks.verificationKeys = async () => {
        throw new Error('offline');
      };
      expect(expectError(await resolver.verifyBearerJwt(bearer(token))).status).toBe(401);
      delete auth.hooks.verificationKeys;
      expect(expectError(await resolver.resolveSession(bearer(authToken))).status).toBe(401);
    });

    it('accepts overlapping keys and rejects a retired key', async () => {
      const { authToken } = await signUp();
      const resolver = local();
      const pair = await generateKeyPair('EdDSA');
      const key = { ...(await exportJWK(pair.publicKey)), kid: 'next', alg: 'EdDSA' };
      const next = await new SignJWT(decodeJwt(authToken))
        .setProtectedHeader({ alg: 'EdDSA', kid: key.kid })
        .sign(pair.privateKey);
      expectOk(await resolver.resolveSession(bearer(authToken)));
      auth.hooks.verificationKeys = async () => ({ keys: [auth.store.publicJwk, key] });
      expectOk(await resolver.resolveSession(bearer(next)));
      expectOk(await resolver.resolveSession(bearer(authToken)));
      auth.hooks.verificationKeys = async () => ({ keys: [key] });
      expect(expectError(await resolver.resolveSession(bearer(authToken))).status).toBe(401);
    });
  });

  it('enforces Apple for existing JWTs, opaque sessions and renewal', async () => {
    const { sessionToken, authToken } = await signUp();
    const restricted = createAuthEngine({
      config: { ...auth.config, allowedSignInMethods: [SignInMethod.Apple], appleAudiences: ['com.example.app'] },
      hooks: { ...auth.hooks, signInWithApple: vi.fn() },
    });
    const session = contextOf({ Authorization: `Bearer ${sessionToken}` });
    const jwt = contextOf({ Authorization: `Bearer ${authToken}` });
    const legacy = await auth.store.signToken(sessionToken, { claims: { signInMethod: undefined } });

    for (const outcome of [
      await restricted.resolveSession(contextOf({ Authorization: `Bearer ${legacy}` })),
      await restricted.resolveSession(session),
      await restricted.resolveSession(jwt),
      await restricted.verifyBearerJwt(jwt),
      await restricted.issueToken(session),
      await restricted.signUp(contextOf(), SIGN_UP_INPUT),
      await restricted.signIn(contextOf(), SIGN_UP_INPUT),
    ]) {
      expect(expectError(outcome).code).toBe(AUTH_ERROR_CODES.signInMethodNotAllowed);
    }
    expectOk(await restricted.signOut(session));
  });

  it('checks signed methods without a session lookup and rejects missing claims before loading extras', async () => {
    const { sessionToken, authToken } = await signUp();
    const legacy = await auth.store.signToken(sessionToken, { claims: { signInMethod: undefined } });
    const getSession = vi.spyOn(auth.hooks, 'getSession');
    const resolve = vi.fn(async () => ({ enabled: true }));
    const emailOnly = createAuthEngine({
      config: { ...auth.config, allowedSignInMethods: [SignInMethod.Email] },
      hooks: auth.hooks,
    });
    const configured = createAuthEngine({
      config: {
        ...auth.config,
        allowedSignInMethods: [SignInMethod.Email, SignInMethod.Apple],
        appleAudiences: ['com.example.app'],
      },
      hooks: { ...auth.hooks, signInWithApple: vi.fn() },
      sessionExtras: { schema: z.object({ enabled: z.boolean() }), resolve },
    });

    const request = contextOf({ Authorization: `Bearer ${legacy}` });
    const error = expectError(await configured.resolveSession(request));

    expect(error.status).toBe(STATUS_CODES.UNAUTHORIZED);
    expect(error.getResponse().headers.get(AUTH_HEADER_NAMES.error)).toBe(AUTH_ERROR_CODES.signInMethodNotAllowed);
    const methods = [SignInMethod.Email, SignInMethod.Apple];
    expect(error.getResponse().headers.get(AUTH_HEADER_NAMES.allowedSignInMethods)).toBe(methods.join(', '));
    expect(await error.getResponse().json()).toMatchObject({ context: { allowed_sign_in_methods: methods } });
    expect(resolve).not.toHaveBeenCalled();

    expectOk(await engine.resolveSession(request));
    expectOk(await emailOnly.resolveSession(request));
    const marked = contextOf({ Authorization: `Bearer ${authToken}` });
    expectOk(await configured.resolveSession(marked));
    expect(resolve).toHaveBeenCalledWith(marked, { userId: expect.any(String), enabledFeatures: new Set() });
    expect(resolve).toHaveBeenCalledTimes(1);
    expect(getSession).not.toHaveBeenCalled();
  });

  it('does not renew an unmarked session even when both methods are allowed', async () => {
    const { sessionToken } = await signUp();
    const stored = auth.store.sessions.get(sessionToken);
    if (!stored) {
      throw new Error('Missing fixture session');
    }
    delete stored.signInMethod;

    const issueToken = vi.spyOn(auth.hooks, 'issueToken');
    const configured = createAuthEngine({
      config: {
        ...auth.config,
        allowedSignInMethods: [SignInMethod.Email, SignInMethod.Apple],
        appleAudiences: ['com.example.app'],
      },
      hooks: { ...auth.hooks, signInWithApple: vi.fn() },
    });
    const request = contextOf({ Authorization: `Bearer ${sessionToken}` });

    expect(expectError(await configured.issueToken(request)).code).toBe(AUTH_ERROR_CODES.signInMethodNotAllowed);
    expect(issueToken).not.toHaveBeenCalled();
    expectOk(await engine.issueToken(request));
  });

  it('keeps an Apple session and its signed JWT after restricting the policy', async () => {
    const { sessionToken } = await signUp();
    const stored = auth.store.sessions.get(sessionToken);
    if (!stored) {
      throw new Error('Missing fixture session');
    }
    stored.signInMethod = SignInMethod.Apple;
    const previous = await auth.store.signToken(sessionToken, {
      claims: { signInMethod: SignInMethod.Apple, signInMethods: [SignInMethod.Email, SignInMethod.Apple] },
    });
    const restricted = createAuthEngine({
      config: { ...auth.config, allowedSignInMethods: [SignInMethod.Apple], appleAudiences: ['com.example.app'] },
      hooks: { ...auth.hooks, signInWithApple: vi.fn() },
    });
    const renewed = expectOk(await restricted.issueToken(contextOf({ Authorization: `Bearer ${sessionToken}` })));

    for (const token of [sessionToken, previous, renewed.body.token]) {
      const session = expectOk(await restricted.resolveSession(contextOf({ Authorization: `Bearer ${token}` })));
      expect(session.session.sign_in_method).toBe(SignInMethod.Apple);
    }
  });

  it('accepts a legacy null claim with default, empty and explicit email policies', async () => {
    const { sessionToken } = await signUp();
    const token = await auth.store.signToken(sessionToken, { claims: { signInMethod: null } });
    const request = contextOf({ Authorization: `Bearer ${token}` });

    expectOk(await engine.resolveSession(request));
    for (const allowedSignInMethods of [[], [SignInMethod.Email]]) {
      const configured = createAuthEngine({ config: { ...auth.config, allowedSignInMethods }, hooks: auth.hooks });
      expect(configured.methods).toEqual([SignInMethod.Email]);
      expectOk(await configured.resolveSession(request));
    }
  });

  it('keeps email sessions valid when Apple is added or removed', async () => {
    const { sessionToken } = await signUp();
    const mixed = createAuthEngine({
      config: {
        ...auth.config,
        allowedSignInMethods: [SignInMethod.Email, SignInMethod.Apple],
        appleAudiences: ['com.example.app'],
      },
      hooks: { ...auth.hooks, signInWithApple: vi.fn() },
    });
    const request = contextOf({ Authorization: `Bearer ${sessionToken}` });
    const legacy = await auth.store.signToken(sessionToken, { claims: { signInMethod: null } });
    const jwt = contextOf({ Authorization: `Bearer ${legacy}` });

    expect(expectError(await mixed.resolveSession(jwt)).code).toBe(AUTH_ERROR_CODES.signInMethodNotAllowed);
    expectOk(await mixed.resolveSession(request));
    expectOk(await mixed.issueToken(request));

    const signedIn = expectOk(await mixed.signIn(contextOf(), SIGN_UP_INPUT));
    const credentials = parseCredentialHeaders(signedIn.headers ?? new Headers());
    if (!credentials) {
      throw new Error('Sign in did not return credentials');
    }
    const current = contextOf({ Authorization: `Bearer ${credentials.sessionToken}` });
    const renewed = expectOk(await mixed.issueToken(current));
    const access = contextOf({ Authorization: `Bearer ${renewed.body.token}` });

    expectOk(await mixed.resolveSession(current));
    expectOk(await mixed.resolveSession(access));
    expectOk(await engine.resolveSession(access));
    expectOk(await engine.resolveSession(current));
    expectOk(await engine.issueToken(current));
  });

  it('requires a configured Apple adapter', () => {
    const config = { ...auth.config, allowedSignInMethods: [SignInMethod.Apple] };
    expect(() => createAuthEngine({ config, hooks: auth.hooks })).toThrow();
  });

  it('rejects reserved session fields at compile time', () => {
    const schema = z.object({ id: z.string() });

    expectTypeOf<SessionExtras<typeof schema>['schema']>().toBeNever();
  });

  it('rejects dynamically declared reserved session fields at registration', () => {
    const field: string = 'id';

    expect(() =>
      createAuthEngine({
        hooks: auth.hooks,
        config: auth.config,
        sessionExtras: {
          schema: z.object({ [field]: z.string() }),
          resolve: async () => ({ id: 'other' }),
        },
      }),
    ).toThrow('reserved');
  });

  it('rejects invalid session resolver output', async () => {
    const engineWithExtras = createAuthEngine({
      hooks: auth.hooks,
      config: auth.config,
      sessionExtras: {
        schema: z.object({ enabled: z.boolean().refine(Boolean) }),
        resolve: async () => ({ enabled: false }),
      },
    });
    await expect(engineWithExtras.signUp(contextOf(), SIGN_UP_INPUT)).rejects.toThrow('Invalid session extras');
  });
  it('preserves the inferred extras through credentials and session responses', async () => {
    const typed = createAuthEngine({
      hooks: auth.hooks,
      config: auth.config,
      sessionExtras: {
        schema: z.object({ enabled: z.boolean(), currency: z.string().optional() }),
        resolve: async () => ({ enabled: true }),
      },
    });

    const created = expectOk(await typed.signUp(contextOf(), SIGN_UP_INPUT));
    if (created.status !== STATUS_CODES.CREATED) {
      throw new Error('Expected an authenticated user');
    }

    expectTypeOf(created.body.user.enabled).toEqualTypeOf<boolean>();
    const signedIn = expectOk(await typed.signIn(contextOf(), SIGN_UP_INPUT));
    expectTypeOf(signedIn.body.user.currency).toEqualTypeOf<string | undefined>();
    const session = expectOk(await typed.resolveSession(contextOf({ Authorization: 'Bearer ' + signedIn.body.token })));
    expectTypeOf(session.user.enabled).toEqualTypeOf<boolean>();
    const response = typed.sessionResponse(session);
    expectTypeOf(response.body.user.enabled).toEqualTypeOf<boolean>();
    expect(response.body.user.enabled).toBe(true);
    expect(response.body.user.id).toBe(created.body.user.id);
  });

  it('signs a user up and returns credentials on the shared header contract', async () => {
    const payload = expectOk(await engine.signUp(contextOf(), SIGN_UP_INPUT));

    expect(payload.status).toBe(STATUS_CODES.CREATED);
    expect(payload.headers?.get(AUTH_HEADER_NAMES.authToken)).toEqual(expect.any(String));
    expect(payload.body).toMatchObject({ user: { email: SIGN_UP_INPUT.email, name: SIGN_UP_INPUT.name } });
  });

  it('maps an upstream failure code onto its configured status', async () => {
    await signUp();

    const error = expectError(await engine.signUp(contextOf(), SIGN_UP_INPUT));

    expect(error).toBeInstanceOf(AuthError);
    expect(error.code).toBe('USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL');
    expect(error.status).toBe(STATUS_CODES.CONFLICT);
    expect(error.getResponse().status).toBe(STATUS_CODES.CONFLICT);
  });

  it('requires a session id before running live validation', async () => {
    const { authToken } = await signUp();
    const validateVerifiedSession = vi.fn();
    const strict = createAuthEngine({ config: auth.config, hooks: { ...auth.hooks, validateVerifiedSession } });
    expect(expectError(await strict.resolveSession(contextOf({ Authorization: 'Bearer ' + authToken }))).status).toBe(
      401,
    );
    expect(validateVerifiedSession).not.toHaveBeenCalled();
  });
  it('resolves a session from the issued bearer JWT', async () => {
    const { authToken } = await signUp();

    const session = expectOk(await engine.resolveSession(contextOf({ Authorization: `Bearer ${authToken}` })));

    expect(session.user.email).toBe(SIGN_UP_INPUT.email);
    expect(engine.sessionResponse(session)).toEqual({ status: STATUS_CODES.OK, body: session });
  });

  it('refuses to resolve a session for an unauthenticated caller', async () => {
    const error = expectError(await engine.resolveSession(contextOf()));

    expect(error.code).toBe('SESSION_NOT_FOUND');
    expect(error.status).toBe(STATUS_CODES.UNAUTHORIZED);
  });

  it('refreshes the auth token for a session token', async () => {
    const { sessionToken } = await signUp();

    const payload = expectOk(await engine.issueToken(contextOf({ Authorization: `Bearer ${sessionToken}` })));

    expect(payload.status).toBe(STATUS_CODES.OK);
    expect(payload.headers?.get(AUTH_HEADER_NAMES.sessionToken)).toBe(sessionToken);
    expect(payload.body).toMatchObject({ token: expect.any(String) });
  });

  it.each([
    ['issueToken', AUTH_EVENTS.tokenFailed],
    ['resolveSession', AUTH_EVENTS.sessionLookup],
  ] as const)(
    'logs %s provider failures at error severity without credentials or upstream messages',
    async (operation, event) => {
      const upstreamMessage = 'Sensitive upstream detail';
      const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
      const providerFailure = { ok: false, error: { code: 'PROVIDER_UNAVAILABLE', message: upstreamMessage } } as const;
      vi.spyOn(auth.hooks, 'issueToken').mockResolvedValue(providerFailure);
      vi.spyOn(auth.hooks, 'getSession').mockResolvedValue(providerFailure);

      const error = expectError(
        await engine[operation]({ ...contextOf({ Authorization: 'Bearer private-session-token' }), logger }),
      );

      expect(error.status).toBe(500);
      expect(logger.error).toHaveBeenCalledWith(
        {
          event,
          outcome: 'failure',
          error_code: 'PROVIDER_UNAVAILABLE',
          credential_kind: 'bearer_opaque',
          status_code: 500,
        },
        expect.any(String),
      );
      expect(logger.warn).not.toHaveBeenCalled();
      expect(JSON.stringify(logger.error.mock.calls)).not.toContain('private-session-token');
      expect(JSON.stringify(logger.error.mock.calls)).not.toContain(upstreamMessage);
    },
  );

  it.each(['issueToken', 'resolveSession'] as const)(
    'uses the configured renderer and status override for %s failures',
    async operation => {
      const providerFailure = {
        ok: false,
        error: { code: 'ACCESS_DENIED', message: 'Forbidden', headers: new Headers({ 'X-Provider': 'test' }) },
      } as const;
      vi.spyOn(auth.hooks, 'issueToken').mockResolvedValue(providerFailure);
      vi.spyOn(auth.hooks, 'getSession').mockResolvedValue(providerFailure);
      const render = vi.fn((info: AuthErrorInfo) => new Response('custom envelope', { status: info.status }));
      const customEngine = createAuthEngine({
        hooks: auth.hooks,
        config: { ...auth.config, errorStatuses: { ACCESS_DENIED: 403 }, errorResponse: render },
      });

      const error = expectError(await customEngine[operation](contextOf()));

      expect(error.status).toBe(403);
      await expect(error.getResponse().text()).resolves.toBe('custom envelope');
      expect(render).toHaveBeenCalledWith({
        status: 403,
        code: 'ACCESS_DENIED',
        message: 'Forbidden',
        requestId: 'request-1',
        headers: expect.any(Headers),
      });
    },
  );

  it('ends the session on sign out, and stops issuing tokens for it', async () => {
    const { sessionToken } = await signUp();
    const authenticated = contextOf({ Authorization: `Bearer ${sessionToken}` });

    const signedOut = expectOk(await engine.signOut(authenticated));

    expect(signedOut.status).toBe(STATUS_CODES.OK);
    expect(expectError(await engine.issueToken(authenticated)).code).toBe('SESSION_NOT_FOUND');
  });

  it('serves the JWKS document straight from the hook', async () => {
    const response = await engine.jwks(contextOf());

    await expect(response.json()).resolves.toEqual({ keys: [auth.store.publicJwk] });
  });
});
