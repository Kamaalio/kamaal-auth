import type { StandardJSONSchemaV1, StandardSchemaV1 } from '@standard-schema/spec';
import { StandardOpenAPIHono } from '@kamaalio/hono-standard-openapi';
import { z } from 'zod';
import { beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import {
  AUTH_ROUTE_PATHS,
  STATUS_CODES,
  SignInMethod,
  AUTH_ERROR_CODES,
  AUTH_HEADER_NAMES,
  parseCredentialHeaders,
  type JsonValue,
} from '@kamaalio/kamaal-auth-core';
import { SESSION_COOKIE_NAME, createInMemoryAuth, type InMemoryAuth } from '@kamaalio/kamaal-auth-core/testing';

import type { AuthHonoEnv } from './env.js';
import { createAuthModule } from './factory.js';
import type { SessionExtras } from './index.js';

const BASE_PATH = '/app-api/auth';
const ORIGIN = 'http://localhost';

const SIGN_UP_BODY = { email: 'john.doe@example.com', password: 'SecurePassword123!', name: 'John Doe' };

interface Harness {
  app: StandardOpenAPIHono<AuthHonoEnv>;
  auth: InMemoryAuth;
  request: (path: string, init?: RequestInit) => Promise<Response>;
}

async function createHarness(
  configure?: (auth: InMemoryAuth) => Parameters<typeof createAuthModule>[0],
): Promise<Harness> {
  const auth = await createInMemoryAuth();
  const module = createAuthModule(
    configure?.(auth) ?? {
      hooks: auth.hooks,
      config: auth.config,
      requestId: () => 'test-request-id',
    },
  );

  const app = new StandardOpenAPIHono<AuthHonoEnv>();
  app.route(BASE_PATH, module.router);

  return {
    app,
    auth,
    request: (path, init) => Promise.resolve(app.request(new Request(`${ORIGIN}${BASE_PATH}${path}`, init))),
  };
}

function jsonInit(body: JsonValue, headers?: Record<string, string>): RequestInit {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  };
}

async function signUp(harness: Harness, body: JsonValue = SIGN_UP_BODY): Promise<Response> {
  return harness.request('/sign-up/email', jsonInit(body));
}

describe('sign-in policy', () => {
  it('defaults to email and prevents Apple sign-in', async () => {
    const harness = await createHarness();
    const response = await harness.request(AUTH_ROUTE_PATHS.methods);
    expect(await response.json()).toEqual({ allowed_sign_in_methods: [SignInMethod.Email] });

    const denied = await harness.request(
      AUTH_ROUTE_PATHS.apple,
      jsonInit({ identity_token: 'invalid', nonce: 'a'.repeat(32) }),
    );
    expect(denied.status).toBe(STATUS_CODES.UNAUTHORIZED);
    expect(denied.headers.get(AUTH_HEADER_NAMES.error)).toBe(AUTH_ERROR_CODES.signInMethodNotAllowed);
  });

  it('advertises both methods and rejects forged Apple credentials before invoking the adapter', async () => {
    const signInWithApple = vi.fn();
    const allowedSignInMethods = [SignInMethod.Email, SignInMethod.Apple];
    const harness = await createHarness(auth => ({
      hooks: { ...auth.hooks, signInWithApple },
      config: { ...auth.config, allowedSignInMethods, appleAudiences: ['com.example.app'] },
    }));
    expect(await (await harness.request(AUTH_ROUTE_PATHS.methods)).json()).toEqual({
      allowed_sign_in_methods: allowedSignInMethods,
    });
    expect((await signUp(harness)).status).toBe(201);

    const denied = await harness.request(
      AUTH_ROUTE_PATHS.apple,
      jsonInit({ identity_token: 'invalid', nonce: 'a'.repeat(32) }),
    );
    expect(denied.status).toBe(STATUS_CODES.UNAUTHORIZED);
    expect(signInWithApple).not.toHaveBeenCalled();
  });
});

describe('sign up', () => {
  it('creates an account and returns 201 with the user', async () => {
    const harness = await createHarness();

    const response = await signUp(harness);

    expect(response.status).toBe(201);
    const body = await response.json();
    expect(body.user).toMatchObject({
      email: SIGN_UP_BODY.email,
      name: SIGN_UP_BODY.name,
      email_verified: false,
    });
    expect(body.token).toBeTypeOf('string');
  });

  it('accepts pending signup without credentials or a session cookie', async () => {
    const harness = await createHarness(auth => ({
      hooks: { ...auth.hooks, signUp: async () => ({ ok: true, value: { status: 'verification_required' } }) },
      config: auth.config,
    }));

    const response = await signUp(harness);

    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ status: 'verification_required' });
    expect(parseCredentialHeaders(response.headers)).toBeNull();
    expect(response.headers.getSetCookie()).toEqual([]);
  });

  it('emits the full credential header contract', async () => {
    const harness = await createHarness();

    const response = await signUp(harness);

    const credentials = parseCredentialHeaders(response.headers);
    expect(credentials).not.toBeNull();
    expect(credentials?.authToken.split('.')).toHaveLength(3);
    expect(credentials?.sessionToken).toBeTypeOf('string');
    expect(credentials?.authTokenExpiresInSeconds).toBeGreaterThan(0);
    expect(credentials?.sessionUpdateAgeSeconds).toBeGreaterThan(0);
  });

  it('maps a duplicate email onto 409 with the upstream code', async () => {
    const harness = await createHarness();
    await signUp(harness);

    const response = await signUp(harness);

    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ code: 'USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL' });
  });

  it.each([
    ['a malformed email', { ...SIGN_UP_BODY, email: 'not-an-email' }, 'email'],
    ['a short password', { ...SIGN_UP_BODY, password: 'short' }, 'password'],
    ['a single-word name', { ...SIGN_UP_BODY, name: 'John' }, 'name'],
    ['a padded name', { ...SIGN_UP_BODY, name: ' John Doe ' }, 'name'],
  ])('rejects %s with a field-level validation issue', async (_label, body, field) => {
    const harness = await createHarness();

    const response = await signUp(harness, body);

    expect(response.status).toBe(400);
    const payload = await response.json();
    expect(payload.code).toBe('INVALID_PAYLOAD');
    expect(payload.context.validations.some((issue: { path: string[] }) => issue.path.includes(field))).toBe(true);
  });

  it('puts the request id on the error response', async () => {
    const harness = await createHarness();

    const response = await signUp(harness, { ...SIGN_UP_BODY, email: 'nope' });

    expect(response.headers.get('Request-Id')).toBe('test-request-id');
  });
});

describe('sign in', () => {
  it('returns 200 and fresh credentials for valid credentials', async () => {
    const harness = await createHarness();
    await signUp(harness);

    const response = await harness.request(
      '/sign-in/email',
      jsonInit({ email: SIGN_UP_BODY.email, password: SIGN_UP_BODY.password }),
    );

    expect(response.status).toBe(200);
    expect(parseCredentialHeaders(response.headers)).not.toBeNull();
  });

  it('maps a pending account onto 403', async () => {
    const harness = await createHarness(auth => ({
      hooks: {
        ...auth.hooks,
        signIn: async () => ({ ok: false, error: { code: 'EMAIL_NOT_VERIFIED', message: 'Verify your email' } }),
      },
      config: auth.config,
    }));

    const response = await harness.request(
      '/sign-in/email',
      jsonInit({ email: SIGN_UP_BODY.email, password: SIGN_UP_BODY.password }),
    );

    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ code: 'EMAIL_NOT_VERIFIED' });
    expect(parseCredentialHeaders(response.headers)).toBeNull();
  });

  it('maps bad credentials onto 401', async () => {
    const harness = await createHarness();
    await signUp(harness);

    const response = await harness.request(
      '/sign-in/email',
      jsonInit({ email: SIGN_UP_BODY.email, password: 'WrongPassword1!' }),
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: 'INVALID_EMAIL_OR_PASSWORD' });
  });
});

describe('session', () => {
  let harness: Harness;
  let credentials: ReturnType<typeof parseCredentialHeaders>;

  beforeEach(async () => {
    harness = await createHarness();
    credentials = parseCredentialHeaders((await signUp(harness)).headers);
  });

  it('resolves a session from a bearer JWT', async () => {
    const response = await harness.request('/session', {
      headers: { Authorization: `Bearer ${credentials?.authToken}` },
    });

    expect(response.status).toBe(200);
    expect((await response.json()).user.email).toBe(SIGN_UP_BODY.email);
  });

  it('resolves a session from the session cookie', async () => {
    const response = await harness.request('/session', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${credentials?.sessionToken}` },
    });

    expect(response.status).toBe(200);
    expect((await response.json()).user.email).toBe(SIGN_UP_BODY.email);
  });

  it('falls back to the session hook when the bearer token is opaque rather than a JWT', async () => {
    const response = await harness.request('/session', {
      headers: { Authorization: `Bearer ${credentials?.sessionToken}` },
    });

    expect(response.status).toBe(200);
  });

  it('does not load verification keys when resolving an opaque session bearer', async () => {
    const verificationKeys = vi.spyOn(harness.auth.hooks, 'verificationKeys');

    const response = await harness.request('/session', {
      headers: { Authorization: `Bearer ${credentials?.sessionToken}` },
    });

    expect(response.status).toBe(200);
    expect(verificationKeys).not.toHaveBeenCalled();
  });

  it('rejects an unauthenticated request with 401', async () => {
    const response = await harness.request('/session');

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: 'SESSION_NOT_FOUND' });
  });

  it('accepts a token that predates the session claims, falling back to exp and iat', async () => {
    const [sessionToken] = [...harness.auth.store.sessions.keys()];
    const legacyToken = await harness.auth.store.signToken(sessionToken ?? '', {
      claims: { sessionExpiresAt: undefined, sessionCreatedAt: undefined, sessionUpdatedAt: undefined },
    });

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${legacyToken}` } });

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.session.expires_at).toBeTypeOf('string');
    expect(body.session.created_at).toBeTypeOf('string');
  });

  it('rejects a JWT whose payload is missing required claims', async () => {
    const [sessionToken] = [...harness.auth.store.sessions.keys()];
    const brokenToken = await harness.auth.store.signToken(sessionToken ?? '', { claims: { email: 42 } });

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${brokenToken}` } });

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: 'INVALID_JWT_PAYLOAD' });
  });
});

describe('token', () => {
  it('issues a token and re-emits the credential headers', async () => {
    const harness = await createHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);

    const response = await harness.request('/token', {
      headers: { Authorization: `Bearer ${credentials?.sessionToken}` },
    });

    expect(response.status).toBe(200);
    expect((await response.json()).token.split('.')).toHaveLength(3);
    expect(response.headers.get(AUTH_HEADER_NAMES.sessionToken)).toBe(credentials?.sessionToken);
  });

  it('rejects an unknown session with 401', async () => {
    const harness = await createHarness();

    const response = await harness.request('/token', { headers: { Authorization: 'Bearer nope' } });

    expect(response.status).toBe(401);
  });
});

describe('sign out', () => {
  it('preserves the provider content type and multiple cookies while returning JSON', async () => {
    const harness = await createHarness();
    const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'X-Provider': 'auth' });
    headers.append('Set-Cookie', 'session=; Max-Age=0; Path=/');
    headers.append('Set-Cookie', 'refresh=; Max-Age=0; Path=/');
    vi.spyOn(harness.auth.hooks, 'signOut').mockResolvedValue({ ok: true, value: { headers } });

    const response = await harness.request('/sign-out', { method: 'POST' });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({});
    expect(response.headers.get('Content-Type')).toBe('application/json; charset=utf-8');
    expect(response.headers.get('X-Provider')).toBe('auth');
    expect(response.headers.getSetCookie()).toEqual(['session=; Max-Age=0; Path=/', 'refresh=; Max-Age=0; Path=/']);
  });

  it('forwards the headers the hook returned, so a cookie session actually ends', async () => {
    const harness = await createHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);

    const response = await harness.request('/sign-out', {
      method: 'POST',
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${credentials?.sessionToken}` },
    });

    expect(response.status).toBe(200);
    expect(response.headers.get('set-cookie')).toContain(`${SESSION_COOKIE_NAME}=`);
  });

  it('succeeds with no active session', async () => {
    const harness = await createHarness();

    const response = await harness.request('/sign-out', { method: 'POST' });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({});
  });

  it('invalidates the session', async () => {
    const harness = await createHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);
    const authHeaders = { Cookie: `${SESSION_COOKIE_NAME}=${credentials?.sessionToken}` };

    const signOutResponse = await harness.request('/sign-out', { method: 'POST', headers: authHeaders });
    expect(signOutResponse.status).toBe(200);

    const sessionResponse = await harness.request('/session', { headers: authHeaders });
    expect(sessionResponse.status).toBe(401);
  });
});

describe('jwks', () => {
  it('serves the document produced by the hook', async () => {
    const harness = await createHarness();

    const response = await harness.request('/jwks');

    expect(response.status).toBe(200);
    expect((await response.json()).keys).toHaveLength(1);
  });
});

describe('session extras', () => {
  const PreferencesSchema = z.strictObject({
    preferred_currency: z.string(),
    has_preferred_currency_preference: z.boolean(),
  });

  async function createExtrasHarness(): Promise<Harness & { resolveCalls: string[] }> {
    const resolveCalls: string[] = [];
    const auth = await createInMemoryAuth();
    const sessionExtras: SessionExtras<typeof PreferencesSchema> = {
      schema: PreferencesSchema,
      resolve: async (_c, { userId }) => {
        resolveCalls.push(userId);

        return { preferred_currency: 'EUR', has_preferred_currency_preference: true };
      },
    };
    const module = createAuthModule({
      hooks: auth.hooks,
      config: auth.config,
      requestId: () => 'test-request-id',
      sessionExtras,
      extraRoutes: (_router, { getSession }) => {
        expectTypeOf<ReturnType<typeof getSession>['user']['preferred_currency']>().toEqualTypeOf<string>();
      },
    });

    type User = ReturnType<typeof module.getSession>['user'];
    expectTypeOf<User['has_preferred_currency_preference']>().toEqualTypeOf<boolean>();
    expectTypeOf<User['email']>().toEqualTypeOf<string>();

    const app = new StandardOpenAPIHono<AuthHonoEnv>();
    app.route(BASE_PATH, module.router);

    return {
      app,
      auth,
      resolveCalls,
      request: (path, init) => Promise.resolve(app.request(new Request(`${ORIGIN}${BASE_PATH}${path}`, init))),
    };
  }

  it('folds extras into the sign-up response', async () => {
    const harness = await createExtrasHarness();

    const body = await (await signUp(harness)).json();

    expect(body.user).toMatchObject({ preferred_currency: 'EUR', has_preferred_currency_preference: true });
  });

  it('folds extras into a JWT-authenticated session lookup', async () => {
    const harness = await createExtrasHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);

    const response = await harness.request('/session', {
      headers: { Authorization: `Bearer ${credentials?.authToken}` },
    });

    expect(response.status).toBe(200);
    expect((await response.json()).user).toMatchObject({
      preferred_currency: 'EUR',
      has_preferred_currency_preference: true,
    });
  });

  it('folds extras into a cookie-authenticated session lookup', async () => {
    const harness = await createExtrasHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);

    const response = await harness.request('/session', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${credentials?.sessionToken}` },
    });

    expect((await response.json()).user).toMatchObject({ preferred_currency: 'EUR' });
  });

  it('resolves extras once per session lookup', async () => {
    const harness = await createExtrasHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);
    harness.resolveCalls.length = 0;

    await harness.request('/session', { headers: { Authorization: `Bearer ${credentials?.authToken}` } });

    expect(harness.resolveCalls).toHaveLength(1);
  });

  it('publishes the extras alongside the base user schema in the OpenAPI document', async () => {
    const harness = await createExtrasHarness();
    harness.app.doc('/spec.json', { openapi: '3.1.0', info: { title: 'Test', version: '1' } });

    const spec = await (await harness.app.request(`${ORIGIN}/spec.json`)).json();
    const signUpResponseSchema =
      spec.paths[`${BASE_PATH}/sign-up/email`].post.responses['201'].content['application/json'].schema;

    expect(Object.keys(spec.components.schemas.UserSchema.properties)).not.toContain('preferred_currency');
    expect(signUpResponseSchema.allOf[1].properties.user.properties).toMatchObject({
      preferred_currency: expect.anything(),
      has_preferred_currency_preference: expect.anything(),
    });
  });
});

function isString<T>(value: T): value is T & string {
  return typeof value === 'string';
}

/** Checks that `value` is an object with every one of `keys` present as a string property. */
function isRecordOfStrings<T>(value: T, keys: readonly string[]): value is T & Record<string, string> {
  if (!(value instanceof Object)) {
    return false;
  }

  const entries = new Map(Object.entries(value));

  return keys.every(key => isString(entries.get(key)));
}

describe('session extras from a non-Zod Standard Schema library', () => {
  function standardObjectSchema(
    properties: Record<string, { type: string }>,
  ): StandardSchemaV1<unknown, Record<string, string>> & StandardJSONSchemaV1<unknown, Record<string, string>> {
    const keys = Object.keys(properties);

    return {
      '~standard': {
        jsonSchema: {
          input: () => ({ properties, required: keys, type: 'object' }),
          output: () => ({ properties, required: keys, type: 'object' }),
        },
        validate: value =>
          isRecordOfStrings(value, keys)
            ? { value }
            : { issues: [{ message: `Expected an object with string properties: ${keys.join(', ')}` }] },
        vendor: 'hand-rolled',
        version: 1 as const,
      },
    };
  }

  it('validates a plain object against its declared string properties', () => {
    const schema = standardObjectSchema({ nickname: { type: 'string' } });

    expect(schema['~standard'].validate({ nickname: 'Ada' })).toEqual({ value: { nickname: 'Ada' } });
    expect(schema['~standard'].validate({ nickname: 42 })).toMatchObject({
      issues: [{ message: expect.stringContaining('nickname') }],
    });
    expect(schema['~standard'].validate(null)).toMatchObject({ issues: [{ message: expect.any(String) }] });
  });

  it.each([standardObjectSchema({ nickname: { type: 'string' } }), z.strictObject({ nickname: z.string() })])(
    'composes session extensions independently',
    async NicknameSchema => {
      const auth = await createInMemoryAuth();
      const module = createAuthModule({
        hooks: auth.hooks,
        config: auth.config,
        sessionExtras: {
          schema: NicknameSchema,
          resolve: async () => ({ nickname: 'Ada' }),
        },
      });

      const app = new StandardOpenAPIHono<AuthHonoEnv>();
      app.route(BASE_PATH, module.router);
      app.doc('/spec.json', { openapi: '3.1.0', info: { title: 'Test', version: '1' } });

      const response = await app.request(new Request(`${ORIGIN}${BASE_PATH}/sign-up/email`, jsonInit(SIGN_UP_BODY)));
      const body = await response.json();
      expect(body.user).toMatchObject({ nickname: 'Ada' });
      const contract = module.schemas.AuthResponseSchema['~standard'];
      expect(await contract.validate(body)).toMatchObject({ value: { user: { nickname: 'Ada' } } });
      expect(await contract.validate({ ...body, user: { ...body.user, nickname: 42 } })).toMatchObject({
        issues: [{ path: expect.arrayContaining(['user']) }],
      });
      expect(contract.jsonSchema.output({ target: 'draft-2020-12' })).toHaveProperty('allOf');

      const spec = await (await app.request(`${ORIGIN}/spec.json`)).json();
      const signUpResponseSchema =
        spec.paths[`${BASE_PATH}/sign-up/email`].post.responses['201'].content['application/json'].schema;
      expect(signUpResponseSchema.allOf[1].properties.user.properties).toMatchObject({ nickname: { type: 'string' } });
    },
  );
});

describe('consumer-supplied router', () => {
  it("uses the consumer's defaultHook for validation failures", async () => {
    const auth = await createInMemoryAuth();
    const router = new StandardOpenAPIHono<AuthHonoEnv>({
      defaultHook: (result, c) => {
        if (result.success) {
          return;
        }

        return c.json({ message: 'App envelope', issues: result.error.length }, 422);
      },
    });
    const module = createAuthModule({
      hooks: auth.hooks,
      config: auth.config,
      router,
    });
    const app = new StandardOpenAPIHono<AuthHonoEnv>();
    app.route(BASE_PATH, module.router);

    const response = await app.request(
      new Request(`${ORIGIN}${BASE_PATH}/sign-up/email`, jsonInit({ ...SIGN_UP_BODY, email: 'nope' })),
    );

    expect(response.status).toBe(422);
    expect(await response.json()).toMatchObject({ message: 'App envelope' });
  });

  it('returns the same router instance it was given', async () => {
    const auth = await createInMemoryAuth();
    const router = new StandardOpenAPIHono<AuthHonoEnv>();

    expect(createAuthModule({ hooks: auth.hooks, config: auth.config, router }).router).toBe(router);
  });
});

describe('extra routes', () => {
  it('mounts app-owned routes with the package schemas and middleware', async () => {
    const auth = await createInMemoryAuth();
    const module = createAuthModule({
      hooks: auth.hooks,
      config: auth.config,
      extraRoutes: (router, deps) => {
        router.get('/whoami', deps.requireSessionMiddleware, c => c.json({ id: deps.getSession(c).user.id }));
      },
    });

    const app = new StandardOpenAPIHono<AuthHonoEnv>();
    app.route(BASE_PATH, module.router);
    const signUpResponse = await app.request(
      new Request(`${ORIGIN}${BASE_PATH}/sign-up/email`, jsonInit(SIGN_UP_BODY)),
    );
    const credentials = parseCredentialHeaders(signUpResponse.headers);

    const response = await app.request(
      new Request(`${ORIGIN}${BASE_PATH}/whoami`, {
        headers: { Authorization: `Bearer ${credentials?.authToken}` },
      }),
    );

    expect(response.status).toBe(200);
    expect((await response.json()).id).toBeTypeOf('string');
  });
});

describe('provider failures', () => {
  it.each(['/token', '/session'])('preserves server failures from %s without invalidating the session', async path => {
    const harness = await createHarness();
    const credentials = parseCredentialHeaders((await signUp(harness)).headers);
    const providerFailure = {
      ok: false,
      error: {
        code: 'SIGNING_UNAVAILABLE',
        message: 'Authentication temporarily unavailable',
        headers: new Headers({ 'Retry-After': '30' }),
      },
    } as const;
    vi.spyOn(harness.auth.hooks, 'issueToken').mockResolvedValueOnce(providerFailure);
    vi.spyOn(harness.auth.hooks, 'getSession').mockResolvedValueOnce(providerFailure);

    const response = await harness.request(path, { headers: { Authorization: `Bearer ${credentials?.sessionToken}` } });

    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({
      code: 'SIGNING_UNAVAILABLE',
      message: 'Authentication temporarily unavailable',
    });
    expect(response.headers.get('Retry-After')).toBe('30');
    expect(response.headers.get('Request-Id')).toBe('test-request-id');
    expect(harness.auth.store.sessions.has(credentials?.sessionToken ?? '')).toBe(true);
  });

  it.each(['/token', '/session'])('honors a configured authorization failure from %s', async path => {
    const harness = await createHarness(auth => ({
      hooks: auth.hooks,
      config: { ...auth.config, errorStatuses: { SESSION_REVOKED: 401 } },
    }));
    const providerFailure = { ok: false, error: { code: 'SESSION_REVOKED', message: 'Unauthorized' } } as const;
    vi.spyOn(harness.auth.hooks, 'issueToken').mockResolvedValueOnce(providerFailure);
    vi.spyOn(harness.auth.hooks, 'getSession').mockResolvedValueOnce(providerFailure);

    const response = await harness.request(path);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ code: 'SESSION_REVOKED', message: 'Unauthorized' });
  });

  it('documents server failures on all authentication operations', async () => {
    const harness = await createHarness();
    harness.app.doc('/spec.json', { openapi: '3.1.0', info: { title: 'Test', version: '1' } });

    const spec = await (await harness.app.request(`${ORIGIN}/spec.json`)).json();

    expect(spec.paths[`${BASE_PATH}/sign-in/email`].post.responses['500'].content['application/json']).toBeDefined();
    expect(spec.paths[`${BASE_PATH}/sign-up/email`].post.responses['500'].content['application/json']).toBeDefined();
    expect(spec.paths[`${BASE_PATH}/sign-out`].post.responses['500'].content['application/json']).toBeDefined();
    expect(spec.paths[`${BASE_PATH}/session`].get.responses['500'].content['application/json']).toBeDefined();
    expect(spec.paths[`${BASE_PATH}/token`].get.responses['500'].content['application/json']).toBeDefined();
  });
});
