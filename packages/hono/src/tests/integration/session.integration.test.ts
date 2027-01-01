import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SESSION_COOKIE_NAME } from './better-auth-harness.js';
import { createIntegrationHarness, type IntegrationHarness } from './harness.js';
import { jsonInit, validSignUpPayload } from './http.js';

/** better-auth's `session.token` column stores only the id portion of a signed `id.signature` cookie value. */
function rawSessionId(signedSessionToken: string): string {
  return signedSessionToken.split('.')[0] ?? signedSessionToken;
}

async function signUp(harness: IntegrationHarness) {
  const payload = validSignUpPayload();
  const response = await harness.request('/sign-up/email', jsonInit(payload));

  return {
    payload,
    authToken: response.headers.get('set-auth-token') ?? '',
    sessionToken: response.headers.get('set-session-token') ?? '',
  };
}

describe('session (real better-auth + SQLite)', () => {
  let harness: IntegrationHarness;
  const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

  beforeEach(async () => {
    vi.clearAllMocks();
    harness = await createIntegrationHarness(logger);
  });

  afterEach(() => {
    harness.close();
  });

  it('resolves a session from the bearer JWT, verified against the real JWKS better-auth persisted', async () => {
    const { payload, authToken } = await signUp(harness);

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${authToken}` } });

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.user.email).toBe(payload.email);
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'auth.jwt.verification', outcome: 'success' }),
      expect.any(String),
    );
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it('accepts the signed session bearer without warning that it is an invalid JWT', async () => {
    const { payload, sessionToken } = await signUp(harness);

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${sessionToken}` } });

    expect(response.status).toBe(200);
    expect((await response.json()).user.email).toBe(payload.email);
    expect(logger.warn).not.toHaveBeenCalled();
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'auth.session.lookup', outcome: 'success' }),
      expect.any(String),
    );
    expect(JSON.stringify(logger.info.mock.calls)).not.toContain(sessionToken);
  });

  it('accepts the unsigned session bearer without warning that it is an invalid JWT', async () => {
    const { sessionToken } = await signUp(harness);
    const token = rawSessionId(sessionToken);

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${token}` } });

    expect(response.status).toBe(200);
    expect(logger.warn).not.toHaveBeenCalled();
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'auth.session.lookup', outcome: 'success' }),
      expect.any(String),
    );
  });

  it('reports an unknown opaque bearer as a session failure without a JWT failure', async () => {
    const token = 'unknown-session.signature';

    const response = await harness.request('/session', { headers: { Authorization: `Bearer ${token}` } });

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: 'SESSION_NOT_FOUND' });
    expect(logger.warn).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        event: 'auth.session.lookup',
        outcome: 'failure',
        credential_kind: 'bearer_opaque',
        error_code: 'SESSION_NOT_FOUND',
      }),
      expect.any(String),
    );
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain(token);
  });

  it('still warns about verification failure for a malformed three-part JWT', async () => {
    const response = await harness.request('/session', { headers: { Authorization: 'Bearer invalid.jwt.token' } });

    expect(response.status).toBe(401);
    expect(logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'auth.jwt.verification', outcome: 'failure', credential_kind: 'bearer_jwt' }),
      expect.any(String),
    );
  });

  it('resolves a session from the session cookie, falling back to the getSession hook', async () => {
    const { payload, sessionToken } = await signUp(harness);

    const response = await harness.request('/session', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${sessionToken}` },
    });

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.user.email).toBe(payload.email);
  });

  it('rejects an unauthenticated request with 401', async () => {
    const response = await harness.request('/session');

    expect(response.status).toBe(401);
    const body = await response.json();
    expect(body.code).toBe('SESSION_NOT_FOUND');
  });

  it('reads keys once and skips storage on warm claims requests even after revocation', async () => {
    const { authToken, sessionToken } = await signUp(harness);
    const headers = { authorization: 'Bearer ' + authToken };
    const { db, hooks } = harness.instance;
    const lookup = vi.spyOn(hooks, 'validateVerifiedSession');
    const fallback = vi.spyOn(hooks, 'getSession');
    using prepare = vi.spyOn(db, 'prepare');
    const response = await harness.request('/claims', { headers });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ sub: expect.any(String), sid: expect.any(String) });
    expect(prepare).toHaveBeenCalledWith(expect.stringMatching(/jwks/i));
    prepare.mockClear();
    for (let i = 0; i < 100; i++) {
      expect((await harness.request('/claims', { headers })).status).toBe(200);
    }
    expect(prepare).not.toHaveBeenCalled();
    expect(lookup).not.toHaveBeenCalled();
    expect(fallback).not.toHaveBeenCalled();
    db.prepare('DELETE FROM session WHERE token = ?').run(rawSessionId(sessionToken));
    const [claims, session] = await Promise.all([
      harness.request('/claims', { headers }),
      harness.request('/session', { headers }),
    ]);
    expect(claims.status).toBe(200);
    expect(session.status).toBe(401);
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it.each(['/session', '/claims'])(
    'reloads persisted keys for a new kid and drops the retired key on %s',
    async path => {
      const { authToken, payload } = await signUp(harness);
      const status = async (token: string) =>
        (await harness.request(path, { headers: { authorization: 'Bearer ' + token } })).status;
      expect(await status(authToken)).toBe(200);
      harness.instance.db.prepare('DELETE FROM jwks').run();
      const response = await harness.request(
        '/sign-in/email',
        jsonInit({ email: payload.email, password: payload.password }),
      );
      expect(await status(response.headers.get('set-auth-token') ?? '')).toBe(200);
      expect(await status(authToken)).toBe(401);
    },
  );

  it('expires cached keys even when there is no new token', async () => {
    const { authToken } = await signUp(harness);
    const headers = { authorization: 'Bearer ' + authToken };
    expect((await harness.request('/session', { headers })).status).toBe(200);
    harness.instance.db.prepare('DELETE FROM jwks').run();
    const later = Date.now() + 31_000;
    using _clock = vi.spyOn(Date, 'now').mockReturnValue(later);
    expect((await harness.request('/session', { headers })).status).toBe(401);
  });

  it('rejects a local JWT after revocation even when the public key is cached', async () => {
    const { authToken, sessionToken } = await signUp(harness);
    const headers = { Authorization: `Bearer ${authToken}` };
    expect((await harness.request('/session', { headers })).status).toBe(200);
    harness.instance.db.prepare('DELETE FROM session WHERE token = ?').run(rawSessionId(sessionToken));
    expect((await harness.request('/session', { headers })).status).toBe(401);
  });

  it('rejects a cookie session once the underlying session row is gone, since that path re-checks it', async () => {
    const { sessionToken } = await signUp(harness);
    harness.instance.db.prepare('DELETE FROM session WHERE token = ?').run(rawSessionId(sessionToken));

    const response = await harness.request('/session', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${sessionToken}` },
    });

    expect(response.status).toBe(401);
  });
});

it('checks the verified session owner, expiry and revocation without enrichment', async () => {
  const harness = await createIntegrationHarness();
  try {
    const { authToken } = await signUp(harness);
    const lookup = vi.fn(async ({ sid, sub }: { sid: string; sub: string }) => ({
      id: sid,
      userId: sub,
      expiresAt: new Date(Date.now() + 60000),
    }));
    harness.instance.hooks.validateVerifiedSession = (_, claims) => lookup(claims);
    const status = async () =>
      (await harness.request('/session', { headers: { authorization: 'Bearer ' + authToken } })).status;
    expect(await status()).toBe(200);
    expect(lookup).toHaveBeenCalledTimes(1);
    const session = await lookup.mock.results[0]?.value;
    if (!session) {
      throw new Error('Missing verified claims');
    }
    lookup.mockResolvedValueOnce({ ...session, userId: 'other' });
    expect(await status()).toBe(401);
    lookup.mockResolvedValueOnce({ ...session, expiresAt: new Date(0) });
    expect(await status()).toBe(401);
    lookup.mockRejectedValueOnce(new Error('offline'));
    expect(await status()).toBe(401);
    harness.instance.hooks.validateVerifiedSession = async () => null;
    expect(await status()).toBe(401);
  } finally {
    harness.close();
  }
});
