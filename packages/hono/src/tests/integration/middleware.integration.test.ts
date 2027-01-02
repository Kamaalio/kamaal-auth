import { expect, it, vi, onTestFinished } from 'vitest';
import { z } from 'zod';
import { createAuthModule } from '../../factory.js';
import { createBetterAuthTestInstance, ISSUER, JWT_EXPIRES_IN_SECONDS } from './better-auth-harness.js';
import { jsonInit, validSignUpPayload } from './http.js';

it.each([true, false])('isolates authentication policies with features=%s', async enabled => {
  const instance = await createBetterAuthTestInstance(
    enabled ? [{ id: 'preview', title: 'Preview', description: 'Preview access' }] : undefined,
  );
  onTestFinished(instance.close);
  const { hooks, config, auth } = instance;
  const resolve = vi.fn(async () => ({ preview: true }));
  const { router } = createAuthModule({
    hooks,
    config,
    sessionExtras: { schema: z.object({ preview: z.boolean() }), resolve },
    extraRoutes(r, d) {
      r.get('/jwt', d.requireJwtMiddleware, c => c.json({ id: d.getVerifiedClaims(c).sub }));
      r.get('/active', d.requireActiveSessionMiddleware, d.requireActiveSessionMiddleware, c =>
        c.json({ id: d.getActiveSession(c).userId }),
      );
      r.get('/full', d.requireSessionMiddleware, c => c.json({ id: d.getSession(c).user.id }));
      r.get('/mixed', d.requireJwtMiddleware, d.requireActiveSessionMiddleware, c =>
        c.json({ id: d.getActiveSession(c).userId }),
      );
      r.get('/wrong', d.requireJwtMiddleware, c => c.json(d.getSession(c)));
    },
  });
  const payload = validSignUpPayload();
  const first = await router.request(ISSUER + '/sign-up/email', jsonInit(payload));
  const second = await router.request(
    ISSUER + '/sign-in/email',
    jsonInit({ email: payload.email, password: payload.password }),
  );
  const token = first.headers.get('set-auth-token') ?? '';
  const get = (path: string, jwt = token) =>
    router.request(ISSUER + path, { headers: { authorization: 'Bearer ' + jwt } });
  const find = vi.spyOn((await auth.$context).adapter, 'findOne');
  resolve.mockClear();
  const identity = await get('/jwt');
  expect(identity.status).toBe(200);
  const body = await identity.json();
  expect((await get('/wrong')).status).toBe(401);
  for (const path of ['/jwt', '/active']) {
    for (const invalid of ['bad.bad.bad', first.headers.get('set-session-token') ?? '']) {
      expect((await get(path, invalid)).status).toBe(401);
    }
  }
  const reads = () => find.mock.calls.map(([args]) => args).filter(args => args.model !== 'jwks');
  expect(reads()).toEqual([]);
  expect(await (await get('/active')).json()).toEqual(body);
  expect(reads()).toEqual([{ model: 'session', where: expect.any(Array), select: ['id', 'userId', 'expiresAt'] }]);
  expect(resolve).not.toHaveBeenCalled();
  find.mockClear();
  expect(await (await get('/full')).json()).toEqual(body);
  expect(reads()).toHaveLength(1);
  expect(reads()[0]?.select).toEqual(['id', 'userId', 'expiresAt']);
  expect(reads()[0]?.join).toEqual(enabled ? { user: true } : undefined);
  expect(resolve).toHaveBeenCalledTimes(1);
  expect(
    (
      await router.request(ISSUER + '/sign-out', {
        method: 'POST',
        headers: { authorization: 'Bearer ' + first.headers.get('set-session-token') },
      })
    ).status,
  ).toBe(200);
  expect((await get('/jwt')).status).toBe(200);
  expect((await get('/mixed')).status).toBe(401);
  expect((await get('/active')).status).toBe(401);
  const other = second.headers.get('set-auth-token') ?? '';
  expect((await get('/active', other)).status).toBe(200);
  const validate = vi.spyOn(hooks, 'validateActiveSession');
  for (const change of [{ id: 'other' }, { userId: 'other' }, { expiresAt: new Date(0) }]) {
    validate.mockImplementationOnce(async (_, { sid, sub }) => ({
      id: sid,
      userId: sub,
      expiresAt: new Date(Date.now() + 60000),
      ...change,
    }));
    expect((await get('/active', other)).status).toBe(401);
  }
  validate.mockRejectedValueOnce(new Error('offline'));
  expect((await get('/active', other)).status).toBe(401);
  validate.mockRestore();
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.advanceTimersByTime((JWT_EXPIRES_IN_SECONDS + 1) * 1000);
    for (const path of ['/jwt', '/active']) {
      expect((await get(path, other)).status).toBe(401);
    }
  } finally {
    vi.useRealTimers();
  }
  delete hooks.validateActiveSession;
  expect((await get('/active', other)).status).toBe(401);
});
