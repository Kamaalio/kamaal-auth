import { createAuthEngine, noopAuthLogger, type SessionExtras } from '@kamaalio/kamaal-auth-core';
import { z } from 'zod';
import { decodeJwt } from 'jose';
import { it, vi, expect, expectTypeOf } from 'vitest';
import { StandardOpenAPIHono } from '@kamaalio/hono-standard-openapi';
import { createAuthModule } from '../../factory.js';
import type { AuthHonoEnv } from '../../env.js';
import { createBetterAuthTestInstance, BASE_PATH, ISSUER } from './better-auth-harness.js';
import { jsonInit, validSignUpPayload } from './http.js';

it('loads private assignments with the live session for both credential types', async ({ onTestFinished }) => {
  const instance = await createBetterAuthTestInstance([
    { id: 'earlyAccess', title: 'Preview', description: 'Access to preview releases' },
  ]);
  onTestFinished(instance.close);
  const { auth, featureIsEnabled, db, config, hooks } = instance;
  const columns = db
    .prepare('PRAGMA table_info(session)')
    .all()
    .map(row => row.name);
  expect(columns).toContain('signInMethod');
  expect(columns).not.toContain('signInMethods');
  expectTypeOf(featureIsEnabled).parameter(1).toEqualTypeOf<'earlyAccess'>();
  const app = new StandardOpenAPIHono<AuthHonoEnv>();
  const schema = z.object({ preview: z.boolean() });
  const resolve = vi.fn<SessionExtras<typeof schema>['resolve']>(async (_, { enabledFeatures }) => ({
    preview: enabledFeatures.has('earlyAccess'),
  }));
  const options = { config, hooks, sessionExtras: { schema, resolve } };
  const module = createAuthModule(options);
  const engine = createAuthEngine(options);
  function context(headers: HeadersInit) {
    const request = new Request(ISSUER, { headers });
    return { request, headers: request.headers, requestId: undefined, locals: undefined, logger: noopAuthLogger };
  }
  app.route(BASE_PATH, module.router);
  app.get('/claims', async c => {
    await module.verifyBearerJwt(c);
    return c.json({ features: c.get('kamaalAuthFeatures') ?? [] });
  });
  app.get('/private', module.requireSessionMiddleware, module.requireSessionMiddleware, c => {
    expect(module.getSession(c).user.preview).toBe(featureIsEnabled(c, 'earlyAccess'));
    return c.json({ enabled: featureIsEnabled(c, 'earlyAccess') });
  });
  const payload = validSignUpPayload();
  const response = await app.request(ISSUER + BASE_PATH + '/sign-up/email', jsonInit(payload));
  expect(response.ok).toBe(true);
  const credentials = ['set-session-token', 'set-auth-token'].map(key => ({
    headers: { authorization: 'Bearer ' + response.headers.get(key) },
  }));
  const spy = vi.spyOn(db, 'prepare');
  const check = async (enabled: boolean) => {
    for (const init of credentials) {
      spy.mockClear();
      resolve.mockClear();
      const result = await app.request(ISSUER + '/private', init);
      expect(await result.json()).toEqual({ enabled });
      expect(spy.mock.calls.filter(([sql]) => !sql.includes('"jwks"'))).toHaveLength(1);
      expect(resolve).toHaveBeenCalledTimes(1);
      spy.mockClear();
      const session = await app.request(ISSUER + BASE_PATH + '/session', init);
      expect(session.status).toBe(200);
      const raw = await session.text();
      expect(raw).not.toMatch(/enabledFeatures|earlyAccess/);
      expect(JSON.parse(raw)).toMatchObject({ user: { preview: enabled } });
      expect(await engine.resolveSession(context(init.headers))).toMatchObject({
        ok: true,
        value: { user: { preview: enabled } },
      });
      expect(resolve).toHaveBeenCalledTimes(3);
      expect(spy.mock.calls.filter(([sql]) => !sql.includes('"jwks"'))).toHaveLength(2);
    }
  };
  await check(false);
  const body = { email: payload.email, featureId: 'earlyAccess' } as const;
  await auth.api.assignFeature({ body });
  expect(db.prepare('SELECT enabledFeatures FROM user WHERE email = ?').get(payload.email)).toEqual({
    enabledFeatures: JSON.stringify([body.featureId]),
  });
  await check(true);
  const forceRefresh = () =>
    db.prepare('UPDATE session SET expiresAt = ?').run(new Date(Date.now() + 3600000).toISOString());
  forceRefresh();
  expect(await (await app.request(ISSUER + BASE_PATH + '/session', credentials[0])).json()).toMatchObject({
    user: { preview: true },
  });
  forceRefresh();
  expect(
    await engine.resolveSession(context({ authorization: 'Bearer ' + response.headers.get('set-session-token') })),
  ).toMatchObject({ ok: true, value: { user: { preview: true } } });
  expect(spy.mock.calls.filter(([sql]) => /update "session"/i.test(sql))).toHaveLength(2);
  const input = { email: payload.email, password: payload.password };
  const getSession = vi.spyOn(hooks, 'getSession');
  const handler = vi.spyOn(auth, 'handler');
  resolve.mockClear();
  spy.mockClear();
  const login = await app.request(ISSUER + BASE_PATH + '/sign-in/email', jsonInit(input));
  expect(await login.json()).toMatchObject({ user: { preview: true } });
  expect(await engine.signIn(context({}), input)).toMatchObject({
    ok: true,
    value: { body: { user: { preview: true } } },
  });
  expect(spy.mock.calls.filter(([sql]) => /select .*from "session"/i.test(sql))).toHaveLength(2);
  expect(getSession).not.toHaveBeenCalled();
  expect(handler.mock.calls.map(([request]) => new URL(request.url).pathname)).toEqual([
    BASE_PATH + '/sign-in/email',
    BASE_PATH + '/token',
    BASE_PATH + '/sign-in/email',
    BASE_PATH + '/token',
  ]);
  expect(resolve).toHaveBeenCalledTimes(2);
  const other = await app.request(ISSUER + BASE_PATH + '/sign-up/email', jsonInit(validSignUpPayload()));
  const results = await Promise.all(
    [response, other].map(async signup => {
      const headers = { authorization: 'Bearer ' + signup.headers.get('set-session-token') };
      return (await app.request(ISSUER + '/private', { headers })).json();
    }),
  );
  expect(results).toEqual([{ enabled: true }, { enabled: false }]);
  const claims = decodeJwt(response.headers.get('set-auth-token') ?? '');
  expect(claims).not.toHaveProperty('signInMethods');
  expect(claims).not.toHaveProperty('enabledFeatures');
  await auth.api.removeFeature({ body });
  await check(false);
  spy.mockClear();
  const [verified, current] = await Promise.all([
    app.request(ISSUER + '/claims', credentials[1]),
    app.request(ISSUER + '/private', credentials[1]),
  ]);
  expect(await verified.json()).toEqual({ features: [] });
  expect(await current.json()).toEqual({ enabled: false });
  expect(spy).toHaveBeenCalledTimes(1);
  await auth.api.revokeSessions({ headers: new Headers(credentials[0]?.headers) });
  for (const init of credentials) {
    expect((await app.request(ISSUER + '/private', init)).status).toBe(401);
  }
});
