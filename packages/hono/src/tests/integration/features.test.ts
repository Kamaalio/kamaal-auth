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
  const module = createAuthModule({ config, hooks });
  app.route(BASE_PATH, module.router);
  app.get('/claims', async c => {
    await module.verifyBearerJwt(c);
    return c.json({ features: c.get('kamaalAuthFeatures') ?? [] });
  });
  app.get('/private', module.requireSessionMiddleware, module.requireSessionMiddleware, c => {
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
      const result = await app.request(ISSUER + '/private', init);
      expect(await result.json()).toEqual({ enabled });
      expect(spy.mock.calls.filter(([sql]) => !sql.includes('"jwks"'))).toHaveLength(1);
      const session = await app.request(ISSUER + BASE_PATH + '/session', init);
      expect(session.status).toBe(200);
      expect(await session.text()).not.toMatch(/enabledFeatures|earlyAccess/);
    }
  };
  await check(false);
  const body = { email: payload.email, featureId: 'earlyAccess' } as const;
  await auth.api.assignFeature({ body });
  expect(db.prepare('SELECT enabledFeatures FROM user WHERE email = ?').get(payload.email)).toEqual({
    enabledFeatures: JSON.stringify([body.featureId]),
  });
  await check(true);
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
