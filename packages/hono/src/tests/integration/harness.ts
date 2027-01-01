import { noopAuthLogger, type AuthLogger } from '@kamaalio/kamaal-auth-core';
import { StandardOpenAPIHono } from '@kamaalio/hono-standard-openapi';

import { createAuthModule } from '../../factory.js';
import type { AuthHonoEnv } from '../../env.js';
import { BASE_PATH, ISSUER, type BetterAuthTestInstance, createBetterAuthTestInstance } from './better-auth-harness.js';

export interface IntegrationHarness {
  app: StandardOpenAPIHono<AuthHonoEnv>;
  instance: BetterAuthTestInstance;
  request: (path: string, init?: RequestInit) => Promise<Response>;
  close: () => void;
}

/** Mounts kamaal-auth against a real better-auth instance backed by an in-memory SQLite database. */
export async function createIntegrationHarness(logger: AuthLogger = noopAuthLogger): Promise<IntegrationHarness> {
  const instance = await createBetterAuthTestInstance();

  const module = createAuthModule({
    extraRoutes(router, { verifyBearerJwt }) {
      router.get('/claims', async c => {
        const claims = await verifyBearerJwt(c);
        return c.json({ sub: claims.sub, sid: claims.sid });
      });
    },
    hooks: instance.hooks,
    config: instance.config,
    requestId: () => 'test-request-id',
    logger: () => logger,
  });

  const app = new StandardOpenAPIHono<AuthHonoEnv>();
  app.route(BASE_PATH, module.router);

  return {
    app,
    instance,
    request: (path, init) => Promise.resolve(app.request(new Request(`${ISSUER}${BASE_PATH}${path}`, init))),
    close: instance.close,
  };
}
