import { DatabaseSync } from 'node:sqlite';
import { ONE_DAY_IN_SECONDS, type AuthConfig } from '@kamaalio/kamaal-auth-core';
import { createBetterAuthIntegration, type BetterAuthIntegrationOptions } from '@kamaalio/kamaal-auth-better-auth';
import { getMigrations } from 'better-auth/db/migration';
export const ISSUER = 'http://kamaal-auth.test';
export const BASE_PATH = '/app-api/auth';
export const SESSION_EXPIRES_IN_SECONDS = ONE_DAY_IN_SECONDS * 30;
export const SESSION_UPDATE_AGE_SECONDS = ONE_DAY_IN_SECONDS;
export const JWT_EXPIRES_IN_SECONDS = ONE_DAY_IN_SECONDS * 7;
export const SESSION_COOKIE_NAME = 'better-auth.session_token';

export type BetterAuthTestInstance = Awaited<ReturnType<typeof createBetterAuthTestInstance<never>>>;
export async function createBetterAuthTestInstance<
  const T extends NonNullable<BetterAuthIntegrationOptions['features']> = never,
>(features?: T) {
  const db = new DatabaseSync(':memory:');
  const config: AuthConfig = {
    basePath: BASE_PATH,
    trustedOrigins: ['kamaal-auth-test://'],
    session: { expiresInSeconds: SESSION_EXPIRES_IN_SECONDS, updateAgeSeconds: SESSION_UPDATE_AGE_SECONDS },
    jwt: {
      issuer: ISSUER,
      audience: ISSUER,
      expiresInSeconds: JWT_EXPIRES_IN_SECONDS,
      jwksUrl: new URL(`${BASE_PATH}/jwks`, ISSUER),
    },
    isTest: true,
  };

  const integration = createBetterAuthIntegration({ features, database: db, config, secret: crypto.randomUUID() });
  await (await getMigrations(integration.auth.options)).runMigrations();
  return { ...integration, db, close: () => db.close() };
}
