import type { ActiveSession, VerifiedBearerJwtClaims, AuthSessionResponse } from '@kamaalio/kamaal-auth-core';

export const AUTH_SESSION_CONTEXT_KEY = 'kamaalAuthSession';

/** Hono `Variables` contribution. Apps mixing this router into their own env should intersect with this. */
export interface AuthVariables {
  kamaalAuthClaims?: VerifiedBearerJwtClaims;
  kamaalAuthActiveSession?: ActiveSession;
  kamaalAuthFeatures?: ReadonlySet<string>;
  [AUTH_SESSION_CONTEXT_KEY]?: AuthSessionResponse;
}

export interface AuthHonoEnv {
  Variables: AuthVariables;
}
