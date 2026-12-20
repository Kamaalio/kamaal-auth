import {
  createAuthPolicy,
  type AuthConfig,
  type EmailPasswordSignInInput,
  type AuthHooks,
  type AuthUser,
  type AppleIdentityRepository,
  AppleIdentityService,
  SignInMethod,
  authHookFailure,
  getCredentialKind,
} from '@kamaalio/kamaal-auth-core';
import { betterAuth, type BetterAuthOptions } from 'better-auth';
import { makeSignature } from 'better-auth/crypto';
import { bearer, jwt } from 'better-auth/plugins';
import { z } from 'zod';

export interface BetterAuthIntegrationOptions {
  config: AuthConfig;
  database: NonNullable<BetterAuthOptions['database']>;
  secret: string;
  baseURL?: string;
  appleRepository?: AppleIdentityRepository;
  emailAndPassword?: BetterAuthOptions['emailAndPassword'];
}
const method = z.enum(SignInMethod);
const policy = z.array(method).min(1);
function binding(session: { id: string }) {
  const fields = z.object({ signInMethod: method.nullish(), signInMethods: z.string().nullish() }).parse(session);
  return {
    ...(fields.signInMethod && { signInMethod: fields.signInMethod }),
    ...(fields.signInMethods != null && { signInMethods: policy.parse(JSON.parse(fields.signInMethods)) }),
  };
}
const userSchema = z.object({
  id: z.string(),
  email: z.email(),
  name: z.string(),
  emailVerified: z.boolean(),
  createdAt: z.coerce.date(),
});
const missing = { code: 'SESSION_NOT_FOUND', message: 'Session not found' };
async function failure(response: Response) {
  const body = z.object({ code: z.string(), message: z.string() }).safeParse(await response.json().catch(() => null));
  if (response.status === 429) {
    return { code: 'TOO_MANY_REQUESTS', message: 'Too many requests', headers: response.headers };
  }
  return response.status < 500 && body.success
    ? body.data
    : { code: 'AUTH_PROVIDER_ERROR', message: 'Authentication failed' };
}
export function createBetterAuthIntegration({
  config,
  database,
  secret,
  baseURL = config.jwt.issuer,
  appleRepository,
  emailAndPassword,
}: BetterAuthIntegrationOptions) {
  const { methods } = createAuthPolicy(config);
  const auth = betterAuth({
    database,
    secret,
    baseURL,
    basePath: config.basePath,
    logger: { disabled: true },
    trustedOrigins: [...config.trustedOrigins],
    advanced: { ipAddress: { ipAddressHeaders: [...(config.trustedClientIpHeaders ?? [])] } },
    emailAndPassword: { ...emailAndPassword, enabled: methods.includes(SignInMethod.Email) },
    session: {
      expiresIn: config.session.expiresInSeconds,
      updateAge: config.session.updateAgeSeconds,
      additionalFields: {
        signInMethod: { type: 'string', required: false, input: false, defaultValue: SignInMethod.Email },
        signInMethods: { type: 'string', required: false, input: false, defaultValue: JSON.stringify(methods) },
      },
    },
    plugins: [
      bearer(),
      jwt({
        jwt: {
          issuer: config.jwt.issuer,
          audience: config.jwt.audience,
          expirationTime: config.jwt.expiresInSeconds + 's',
          definePayload: ({ user, session }) => ({
            sid: session.id,
            ...binding(session),
            email: user.email,
            name: user.name,
            emailVerified: user.emailVerified,
            sessionExpiresAt: Math.floor(session.expiresAt.getTime() / 1000),
            sessionCreatedAt: Math.floor(session.createdAt.getTime() / 1000),
            sessionUpdatedAt: Math.floor(session.updatedAt.getTime() / 1000),
          }),
        },
      }),
    ],
  });
  function call(path: string, headers: Headers, body?: EmailPasswordSignInInput | Record<string, never>) {
    const forwarded = new Headers(headers);
    forwarded.delete('content-length');
    if (body) {
      forwarded.set('content-type', 'application/json');
    }
    return auth.handler(
      new Request(new URL(config.basePath + path, baseURL), {
        headers: forwarded,
        ...(body && { method: 'POST', body: JSON.stringify(body) }),
      }),
    );
  }
  async function authenticated(user: AuthUser, sessionToken: string) {
    const response = await call('/token', new Headers({ authorization: 'Bearer ' + sessionToken }));
    if (!response.ok) {
      return authHookFailure<never>(await failure(response));
    }
    const { token } = z.object({ token: z.string() }).parse(await response.json());
    return {
      ok: true as const,
      value: {
        user,
        credentials: {
          authToken: token,
          sessionToken,
          authTokenExpiresInSeconds: config.jwt.expiresInSeconds,
          sessionUpdateAgeSeconds: config.session.updateAgeSeconds,
        },
      },
    };
  }
  async function email(path: string, headers: Headers, input: EmailPasswordSignInInput) {
    const response = await call(path, headers, input);
    if (!response.ok) {
      return authHookFailure<never>(await failure(response));
    }
    const body = z.object({ user: userSchema, token: z.string().nullable() }).parse(await response.json());
    if (body.token === null) {
      return null;
    }
    const name = (await auth.$context).authCookies.sessionToken.name + '=';
    const cookie = response.headers.getSetCookie().find(value => value.startsWith(name));
    const token = cookie?.slice(name.length).split(';')[0];
    if (!token) {
      return authHookFailure<never>(missing);
    }
    return authenticated(body.user, token);
  }
  const hooks: AuthHooks = {
    async signUp(c, input) {
      return (
        (await email('/sign-up/email', c.headers, input)) ?? { ok: true, value: { status: 'verification_required' } }
      );
    },
    async signIn(c, input) {
      return (await email('/sign-in/email', c.headers, input)) ?? authHookFailure(missing);
    },
    async signOut(c) {
      if (getCredentialKind(c.headers) === 'bearer_jwt') {
        return authHookFailure(missing);
      }
      const response = await call('/sign-out', c.headers, {});
      return response.ok
        ? { ok: true, value: { headers: response.headers } }
        : authHookFailure(await failure(response));
    },
    async getSession(c) {
      const result = await auth.api.getSession({ headers: c.headers });
      return {
        ok: true,
        value: result
          ? {
              user: result.user,
              session: {
                expiresAt: result.session.expiresAt,
                createdAt: result.session.createdAt,
                updatedAt: result.session.updatedAt,
                ...binding(result.session),
              },
            }
          : null,
      };
    },
    async issueToken(c) {
      const response = await call('/token', c.headers);
      if (!response.ok) {
        return authHookFailure(response.status === 401 ? missing : await failure(response));
      }
      return { ok: true, value: z.object({ token: z.string() }).parse(await response.json()) };
    },
    jwks: c => call('/jwks', c.headers),
    async verificationKeys() {
      return z
        .object({ keys: z.array(z.object({ kty: z.string() }).loose()) })
        .parse(await (await call('/jwks', new Headers())).json());
    },
  };
  if (appleRepository && methods.includes(SignInMethod.Apple)) {
    const apple = new AppleIdentityService(appleRepository);
    hooks.signInWithApple = async (_, identity) => {
      const user = await apple.authenticate(identity);
      if (!user) {
        return authHookFailure(missing);
      }
      const context = await auth.$context;
      const session = await context.internalAdapter.createSession(
        user.id,
        false,
        { signInMethod: SignInMethod.Apple, signInMethods: JSON.stringify(methods) },
        true,
      );
      return authenticated(
        user,
        encodeURIComponent(session.token + '.' + (await makeSignature(session.token, context.secret))),
      );
    };
  }
  return { config, hooks, auth };
}
