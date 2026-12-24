import { AsyncLocalStorage } from 'node:async_hooks';
import { features as createFeatures, type FeatureDefinition } from '@kamaalio/better-auth-features';
import {
  createAuthPolicy,
  type AuthConfig,
  type VerificationKeys,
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
import type { DBFieldAttribute } from 'better-auth/db';
import { makeSignature } from 'better-auth/crypto';
import { bearer, jwt } from 'better-auth/plugins';
import { z } from 'zod';

interface FeatureState {
  ids?: ReadonlySet<string>;
}

const KEY_CACHE_MS = 30_000;
const assignments = z.array(z.string());
const storedAssignments = z.union([assignments, z.string().transform(value => assignments.parse(JSON.parse(value)))]);

type Definitions = readonly [FeatureDefinition, ...FeatureDefinition[]];

export interface BetterAuthIntegrationOptions<T extends Definitions = Definitions> {
  features?: T;
  config: AuthConfig;
  database: NonNullable<BetterAuthOptions['database']>;
  secret: string;
  baseURL?: string;
  appleRepository?: AppleIdentityRepository;
  emailAndPassword?: BetterAuthOptions['emailAndPassword'];
}
const method = z.enum(SignInMethod);
function binding(session: { id: string }) {
  const fields = z.object({ signInMethod: method.nullish() }).parse(session);
  return {
    ...(fields.signInMethod && { signInMethod: fields.signInMethod }),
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
function configureFeatures<const T extends Definitions>(features: T) {
  const plugin = createFeatures<T>(features);
  const capture = new AsyncLocalStorage<FeatureState>();
  // Better Auth strips private fields from getSession. Observe the joined field
  // before serialization and isolate concurrent lookups without exposing it.
  const transform: NonNullable<DBFieldAttribute['transform']> = {
    output(value) {
      const state = capture.getStore();
      if (state) {
        state.ids = plugin.resolveFeatures(storedAssignments.parse(value));
      }
      return value;
    },
  };
  const field: DBFieldAttribute = plugin.schema.user.fields.enabledFeatures;
  field.transform = transform;
  return { plugin, capture };
}

export function createBetterAuthIntegration<const T extends Definitions = never>({
  features,
  config,
  database,
  secret,
  baseURL = config.jwt.issuer,
  appleRepository,
  emailAndPassword,
}: BetterAuthIntegrationOptions<T>) {
  const featureSupport = features && configureFeatures(features);
  const plugin = featureSupport?.plugin;
  const capture = featureSupport?.capture;

  const { methods } = createAuthPolicy(config);
  const auth = betterAuth({
    database,
    secret,
    baseURL,
    basePath: config.basePath,
    logger: { disabled: true },
    trustedOrigins: [...config.trustedOrigins],
    advanced: {
      ...(plugin && { database: { joins: true } }),
      ipAddress: { ipAddressHeaders: [...(config.trustedClientIpHeaders ?? [])] },
    },
    emailAndPassword: { ...emailAndPassword, enabled: methods.includes(SignInMethod.Email) },
    session: {
      expiresIn: config.session.expiresInSeconds,
      updateAge: config.session.updateAgeSeconds,
      additionalFields: {
        signInMethod: { type: 'string', required: false, input: false, defaultValue: SignInMethod.Email },
      },
    },
    plugins: [
      ...(plugin ? [plugin] : []),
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
  let cached: { jwks: VerificationKeys; until: number } | undefined;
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
      const read = () => auth.api.getSession({ headers: c.headers });
      const state: FeatureState = {};
      const result = capture ? await capture.run(state, read) : await read();
      return {
        ok: true,
        value: result
          ? {
              user: result.user,
              ...(state.ids && { enabledFeatures: state.ids }),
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
    async verificationKeys(_, kid) {
      const now = Date.now();
      if (kid && cached && now < cached.until && cached.jwks.keys.some(key => key.kid === kid)) {
        return cached.jwks;
      }
      const response = await call('/jwks', new Headers());
      if (!response.ok) {
        throw new Error('Could not load Better Auth public keys');
      }
      const jwks = z
        .object({ keys: z.array(z.object({ kty: z.string() }).loose()).nonempty() })
        .parse(await response.json());
      cached = { jwks, until: now + KEY_CACHE_MS };
      return jwks;
    },
  };
  if (plugin) {
    hooks.validateVerifiedSession = async (_, { sid }) => {
      const { adapter } = await auth.$context;
      const row = await adapter.findOne<{
        id: string;
        userId: string;
        expiresAt: Date;
        user: { id: string; enabledFeatures: string[] } | null;
      }>({
        model: 'session',
        where: [{ field: 'id', value: sid }],
        join: { user: true },
      });
      if (!row?.user || row.user.id !== row.userId) {
        return null;
      }
      return {
        id: row.id,
        userId: row.userId,
        expiresAt: row.expiresAt,
        enabledFeatures: plugin.resolveFeatures(assignments.parse(row.user.enabledFeatures)),
      };
    };
  } else if (config.jwt.verification?.strategy === 'local') {
    hooks.validateVerifiedSession = async (_, { sid }) => {
      const { adapter } = await auth.$context;
      return adapter.findOne<{ id: string; userId: string; expiresAt: Date }>({
        model: 'session',
        where: [{ field: 'id', value: sid }],
        select: ['id', 'userId', 'expiresAt'],
      });
    };
  }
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
        { signInMethod: SignInMethod.Apple },
        true,
      );
      return authenticated(
        plugin ? userSchema.parse(user) : user,
        encodeURIComponent(session.token + '.' + (await makeSignature(session.token, context.secret))),
      );
    };
  }
  function featureIsEnabled(
    c: { get(key: 'kamaalAuthFeatures'): ReadonlySet<string> | undefined },
    id: T[number]['id'],
  ) {
    return c.get('kamaalAuthFeatures')?.has(id) ?? false;
  }
  return { config, hooks, auth, featureIsEnabled };
}
