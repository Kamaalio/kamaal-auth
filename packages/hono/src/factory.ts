import type { StandardJSONSchemaV1, StandardSchemaV1 } from '@standard-schema/spec';
import { StandardOpenAPIHono, allOf, objectSchema } from '@kamaalio/hono-standard-openapi';
import {
  AUTH_ROUTE_PATHS,
  type ActiveSession,
  type AuthConfig,
  STATUS_CODES,
  type AuthHookContext,
  type AuthHooks,
  type AuthLogger,
  type AuthOutcome,
  type AuthResponsePayload,
  type AuthSchemas,
  type AuthSessionResponse,
  type VerifiedBearerJwtClaims,
  type StatusCode,
  type AuthUser,
  DefaultErrorResponseSchema,
  DefaultValidationErrorResponseSchema,
  type EmailPasswordSignInInput,
  type EmailPasswordSignUpInput,
  type JsonValue,
  type SessionExtrasOptions,
  type SessionExtrasSchema,
  createAuthEngine,
  noopAuthLogger,
} from '@kamaalio/kamaal-auth-core';
import type { Context, MiddlewareHandler } from 'hono';
import { cloneRawRequest } from 'hono/request';

import { AUTH_SESSION_CONTEXT_KEY, type AuthHonoEnv } from './env.js';
import { AuthHttpError } from './errors.js';
import { buildAuthRoutes } from './routes.js';

type Contract<T> = StandardSchemaV1<unknown, T> & StandardJSONSchemaV1<unknown, T>;

type WithExtras<K extends 'AuthResponseSchema' | 'SessionResponseSchema', T> = StandardSchemaV1.InferOutput<
  AuthSchemas[K]
> & { user: T };

/** The same extras contract drives validation, inference and OpenAPI. */
export type ComposedAuthSchemas<T = Record<string, JsonValue>> = Omit<
  AuthSchemas,
  'AuthResponseSchema' | 'SessionResponseSchema'
> & {
  AuthResponseSchema: Contract<WithExtras<'AuthResponseSchema', T>>;
  SessionResponseSchema: Contract<WithExtras<'SessionResponseSchema', T>>;
};

export interface AuthRouteDeps<
  TLocals = unknown,
  E extends AuthHonoEnv = AuthHonoEnv,
  TExtras = Record<string, JsonValue>,
> {
  schemas: ComposedAuthSchemas<TExtras>;
  requireJwtMiddleware: MiddlewareHandler<E>;
  getVerifiedClaims: (c: Context<E>) => VerifiedBearerJwtClaims;
  requireActiveSessionMiddleware: MiddlewareHandler<E>;
  getActiveSession: (c: Context<E>) => ActiveSession;
  requireSessionMiddleware: MiddlewareHandler<E>;
  /** Verify signed claims only, without checking revocation or populating session context. */
  verifyBearerJwt: (c: Context<E>) => Promise<VerifiedBearerJwtClaims>;
  getSession: (c: Context<E>) => AuthSessionResponse<TExtras>;
  hookContext: (c: Context<E>) => Promise<AuthHookContext<TLocals>>;
  config: AuthConfig;
}

export type CreateAuthModuleOptions<
  TUser extends AuthUser,
  TSignUpInput extends EmailPasswordSignUpInput,
  TSignInInput extends EmailPasswordSignInInput,
  TExtrasSchema extends SessionExtrasSchema,
  TLocals,
  E extends AuthHonoEnv,
> = SessionExtrasOptions<TExtrasSchema, TLocals> & {
  hooks: AuthHooks<TUser, TSignUpInput, TSignInInput, TLocals>;
  config: AuthConfig;
  /**
   * Router to register the auth routes on.
   *
   * Supply the app's own router so its `defaultHook` — and therefore its validation-error envelope — governs these
   * routes too. Without one the package builds its own, which is only right for an app that has no factory of its own.
   */
  router?: StandardOpenAPIHono<E>;
  logger?: (c: Context<E>) => AuthLogger;
  /** Per-request state handed to every hook as `c.locals`. Its type flows through to the hooks. */
  locals?: (c: Context<E>) => TLocals;
  requestId?: (c: Context<E>) => string | undefined;
  /**
   * Payload schemas. Override when the corresponding hook input is wider than the package default, so the router
   * validates every field the hook expects. Any Standard Schema library works.
   */
  payloadSchemas?: {
    signUp: StandardSchemaV1<unknown, TSignUpInput>;
    signIn: StandardSchemaV1<unknown, TSignInInput>;
  };
  /** Mount app-owned routes on the same router, with the package's schemas and middleware handed back. */
  extraRoutes?: (
    router: StandardOpenAPIHono<E>,
    deps: AuthRouteDeps<TLocals, E, StandardSchemaV1.InferOutput<TExtrasSchema>>,
  ) => void;
};

export interface AuthModule<
  TLocals = unknown,
  E extends AuthHonoEnv = AuthHonoEnv,
  TExtras = Record<string, JsonValue>,
> {
  router: StandardOpenAPIHono<E>;
  requireJwtMiddleware: MiddlewareHandler<E>;
  getVerifiedClaims: (c: Context<E>) => VerifiedBearerJwtClaims;
  requireActiveSessionMiddleware: MiddlewareHandler<E>;
  getActiveSession: (c: Context<E>) => ActiveSession;
  requireSessionMiddleware: MiddlewareHandler<E>;
  /** Verify signed claims only, without checking revocation or populating session context. */
  verifyBearerJwt: (c: Context<E>) => Promise<VerifiedBearerJwtClaims>;
  getSession: (c: Context<E>) => AuthSessionResponse<TExtras>;
  hookContext: (c: Context<E>) => Promise<AuthHookContext<TLocals>>;
  schemas: ComposedAuthSchemas<TExtras>;
  config: AuthConfig;
}

/**
 * Mounts the auth routes on a Hono router.
 *
 * Everything this does is translation: a Hono `Context` becomes an `AuthHookContext`, an engine
 * `AuthResponsePayload` becomes a JSON response, and an engine `AuthError` becomes a thrown `AuthHttpError`. The
 * decisions all live in `@kamaalio/kamaal-auth-core`.
 */
export function createAuthModule<
  TUser extends AuthUser,
  TSignUpInput extends EmailPasswordSignUpInput,
  TSignInInput extends EmailPasswordSignInInput,
  TExtrasSchema extends SessionExtrasSchema,
  TLocals,
  E extends AuthHonoEnv = AuthHonoEnv,
>(
  options: CreateAuthModuleOptions<TUser, TSignUpInput, TSignInInput, TExtrasSchema, TLocals, E> & {
    locals: (c: Context<E>) => TLocals;
  },
): AuthModule<TLocals, E, StandardSchemaV1.InferOutput<TExtrasSchema>>;
export function createAuthModule<
  TUser extends AuthUser,
  TSignUpInput extends EmailPasswordSignUpInput,
  TSignInInput extends EmailPasswordSignInInput,
  TExtrasSchema extends SessionExtrasSchema = SessionExtrasSchema,
  E extends AuthHonoEnv = AuthHonoEnv,
>(
  options: CreateAuthModuleOptions<TUser, TSignUpInput, TSignInInput, TExtrasSchema, unknown, E>,
): AuthModule<unknown, E, StandardSchemaV1.InferOutput<TExtrasSchema>>;
export function createAuthModule<
  TUser extends AuthUser,
  TSignUpInput extends EmailPasswordSignUpInput,
  TSignInInput extends EmailPasswordSignInInput,
  E extends AuthHonoEnv,
>(
  options: CreateAuthModuleOptions<TUser, TSignUpInput, TSignInInput, SessionExtrasSchema, unknown, E>,
): AuthModule<unknown, E> {
  const engine =
    options.payloadSchemas != null
      ? createAuthEngine({
          hooks: options.hooks,
          config: options.config,
          payloadSchemas: options.payloadSchemas,
          sessionExtras: options.sessionExtras,
        })
      : createAuthEngine({ hooks: options.hooks, config: options.config, sessionExtras: options.sessionExtras });
  const { config } = engine;

  const sessionExtras = options.sessionExtras;
  function extensionSchema(source: SessionExtrasSchema) {
    const spec: StandardSchemaV1['~standard'] & Partial<StandardJSONSchemaV1['~standard']> = source['~standard'];
    function describe(side: 'input' | 'output', opts: StandardJSONSchemaV1.Options) {
      const doc = spec.jsonSchema?.[side](opts);
      if (!doc) {
        throw new TypeError('Session extras require JSON Schema for documentation');
      }
      const { additionalProperties: _closed, ...open } = doc;
      return open;
    }
    return {
      '~standard': {
        ...source['~standard'],
        jsonSchema: {
          input: (opts: StandardJSONSchemaV1.Options) => describe('input', opts),
          output: (opts: StandardJSONSchemaV1.Options) => describe('output', opts),
        },
        validate(value: StandardSchemaV1.InferInput<StandardSchemaV1>, opts?: StandardSchemaV1.Options) {
          const extras =
            value && value instanceof Object
              ? Object.fromEntries(
                  Object.entries(value).filter(([key]) => !Object.hasOwn(engine.schemas.UserSchema.shape, key)),
                )
              : value;
          return spec.validate(extras, opts);
        },
      },
    };
  }
  const schemas: ComposedAuthSchemas =
    sessionExtras == null
      ? engine.schemas
      : {
          ...engine.schemas,
          AuthResponseSchema: allOf([
            engine.schemas.AuthResponseSchema,
            objectSchema({ user: extensionSchema(sessionExtras.schema) }),
          ]),
          SessionResponseSchema: allOf([
            engine.schemas.SessionResponseSchema,
            objectSchema({ user: extensionSchema(sessionExtras.schema) }),
          ]),
        };

  const requestIdOf = (c: Context<E>) => options.requestId?.(c);
  const loggerOf = (c: Context<E>) => options.logger?.(c) ?? noopAuthLogger;

  async function hookContext(c: Context<E>): Promise<AuthHookContext<unknown>> {
    return {
      request: await cloneRawRequest(c.req),
      headers: c.req.raw.headers,
      requestId: requestIdOf(c),
      logger: loggerOf(c),
      locals: options.locals?.(c),
      setEnabledFeatures: ids => c.set('kamaalAuthFeatures', ids),
    };
  }

  /** The one place an engine failure turns into something Hono unwinds on. */
  function unwrap<T>(outcome: AuthOutcome<T>): T {
    if (!outcome.ok) {
      throw new AuthHttpError(outcome.error);
    }

    return outcome.value;
  }

  async function verifyBearerJwt(c: Context<E>) {
    return unwrap(await engine.verifyBearerJwt(await hookContext(c)));
  }

  const requireJwtMiddleware: MiddlewareHandler<E> = async (c, next) => {
    if (!c.get('kamaalAuthClaims')) {
      c.set('kamaalAuthClaims', await verifyBearerJwt(c));
    }
    await next();
  };

  const requireActiveSessionMiddleware: MiddlewareHandler<E> = async (c, next) => {
    if (!c.get('kamaalAuthActiveSession')) {
      c.set('kamaalAuthActiveSession', unwrap(await engine.verifyActiveSession(await hookContext(c))));
    }
    await next();
  };

  function getVerifiedClaims(c: Context<E>): VerifiedBearerJwtClaims {
    const claims = c.get('kamaalAuthClaims');
    if (!claims) {
      throw new AuthHttpError(engine.sessionNotFound(requestIdOf(c)));
    }
    return claims;
  }

  function getActiveSession(c: Context<E>): ActiveSession {
    const session = c.get('kamaalAuthActiveSession');
    if (!session) {
      throw new AuthHttpError(engine.sessionNotFound(requestIdOf(c)));
    }
    return session;
  }

  const requireSessionMiddleware: MiddlewareHandler<E> = async (c, next) => {
    if (c.get(AUTH_SESSION_CONTEXT_KEY) == null) {
      c.set(AUTH_SESSION_CONTEXT_KEY, unwrap(await engine.resolveSession(await hookContext(c))));
    }
    await next();
  };

  function getSession(c: Context<E>): AuthSessionResponse {
    const session = c.get(AUTH_SESSION_CONTEXT_KEY);
    if (session == null) {
      throw new AuthHttpError(engine.sessionNotFound(requestIdOf(c)));
    }

    return session;
  }

  const routes = buildAuthRoutes({
    tag: engine.openApi.tag,
    securitySchemeName: engine.openApi.securitySchemeName,
    errorSchema: config.errorSchemas?.error ?? DefaultErrorResponseSchema,
    validationErrorSchema: config.errorSchemas?.validation ?? DefaultValidationErrorResponseSchema,
    signUpSchema: engine.payloadSchemas.signUp,
    signInSchema: engine.payloadSchemas.signIn,
    authResponseSchema: schemas.AuthResponseSchema,
    sessionResponseSchema: schemas.SessionResponseSchema,
    tokenResponseSchema: schemas.TokenResponseSchema,
    sessionMiddleware: requireSessionMiddleware,
  });

  const router =
    options.router ??
    new StandardOpenAPIHono<E>({
      defaultHook: (result, c) => {
        if (result.success) {
          return;
        }

        throw new AuthHttpError(engine.invalidPayload(result.error, requestIdOf(c)));
      },
    });

  router.get(AUTH_ROUTE_PATHS.jwks, async c => engine.jwks(await hookContext(c)));

  router.openapi(routes.methods, c => {
    c.header('Cache-Control', 'no-store');
    return c.json({ allowed_sign_in_methods: engine.methods }, STATUS_CODES.OK);
  });

  router.openapi(routes.apple, async c => {
    const hookCtx = await hookContext(c);
    const input = c.req.valid('json');
    const payload = unwrap(await engine.apple(hookCtx, input));

    return jsonResponse(c, payload);
  });

  router.openapi(routes.signUp, async c => {
    const hookCtx = await hookContext(c);
    const input = c.req.valid('json');
    const payload = unwrap(await engine.signUp(hookCtx, input));

    return payload.status === STATUS_CODES.ACCEPTED ? c.json(payload.body, payload.status) : jsonResponse(c, payload);
  });

  router.openapi(routes.signIn, async c => {
    const hookCtx = await hookContext(c);
    const input = c.req.valid('json');
    const payload = unwrap(await engine.signIn(hookCtx, input));

    return jsonResponse(c, payload);
  });

  router.openapi(routes.signOut, async c => {
    const payload = unwrap(await engine.signOut(await hookContext(c)));

    return jsonResponse(c, payload);
  });

  router.openapi(routes.session, c => {
    const payload = engine.sessionResponse(getSession(c));

    return jsonResponse(c, payload);
  });

  router.openapi(routes.token, async c => {
    const payload = unwrap(await engine.issueToken(await hookContext(c)));

    return jsonResponse(c, payload);
  });

  options.extraRoutes?.(router, {
    schemas,
    requireJwtMiddleware,
    getVerifiedClaims,
    requireActiveSessionMiddleware,
    getActiveSession,
    requireSessionMiddleware,
    getSession,
    verifyBearerJwt,
    hookContext,
    config,
  });

  if (engine.hasFallback) {
    router.on(['POST', 'GET'], '**', async c => (await engine.fallback(await hookContext(c))) ?? c.notFound());
  }

  return {
    router,
    requireJwtMiddleware,
    getVerifiedClaims,
    requireActiveSessionMiddleware,
    getActiveSession,
    requireSessionMiddleware,
    getSession,
    verifyBearerJwt,
    hookContext,
    schemas,
    config,
  };
}

function jsonResponse<S extends StatusCode, TBody extends JsonValue>(
  c: Context,
  payload: AuthResponsePayload<S, TBody>,
) {
  const headers = new Headers(payload.headers);
  const responseHeaders: Record<string, string | string[]> = Object.fromEntries(headers);
  const cookies = headers.getSetCookie();
  if (cookies.length > 0) {
    responseHeaders['set-cookie'] = cookies;
  }

  return c.json(payload.body, payload.status, responseHeaders);
}
