import { createRoute, type SchemaOrReference } from '@kamaalio/hono-standard-openapi';
import type { MiddlewareHandler } from 'hono';
import type { StandardJSONSchemaV1, StandardSchemaV1 } from '@standard-schema/spec';

import {
  AppleSignInSchema,
  MethodsSchema,
  AUTH_OPENAPI_TAG,
  AUTH_ROUTE_PATHS,
  AuthenticationHeaders,
  MIME_TYPES,
  STATUS_CODES,
  SignOutResponseSchema,
  TokenHeaders,
  VerificationRequiredResponseSchema,
} from '@kamaalio/kamaal-auth-core';

type RouteSchema<Input, Output> = StandardSchemaV1<Input, Output> & StandardJSONSchemaV1<Input, Output>;

function asRouteSchema<Input, Output>(schema: RouteSchema<Input, Output>): RouteSchema<Input, Output> {
  return schema;
}

const tokenHeaders = asRouteSchema(TokenHeaders);

export interface RouteBuilderOptions<
  TSignUpSchema extends SchemaOrReference = SchemaOrReference,
  TSignInSchema extends SchemaOrReference = SchemaOrReference,
  TAuthResponseSchema extends SchemaOrReference = SchemaOrReference,
  TSessionResponseSchema extends SchemaOrReference = SchemaOrReference,
  TTokenResponseSchema extends SchemaOrReference = SchemaOrReference,
> {
  tag: string;
  securitySchemeName: string;
  errorSchema: SchemaOrReference;
  validationErrorSchema: SchemaOrReference;
  signUpSchema: TSignUpSchema;
  signInSchema: TSignInSchema;
  authResponseSchema: TAuthResponseSchema;
  sessionResponseSchema: TSessionResponseSchema;
  tokenResponseSchema: TTokenResponseSchema;
  sessionMiddleware: MiddlewareHandler;
}

export function buildAuthRoutes<
  TSignUpSchema extends SchemaOrReference,
  TSignInSchema extends SchemaOrReference,
  TAuthResponseSchema extends SchemaOrReference,
  TSessionResponseSchema extends SchemaOrReference,
  TTokenResponseSchema extends SchemaOrReference,
>(
  options: RouteBuilderOptions<
    TSignUpSchema,
    TSignInSchema,
    TAuthResponseSchema,
    TSessionResponseSchema,
    TTokenResponseSchema
  >,
) {
  const { errorSchema, validationErrorSchema } = options;
  const tags = [options.tag || AUTH_OPENAPI_TAG];

  const signUp = createRoute({
    method: 'post',
    path: AUTH_ROUTE_PATHS.signUp,
    tags,
    summary: 'Sign up with email and password',
    description: 'Create a new user account with email and password',
    request: {
      body: { content: { [MIME_TYPES.JSON]: { schema: options.signUpSchema } } },
    },
    responses: {
      [STATUS_CODES.INTERNAL_SERVER_ERROR]: {
        description: 'Authentication provider or token issuance failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.ACCEPTED]: {
        description: 'Email verification required before signing in',
        content: { [MIME_TYPES.JSON]: { schema: asRouteSchema(VerificationRequiredResponseSchema) } },
      },
      [STATUS_CODES.SERVICE_UNAVAILABLE]: {
        description: 'Signup temporarily unavailable',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.TOO_MANY_REQUESTS]: {
        description: 'Too many authentication requests',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.CREATED]: {
        description: 'Account created successfully',
        content: { [MIME_TYPES.JSON]: { schema: options.authResponseSchema } },
        headers: tokenHeaders,
      },
      [STATUS_CODES.BAD_REQUEST]: {
        description: 'Invalid request or email already exists',
        content: { [MIME_TYPES.JSON]: { schema: validationErrorSchema } },
      },
      [STATUS_CODES.CONFLICT]: {
        description: 'Email already registered',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.UNAUTHORIZED]: {
        description: 'Authentication failed or invalid credentials',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
    },
  });

  const signIn = createRoute({
    method: 'post',
    path: AUTH_ROUTE_PATHS.signIn,
    tags,
    summary: 'Sign in with email and password',
    description: 'Authenticate a user with email and password credentials',
    request: {
      body: { content: { [MIME_TYPES.JSON]: { schema: options.signInSchema } } },
    },
    responses: {
      [STATUS_CODES.INTERNAL_SERVER_ERROR]: {
        description: 'Authentication provider or token issuance failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.TOO_MANY_REQUESTS]: {
        description: 'Too many authentication requests',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.OK]: {
        description: 'Sign in successful',
        content: { [MIME_TYPES.JSON]: { schema: options.authResponseSchema } },
        headers: tokenHeaders,
      },
      [STATUS_CODES.BAD_REQUEST]: {
        description: 'Invalid credentials or request',
        content: { [MIME_TYPES.JSON]: { schema: validationErrorSchema } },
      },
      [STATUS_CODES.UNAUTHORIZED]: {
        description: 'Authentication failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.FORBIDDEN]: {
        description: 'Email verification required before signing in',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
    },
  });

  const methods = createRoute({
    method: 'get',
    path: AUTH_ROUTE_PATHS.methods,
    tags,
    summary: 'Allowed sign-in methods',
    responses: {
      [STATUS_CODES.OK]: {
        description: 'Current sign-in policy',
        content: { [MIME_TYPES.JSON]: { schema: asRouteSchema(MethodsSchema) } },
      },
    },
  });

  const apple = createRoute({
    method: 'post',
    path: AUTH_ROUTE_PATHS.apple,
    tags,
    summary: 'Sign in with Apple',
    request: { body: { content: { [MIME_TYPES.JSON]: { schema: asRouteSchema(AppleSignInSchema) } } } },
    responses: signIn.responses,
  });

  const signOut = createRoute({
    method: 'post',
    path: AUTH_ROUTE_PATHS.signOut,
    tags,
    summary: 'Sign out',
    description: 'Sign out the current user and invalidate the session',
    responses: {
      [STATUS_CODES.INTERNAL_SERVER_ERROR]: {
        description: 'Authentication provider or token issuance failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.OK]: {
        description: 'Sign out successful',
        content: { [MIME_TYPES.JSON]: { schema: asRouteSchema(SignOutResponseSchema) } },
      },
      [STATUS_CODES.UNAUTHORIZED]: {
        description: 'Authentication failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
    },
  });

  const session = createRoute({
    method: 'get',
    path: AUTH_ROUTE_PATHS.session,
    tags,
    summary: 'Get session',
    middleware: [options.sessionMiddleware],
    description:
      'Get the current user session information. Can authenticate via either Authorization header (JWT bearer token) or session cookie.',
    request: { headers: asRouteSchema(AuthenticationHeaders.partial()) },
    responses: {
      [STATUS_CODES.INTERNAL_SERVER_ERROR]: {
        description: 'Authentication provider or token issuance failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.OK]: {
        description: 'Session retrieved successfully',
        content: { [MIME_TYPES.JSON]: { schema: options.sessionResponseSchema } },
      },
      [STATUS_CODES.UNAUTHORIZED]: {
        description: 'Session not found',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
    },
  });

  const token = createRoute({
    method: 'get',
    path: AUTH_ROUTE_PATHS.token,
    tags,
    summary: 'Get JWT token',
    description: 'Get a new JWT token for the authenticated session. Use bearer token authentication.',
    security: [{ [options.securitySchemeName]: [] }],
    responses: {
      [STATUS_CODES.INTERNAL_SERVER_ERROR]: {
        description: 'Authentication provider or token issuance failed',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
      [STATUS_CODES.OK]: {
        description: 'Token retrieved successfully',
        content: { [MIME_TYPES.JSON]: { schema: options.tokenResponseSchema } },
        headers: tokenHeaders,
      },
      [STATUS_CODES.UNAUTHORIZED]: {
        description: 'Not authenticated, session expired, or session not found',
        content: { [MIME_TYPES.JSON]: { schema: errorSchema } },
      },
    },
  });

  return { methods, apple, signUp, signIn, signOut, session, token };
}
