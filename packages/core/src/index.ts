export {
  SignInMethod,
  MethodsSchema,
  AppleSignInSchema,
  type AppleIdentity,
  type AppleSignInInput,
} from './methods.js';

export {
  AUTH_ERROR_CODES,
  AUTH_HEADER_NAMES,
  AUTH_OPENAPI_TAG,
  AUTH_ROUTE_PATHS,
  DEFAULT_REQUEST_ID_HEADER_NAME,
  MIME_TYPES,
  ONE_DAY_IN_SECONDS,
  STATUS_CODES,
  type StatusCode,
} from './constants.js';

export type { AuthConfig, AuthJwtConfig, AuthSessionConfig } from './config.js';

export type { JsonPrimitive, JsonValue } from './json-value.js';

export {
  AUTH_ERROR_STATUSES,
  AuthError,
  SessionNotFound,
  defaultAuthErrorRenderer,
  type AuthErrorInfo,
  type AuthErrorRenderer,
} from './errors/index.js';

export { buildCredentialHeaders, parseCredentialHeaders } from './headers/credentials.js';

export {
  authHookFailure,
  authHookSuccess,
  type AuthCredentials,
  type AuthHookContext,
  type AuthHookFailure,
  type AuthHookResult,
  type AuthHooks,
  type AuthSession,
  type AuthUser,
  type AuthenticatedResult,
  type EmailPasswordSignInInput,
  type EmailPasswordSignUpInput,
  type IssuedToken,
  type SessionLookupResult,
  type SignOutResult,
  type VerificationKeys,
  type VerificationRequiredResult,
} from './hooks/types.js';

export {
  defineAuthHooks,
  type AuthSessionOf,
  type AuthUserOf,
  type CredentialsOf,
  type SignInInputOf,
  type SignUpInputOf,
} from './hooks/infer.js';

export { AUTH_EVENTS, noopAuthLogger, type AuthEvent, type AuthLogFields, type AuthLogger } from './logging/index.js';

export {
  resolveSession,
  type VerifiedBearerJwtClaims,
  type AuthSessionResponse,
  type SessionResolverOptions,
} from './session.js';

export {
  createAuthEngine,
  type AuthEngine,
  type AuthOutcome,
  type AuthResponsePayload,
  type CreateAuthEngineOptions,
  type SessionExtras,
  type SessionExtrasOptions,
  type SessionExtrasSchema,
} from './engine.js';

export {
  EmailPasswordSignInSchema,
  EmailPasswordSignUpSchema,
  SignOutResponseSchema,
  VerificationRequiredResponseSchema,
  type EmailPasswordSignIn,
  type EmailPasswordSignUp,
  type SignOutResponse,
} from './schemas/payloads.js';

export { AuthenticationHeaders, TokenHeaders } from './schemas/headers.js';

export { DefaultErrorResponseSchema, DefaultValidationErrorResponseSchema } from './schemas/errors.js';

export {
  buildAuthSchemas,
  AuthResponseSchema,
  SessionResponseSchema,
  TokenResponseSchema,
  UserSchema,
  type AuthSchemas,
  type BaseUser,
  type SessionResponseOf,
} from './schemas/responses.js';

export {
  bearerTokenFrom,
  getCredentialKind,
  getValueFromSetCookie,
  toISO8601String,
  type CredentialKind,
} from './utils/index.js';
export { createAuthPolicy } from './policy.js';
export type { ActiveSession, VerifiedSessionClaims } from './hooks/types.js';
export { AppleIdentityService, type AppleIdentityRepository } from './apple.js';
