export type StatusCode = (typeof STATUS_CODES)[keyof typeof STATUS_CODES];

export const STATUS_CODES = {
  OK: 200,
  CREATED: 201,
  ACCEPTED: 202,
  BAD_REQUEST: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  TOO_MANY_REQUESTS: 429,
  INTERNAL_SERVER_ERROR: 500,
  SERVICE_UNAVAILABLE: 503,
} as const;

export const MIME_TYPES = { JSON: 'application/json' } as const;

export const ONE_DAY_IN_SECONDS = 60 * 60 * 24;

export const AUTH_OPENAPI_TAG = 'Authentication';

export const DEFAULT_REQUEST_ID_HEADER_NAME = 'Request-Id';

/**
 * The response headers a native client reads to persist its credentials.
 *
 * This is the wire contract shared with the `KamaalAuthClient` Swift package. Changing a name here is a breaking
 * change on both sides.
 */
export const AUTH_HEADER_NAMES = {
  error: 'x-auth-error',
  allowedSignInMethods: 'x-allowed-sign-in-methods',
  authToken: 'set-auth-token',
  authTokenExpiry: 'set-auth-token-expiry',
  sessionToken: 'set-session-token',
  sessionUpdateAge: 'set-session-update-age',
} as const;

export const AUTH_ERROR_CODES = {
  signInMethodNotAllowed: 'SIGN_IN_METHOD_NOT_ALLOWED',
  invalidAppleToken: 'INVALID_APPLE_TOKEN',
} as const;

export const AUTH_ROUTE_PATHS = {
  methods: '/sign-in-methods',
  apple: '/sign-in/apple',
  signUp: '/sign-up/email',
  signIn: '/sign-in/email',
  signOut: '/sign-out',
  session: '/session',
  token: '/token',
  jwks: '/jwks',
} as const;
