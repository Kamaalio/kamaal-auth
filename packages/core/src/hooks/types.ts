import type { JWK, JWTPayload } from 'jose';

import type { SignInMethod, AppleIdentity } from '../methods.js';
import type { AuthLogger } from '../logging/index.js';

/**
 * What a hook is handed on every call.
 *
 * `request` is a clone of the incoming raw request, so a hook is free to forward it straight to an auth library's
 * handler without the router losing its own copy of the body.
 */
export interface AuthHookContext<TLocals = unknown> {
  readonly request: Request;
  readonly headers: Headers;
  readonly requestId: string | undefined;
  readonly logger: AuthLogger;
  /**
   * App-owned per-request state, supplied by `createAuthModule({ locals })`.
   *
   * Typed by the consumer rather than by this package, so hooks reach their database or auth instance without a cast.
   */
  readonly locals: TLocals;
  /** Private request state populated only after session validation. */
  readonly setEnabledFeatures?: (ids: ReadonlySet<string>) => void;
}

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  emailVerified: boolean;
  createdAt: Date;
}

export interface AuthSession {
  signInMethod?: SignInMethod;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

/**
 * Everything a native client needs to persist after a successful sign-in or sign-up.
 *
 * Serialized by the package into the `set-auth-token` header family.
 */
export interface AuthCredentials {
  /** Opaque session token. Also surfaced as `token` on the sign-in/sign-up response body. */
  sessionToken: string;
  /** Short-lived JWT used to authenticate subsequent API calls. */
  authToken: string;
  authTokenExpiresInSeconds: number;
  sessionUpdateAgeSeconds: number;
}

export interface AuthHookFailure {
  /** Verbatim upstream code, e.g. `INVALID_EMAIL_OR_PASSWORD`. Mapped onto a status by the package. */
  code: string;
  message: string;
  headers?: Headers;
}

export type AuthHookResult<T> = { ok: true; value: T } | { ok: false; error: AuthHookFailure };

export function authHookSuccess<T>(value: T): AuthHookResult<T> {
  return { ok: true, value };
}

export function authHookFailure<T>(error: AuthHookFailure): AuthHookResult<T> {
  return { ok: false, error };
}

export interface EmailPasswordSignUpInput {
  email: string;
  password: string;
  name: string;
  callbackURL?: string | undefined;
}

export interface EmailPasswordSignInInput {
  email: string;
  password: string;
  callbackURL?: string | undefined;
}

export interface AuthenticatedResult<TUser extends AuthUser> {
  user: TUser;
  credentials: AuthCredentials;
  enabledFeatures?: ReadonlySet<string>;
}

export interface VerificationRequiredResult {
  status: 'verification_required';
}

export interface SessionLookupResult<TUser extends AuthUser> {
  user: TUser;
  session: AuthSession;
  enabledFeatures?: ReadonlySet<string>;
}

export interface SignOutResult {
  /** Merged into the response. Typically carries the expired session cookie the auth library set. */
  headers?: Headers | undefined;
}

export interface IssuedToken {
  token: string;
  expiresInSeconds?: number | undefined;
  /** Echoed back into `set-session-token` when present, so a refresh can rotate the session token. */
  sessionToken?: string | undefined;
}

export interface VerificationKeys {
  keys: ReadonlyArray<JWK>;
}

/**
 * The operations a consumer implements. This is the entire coupling surface between the package and whatever auth
 * library the consumer runs.
 *
 * Hooks return results rather than throwing so the package never has to guess what an app-thrown error meant.
 */
export interface AuthHooks<
  TUser extends AuthUser = AuthUser,
  TSignUpInput extends EmailPasswordSignUpInput = EmailPasswordSignUpInput,
  TSignInInput extends EmailPasswordSignInInput = EmailPasswordSignInInput,
  TLocals = unknown,
> {
  /** Enforce all live admission checks or return null. Do not resolve extras. */
  validateActiveSession?(c: AuthHookContext<TLocals>, claims: VerifiedSessionClaims): Promise<ActiveSession | null>;
  /** Return the live persisted session, or null for a revoked or missing session. */
  validateVerifiedSession?(
    c: AuthHookContext<TLocals>,
    claims: VerifiedSessionClaims,
  ): Promise<(ActiveSession & { enabledFeatures?: ReadonlySet<string> }) | null>;
  signUp(
    c: AuthHookContext<TLocals>,
    input: TSignUpInput,
    signInMethods?: readonly SignInMethod[],
  ): Promise<AuthHookResult<AuthenticatedResult<TUser> | VerificationRequiredResult>>;

  /** Atomically reject reused nonce hashes until expiresAt, then bind the session and JWT to Apple. */
  signInWithApple?(
    c: AuthHookContext<TLocals>,
    identity: AppleIdentity,
    signInMethods?: readonly SignInMethod[],
  ): Promise<AuthHookResult<AuthenticatedResult<TUser>>>;
  signIn(
    c: AuthHookContext<TLocals>,
    input: TSignInInput,
    signInMethods?: readonly SignInMethod[],
  ): Promise<AuthHookResult<AuthenticatedResult<TUser>>>;

  /**
   * Ends the session.
   *
   * Returned headers are merged into the 200 response, which is how an auth library's session-clearing cookie
   * reaches a cookie-based client. Sign-out is expected to succeed even with no active session.
   */
  signOut(c: AuthHookContext<TLocals>): Promise<AuthHookResult<SignOutResult>>;

  /** Cookie or opaque-token session lookup. A `null` value means "no session", which becomes a 401. */
  getSession(c: AuthHookContext<TLocals>): Promise<AuthHookResult<SessionLookupResult<TUser> | null>>;

  /** Issue or refresh the JWT for the bearer session token on the request. */
  issueToken(c: AuthHookContext<TLocals>): Promise<AuthHookResult<IssuedToken>>;

  /** Serves the public JWKS document. Returned raw because consumers typically proxy their auth library. */
  jwks(c: AuthHookContext<TLocals>): Promise<Response>;

  /** Return trusted local public keys. The unverified kid is only a cache hint. */
  verificationKeys?(c: AuthHookContext<TLocals>, kid?: string): Promise<VerificationKeys>;

  /** Catch-all for auth-library endpoints the package does not model. Mounted last, on GET and POST. */
  fallback?(c: AuthHookContext<TLocals>): Promise<Response>;
}

export interface ActiveSession {
  id: string;
  userId: string;
  expiresAt: Date;
}

export type VerifiedSessionClaims = Readonly<JWTPayload & { sid: string; sub: string; exp: number }>;
