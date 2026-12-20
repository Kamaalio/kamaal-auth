import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';

export const SignInMethod = { Email: 'email', Apple: 'apple' } as const;
export type SignInMethod = (typeof SignInMethod)[keyof typeof SignInMethod];

export const MethodSchema = z.enum(SignInMethod);
export const MethodsSchema = z.object({ allowed_sign_in_methods: z.array(MethodSchema).min(1) });

export const AppleSignInSchema = z.object({
  identity_token: z.string().min(1).max(16384),
  nonce: z.string().min(32).max(128),
  name: z.string().max(256).optional(),
});

export type AppleSignInInput = z.infer<typeof AppleSignInSchema>;

export interface AppleIdentity {
  subject: string;
  email?: string;
  name?: string;
  expiresAt: Date;
  nonce: string;
}

export const APPLE_TOKEN = {
  issuer: 'https://appleid.apple.com',
  keysPath: '/auth/keys',
  algorithm: 'RS256',
  nonceDigest: 'SHA-256',
  requiredClaims: ['sub', 'exp', 'iat', 'nonce'],
  verified: 'true',
} as const;

const keys = createRemoteJWKSet(new URL(APPLE_TOKEN.keysPath, APPLE_TOKEN.issuer));

export async function verifyApple(
  input: AppleSignInInput,
  audience: string[],
  key: JWTVerifyGetKey = keys,
): Promise<AppleIdentity> {
  const { payload } = await jwtVerify(input.identity_token, key, {
    issuer: APPLE_TOKEN.issuer,
    audience,
    algorithms: [APPLE_TOKEN.algorithm],
    requiredClaims: [...APPLE_TOKEN.requiredClaims],
  });

  const digest = await crypto.subtle.digest(APPLE_TOKEN.nonceDigest, new TextEncoder().encode(input.nonce));
  const nonce = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
  const claims = z.object({ nonce: z.literal(nonce), sub: z.string().min(1), exp: z.number() }).parse(payload);
  const identity: AppleIdentity = { subject: claims.sub, expiresAt: new Date(claims.exp * 1000), nonce };
  const email = z.email().safeParse(payload.email);

  if (email.success && (payload.email_verified === true || payload.email_verified === APPLE_TOKEN.verified)) {
    identity.email = email.data;
  }
  if (input.name) {
    identity.name = input.name;
  }

  verified.set(identity, { ...identity, expiresAt: new Date(identity.expiresAt) });
  return identity;
}

const verified = new WeakMap<AppleIdentity, AppleIdentity>();
export function verifiedAppleIdentity(identity: AppleIdentity) {
  const snapshot = verified.get(identity);
  return snapshot && { ...snapshot, expiresAt: new Date(snapshot.expiresAt) };
}
