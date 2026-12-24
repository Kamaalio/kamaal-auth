import { DatabaseSync } from 'node:sqlite';
import {
  createAuthEngine,
  noopAuthLogger,
  type AuthUser,
  type AppleIdentityRepository,
} from '@kamaalio/kamaal-auth-core';
import { createBetterAuthIntegration } from '@kamaalio/kamaal-auth-better-auth';
import { registerAppleSignInTests } from '@kamaalio/kamaal-auth-testing';
import { getMigrations } from 'better-auth/db/migration';
import { generateKeyPair, SignJWT, exportJWK } from 'jose';
import { vi } from 'vitest';
import { ISSUER, BASE_PATH } from './better-auth-harness.js';

class AppleRepository implements AppleIdentityRepository {
  private readonly owners = new Map<string, AuthUser>();
  private readonly consumed = new Set<string>();
  constructor(private readonly db: DatabaseSync) {}
  async consumeNonce(nonce: string, expiresAt: Date) {
    if (this.consumed.has(nonce) || expiresAt.getTime() <= Date.now()) {
      return false;
    }
    this.consumed.add(nonce);
    return true;
  }
  async findBySubject(subject: string) {
    return this.owners.get(subject) ?? null;
  }
  async createAccount(subject: string, user: AuthUser) {
    if (this.owners.has(subject)) {
      return null;
    }
    const now = user.createdAt.toISOString();
    const row = this.db
      .prepare('INSERT OR IGNORE INTO user(id,email,emailVerified,name,createdAt,updatedAt) VALUES (?,?,1,?,?,?)')
      .run(user.id, user.email, user.name, now, now);
    if (!row.changes) {
      return null;
    }
    this.owners.set(subject, user);
    return user;
  }
}

registerAppleSignInTests('Apple-only Better Auth', async () => {
  const db = new DatabaseSync(':memory:');
  const { auth, config, hooks } = createBetterAuthIntegration({
    database: db,
    secret: crypto.randomUUID(),
    appleRepository: new AppleRepository(db),
    config: {
      basePath: BASE_PATH,
      trustedOrigins: [],
      allowedSignInMethods: ['apple'],
      appleAudiences: ['app'],
      session: { expiresInSeconds: 86400, updateAgeSeconds: 3600 },
      jwt: { issuer: ISSUER, audience: ISSUER, expiresInSeconds: 600, verification: { strategy: 'local' } },
    },
  });
  await (await getMigrations(auth.options)).runMigrations();
  const pair = await generateKeyPair('RS256');
  const key = await exportJWK(pair.publicKey);
  vi.stubGlobal('fetch', async (url: string | URL) => {
    if (String(url) !== 'https://appleid.apple.com/auth/keys') {
      throw new Error('Unexpected outbound request');
    }
    return Response.json({ keys: [{ ...key, kid: 'apple-test' }] });
  });
  return {
    engine: createAuthEngine({ config, hooks }),
    close() {
      vi.unstubAllGlobals();
      db.close();
    },
    context(bearer) {
      const request = new Request(ISSUER, { headers: bearer ? { authorization: 'Bearer ' + bearer } : {} });
      return { request, headers: request.headers, requestId: undefined, logger: noopAuthLogger, locals: undefined };
    },
    async credential(subject, email) {
      const nonce = crypto.randomUUID();
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(nonce));
      const identity_token = await new SignJWT({
        nonce: Buffer.from(digest).toString('hex'),
        email,
        email_verified: true,
      })
        .setProtectedHeader({ alg: 'RS256', kid: 'apple-test' })
        .setIssuer('https://appleid.apple.com')
        .setSubject(subject)
        .setAudience('app')
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(pair.privateKey);
      return { identity_token, nonce };
    },
  };
});
