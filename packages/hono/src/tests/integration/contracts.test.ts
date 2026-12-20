import { DatabaseSync } from 'node:sqlite';
import {
  createAuthEngine,
  noopAuthLogger,
  type AuthUser,
  type AppleIdentityRepository,
} from '@kamaalio/kamaal-auth-core';
import { registerAuthTests, registerAppleRepositoryTests } from '@kamaalio/kamaal-auth-testing';
import { z } from 'zod';
import { createBetterAuthTestInstance, ISSUER } from './better-auth-harness.js';

registerAuthTests('Better Auth with live SQLite sessions', async () => {
  const { config, hooks, db, close } = await createBetterAuthTestInstance();
  hooks.validateVerifiedSession = async (_, { sid }) => {
    const row = db.prepare('SELECT id,userId,expiresAt FROM session WHERE id=?').get(sid);
    return row ? z.object({ id: z.string(), userId: z.string(), expiresAt: z.coerce.date() }).parse(row) : null;
  };
  return {
    engine: createAuthEngine({ config, hooks }),
    close,
    context(bearer) {
      const request = new Request(ISSUER, { headers: bearer ? { authorization: 'Bearer ' + bearer } : {} });
      return { request, headers: request.headers, requestId: undefined, logger: noopAuthLogger, locals: undefined };
    },
    async expireSessions() {
      db.prepare('UPDATE session SET expiresAt=?').run(new Date(Date.now() - 60000).toISOString());
    },
    async changeOwner(id) {
      db.prepare('UPDATE session SET userId=?').run(id);
    },
  };
});

class SQLiteAppleRepository implements AppleIdentityRepository {
  constructor(private readonly db: DatabaseSync) {
    db.exec(
      'CREATE TABLE nonce (digest TEXT PRIMARY KEY); CREATE TABLE owner(subject TEXT PRIMARY KEY,email TEXT UNIQUE,profile TEXT)',
    );
  }
  async consumeNonce(digest: string, expiresAt: Date) {
    return (
      expiresAt.getTime() > Date.now() &&
      this.db.prepare('INSERT OR IGNORE INTO nonce VALUES (?)').run(digest).changes === 1
    );
  }
  async findBySubject(subject: string) {
    const row = this.db.prepare('SELECT profile FROM owner WHERE subject=?').get(subject);
    if (!row) {
      return null;
    }
    return z
      .object({
        id: z.string(),
        email: z.string(),
        emailVerified: z.boolean(),
        name: z.string(),
        createdAt: z.coerce.date(),
      })
      .parse(JSON.parse(z.string().parse(row.profile)));
  }
  async createAccount(subject: string, user: AuthUser) {
    const result = this.db
      .prepare('INSERT OR IGNORE INTO owner VALUES (?,?,?)')
      .run(subject, user.email, JSON.stringify(user));
    return result.changes === 1 ? user : null;
  }
}

registerAppleRepositoryTests('SQLite Apple persistence', async () => {
  const db = new DatabaseSync(':memory:');
  return {
    repository: new SQLiteAppleRepository(db),
    close: () => db.close(),
    async countUsers() {
      return db.prepare('SELECT * FROM owner').all().length;
    },
  };
});
