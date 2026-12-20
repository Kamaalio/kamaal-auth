import { verifiedAppleIdentity, type AppleIdentity } from './methods.js';
import type { AuthUser } from './hooks/types.js';

export interface AppleIdentityRepository {
  /** Atomically reserve the digest until expiry. Reject repeats and expired reservations. */
  consumeNonce(digest: string, expiresAt: Date): Promise<boolean>;
  findBySubject(subject: string): Promise<AuthUser | null>;
  /** Atomically insert a NEW user and subject. Return null on a unique conflict, never an email match. */
  createAccount(subject: string, user: AuthUser): Promise<AuthUser | null>;
}

export class AppleIdentityService {
  constructor(private readonly repository: AppleIdentityRepository) {}
  async authenticate(input: AppleIdentity): Promise<AuthUser | null> {
    const identity = verifiedAppleIdentity(input);
    if (!identity || identity.expiresAt.getTime() <= Date.now()) {
      return null;
    }
    if (!(await this.repository.consumeNonce(identity.nonce, identity.expiresAt))) {
      return null;
    }
    if (identity.expiresAt.getTime() <= Date.now()) {
      return null;
    }
    const existing = await this.repository.findBySubject(identity.subject);
    if (existing || !identity.email) {
      return existing;
    }
    const email = identity.email.toLowerCase();
    const created = await this.repository.createAccount(identity.subject, {
      id: crypto.randomUUID(),
      createdAt: new Date(),
      email,
      emailVerified: true,
      name: identity.name?.trim() || email,
    });
    // A conflict may be a concurrent subject insert or an unrelated email owner.
    return created ?? this.repository.findBySubject(identity.subject);
  }
}
