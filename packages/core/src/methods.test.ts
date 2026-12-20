import { generateKeyPair, SignJWT } from 'jose';
import { expect, it } from 'vitest';

import { APPLE_TOKEN, verifyApple } from './methods.js';

it('checks Apple signatures, audience and nonce and supports returning users without email', async () => {
  const pair = await generateKeyPair(APPLE_TOKEN.algorithm);
  const nonce = 'a'.repeat(32);
  const identity_token = await new SignJWT({
    nonce: '3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a547',
  })
    .setProtectedHeader({ alg: APPLE_TOKEN.algorithm })
    .setIssuer(APPLE_TOKEN.issuer)
    .setSubject('apple-id')
    .setAudience('com.example.app')
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(pair.privateKey);
  const input = { nonce, identity_token };
  const key = async () => pair.publicKey;
  const audiences = ['com.example.app'];

  expect(await verifyApple(input, audiences, key)).toMatchObject({ subject: 'apple-id' });
  await expect(verifyApple(input, ['other'], key)).rejects.toThrow();
  await expect(verifyApple({ ...input, nonce: nonce + 'b' }, audiences, key)).rejects.toThrow();
  await expect(
    verifyApple(input, audiences, async () => (await generateKeyPair(APPLE_TOKEN.algorithm)).publicKey),
  ).rejects.toThrow();
});

import { AppleIdentityService, type AppleIdentityRepository } from './apple.js';
import type { AuthUser } from './hooks/types.js';

class MemoryAppleRepository implements AppleIdentityRepository {
  readonly nonces = new Set<string>();
  readonly owners = new Map<string, AuthUser>();
  async consumeNonce(nonce: string, expiresAt: Date) {
    if (this.nonces.has(nonce) || expiresAt.getTime() <= Date.now()) {
      return false;
    }
    this.nonces.add(nonce);
    return true;
  }
  async findBySubject(subject: string) {
    return this.owners.get(subject) ?? null;
  }
  async createAccount(subject: string, user: AuthUser) {
    if (this.owners.has(subject) || Array.from(this.owners.values()).some(owner => owner.email === user.email)) {
      return null;
    }
    this.owners.set(subject, user);
    return user;
  }
}
it('accepts only verified subjects, resolves races and never links by email', async () => {
  const pair = await generateKeyPair(APPLE_TOKEN.algorithm);
  async function issue(subject: string, email?: string) {
    const nonce = crypto.randomUUID();
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(nonce));
    const identity_token = await new SignJWT({
      nonce: Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join(''),
      email,
      email_verified: true,
    })
      .setProtectedHeader({ alg: APPLE_TOKEN.algorithm })
      .setIssuer(APPLE_TOKEN.issuer)
      .setSubject(subject)
      .setAudience('app')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(pair.privateKey);
    return verifyApple({ nonce, identity_token }, ['app'], async () => pair.publicKey);
  }
  const repo = new MemoryAppleRepository();
  const service = new AppleIdentityService(repo);
  const email = 'Alice@example.com';
  const first = await issue('a', email);
  expect(await service.authenticate({ ...first })).toBeNull();
  const second = await issue('a', email);
  const [a, b] = await Promise.all([service.authenticate(first), service.authenticate(second)]);
  expect(a?.email).toBe(email.toLowerCase());
  expect(b).toEqual(a);
  expect(await service.authenticate(first)).toBeNull();
  expect(await service.authenticate(await issue('a'))).toEqual(a);
  expect(await service.authenticate(await issue('b', email))).toBeNull();
  expect(await service.authenticate(await issue('c'))).toBeNull();
  expect(repo.owners.size).toBe(1);
});
