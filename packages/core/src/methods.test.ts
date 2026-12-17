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
