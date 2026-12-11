import { randomUUID } from 'node:crypto';
import { SignJWT } from 'jose';
import { afterEach, describe, expect, it } from 'vitest';
import { JWT_AUDIENCE, JWT_ISSUER, signAccessToken, verifyAccessToken } from '../src/jwt.js';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

function decodePayload(token: string): Record<string, unknown> {
  const part = token.split('.')[1];
  if (!part) throw new Error('missing payload');
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;
}

describe('JWT', () => {
  it('keeps a small payload and never reads the algorithm from the header', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app, { email: 'secret-user@example.com' });
    const payload = decodePayload(account.token);
    expect(Object.keys(payload).sort()).toEqual(['aud', 'exp', 'iat', 'iss', 'jti', 'sub']);
    expect(JSON.stringify(payload)).not.toContain('secret-user');
    expect(JSON.stringify(payload)).not.toContain('password');
    const header = JSON.parse(Buffer.from(account.token.split('.')[0] ?? '', 'base64url').toString('utf8')) as {
      alg: string;
    };
    expect(header.alg).toBe('HS256');

    const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const noneBody = Buffer.from(JSON.stringify({ sub: payload.sub, iss: JWT_ISSUER, aud: JWT_AUDIENCE })).toString(
      'base64url',
    );
    await expect(verifyAccessToken(`${noneHeader}.${noneBody}.`, ctx.config.jwtSecret)).rejects.toThrow(/Invalid or expired/);

    const hs512 = await new SignJWT({})
      .setProtectedHeader({ alg: 'HS512' })
      .setSubject(String(payload.sub))
      .setJti(randomUUID())
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setExpirationTime('2m')
      .sign(ctx.config.jwtSecret);
    await expect(verifyAccessToken(hs512, ctx.config.jwtSecret)).rejects.toThrow(/Invalid or expired/);

    const parts = account.token.split('.');
    const tamperedBody = Buffer.from(JSON.stringify({ ...payload, sub: randomUUID() })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedBody}.${parts[2]}`;
    const rejected = await call(ctx.app, 'GET', '/v1/me', { token: tampered });
    expect(rejected.statusCode).toBe(401);
  });

  it('rejects an expired token', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    const userId = (account.registered.json() as { id: string }).id;
    const expired = await signAccessToken({
      userId,
      secret: ctx.config.jwtSecret,
      ttlSec: -30,
    });
    await expect(verifyAccessToken(expired.token, ctx.config.jwtSecret)).rejects.toThrow(/Invalid or expired/);
    const response = await call(ctx.app, 'GET', '/v1/me', { token: expired.token });
    expect(response.statusCode).toBe(401);
  });
});
