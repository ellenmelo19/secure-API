import { createHmac } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { emailHmac } from '../src/crypto.js';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

describe('authentication', () => {
  it('registers and logs in with bearer tokens, never basic auth', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    expect(account.registered.statusCode).toBe(201);
    expect(account.logged.statusCode).toBe(200);
    const created = account.registered.json() as { id: string; email: string; role: string };
    expect(created).toEqual({ id: created.id, email: account.email, name: 'Ada Lovelace', role: 'user' });
    expect(JSON.stringify(created)).not.toContain(account.password);
    const session = account.logged.json() as Record<string, string>;
    expect(Object.keys(session).sort()).toEqual(['access_token', 'expires_in', 'refresh_token', 'token_type']);
    expect(session.token_type).toBe('Bearer');
    expect(session.expires_in).toBe(300);
    expect(session.refresh_token.includes('.')).toBe(false);

    const basic = await call(ctx.app, 'POST', '/v1/auth/login', {
      body: { email: account.email, password: account.password },
      headers: { authorization: 'Basic dXNlcjpwYXNz' },
    });
    expect(basic.statusCode).toBe(401);
    expect(basic.json()).toMatchObject({ error: { code: 'BASIC_AUTH_DISABLED' } });
  });

  it('stores email and name encrypted and the password only as a slow hash', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app, { email: 'Ada@Example.com' });
    const stored = ctx.app.db.findUserByEmailHmac(emailHmac('ada@example.com', ctx.config.lookupKey));
    expect(stored).not.toBeNull();
    expect(stored?.emailEnc.includes('ada@example.com')).toBe(false);
    expect(stored?.nameEnc.includes('Ada')).toBe(false);
    expect(stored?.passwordHash.includes(account.password)).toBe(false);
    expect(stored?.passwordHash.startsWith('scrypt$')).toBe(true);
    const bare = createHmac('sha256', Buffer.alloc(32, 1)).update('ada@example.com').digest('base64url');
    expect(stored?.emailHmac).not.toBe(bare);
  });

  it('locks the account after the configured number of failures and unlocks when the jail expires', async () => {
    let now = 1_700_000_000_000;
    const ctx = await createTestApp(
      { loginMaxAttempts: 3, ipMaxFailures: 100, jailMs: 60_000 },
      { now: () => now },
    );
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const failed = await call(ctx.app, 'POST', '/v1/auth/login', {
        body: { email: account.email, password: 'wrong-password-1' },
      });
      expect(failed.statusCode).toBe(401);
      expect(JSON.stringify(failed.json())).not.toContain('wrong-password-1');
    }
    const locked = await call(ctx.app, 'POST', '/v1/auth/login', {
      body: { email: account.email, password: account.password },
    });
    expect(locked.statusCode).toBe(423);
    expect(locked.json()).toMatchObject({ error: { code: 'ACCOUNT_LOCKED' } });
    expect(locked.headers['retry-after']).toBeDefined();
    expect(ctx.alerts.some((event) => event.type === 'account_jailed')).toBe(true);
    expect(JSON.stringify(ctx.alerts)).not.toContain(account.password);

    now += 61_000;
    const again = await call(ctx.app, 'POST', '/v1/auth/login', {
      body: { email: account.email, password: account.password },
    });
    expect(again.statusCode).toBe(200);
  });

  it('rotates refresh tokens and revokes the family when a used token is replayed', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    const rotated = await call(ctx.app, 'POST', '/v1/auth/refresh', { body: { refresh_token: account.refresh } });
    expect(rotated.statusCode).toBe(200);
    const next = rotated.json() as { refresh_token: string; access_token: string };
    expect(next.refresh_token).not.toBe(account.refresh);

    const replay = await call(ctx.app, 'POST', '/v1/auth/refresh', { body: { refresh_token: account.refresh } });
    expect(replay.statusCode).toBe(401);
    expect(ctx.alerts.some((event) => event.type === 'refresh_reuse')).toBe(true);
    const afterReuse = await call(ctx.app, 'POST', '/v1/auth/refresh', { body: { refresh_token: next.refresh_token } });
    expect(afterReuse.statusCode).toBe(401);
  });

  it('revokes the access token on logout', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    const goodbye = await call(ctx.app, 'POST', '/v1/auth/logout', {
      token: account.token,
      body: { refresh_token: account.refresh },
    });
    expect(goodbye.statusCode).toBe(204);
    const me = await call(ctx.app, 'GET', '/v1/me', { token: account.token });
    expect(me.statusCode).toBe(401);
    const refresh = await call(ctx.app, 'POST', '/v1/auth/refresh', { body: { refresh_token: account.refresh } });
    expect(refresh.statusCode).toBe(401);
  });

  it('rejects weak passwords, duplicate emails, and a role smuggled in the body', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const weak = await call(ctx.app, 'POST', '/v1/auth/register', {
      body: { email: 'weak@example.com', name: 'Weak', password: 'password1234' },
    });
    expect(weak.statusCode).toBe(400);
    expect(weak.json()).toMatchObject({ error: { code: 'WEAK_PASSWORD' } });
    expect(JSON.stringify(weak.json())).not.toContain('password1234');

    const account = await registerAndLogin(ctx.app);
    const duplicate = await call(ctx.app, 'POST', '/v1/auth/register', {
      body: { email: account.email.toUpperCase(), name: 'Other', password: 'correct-horse-12' },
    });
    expect(duplicate.statusCode).toBe(409);

    const elevated = await call(ctx.app, 'POST', '/v1/auth/register', {
      body: { email: 'root@example.com', name: 'Root', password: 'correct-horse-12', role: 'admin' },
    });
    expect(elevated.statusCode).toBe(400);
  });
});
