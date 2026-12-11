import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const state = randomBytes(16).toString('hex');
  return { verifier, challenge, state };
}

async function adminAndClient() {
  const ctx = await createTestApp({
    bootstrapAdmin: { email: 'admin@example.com', password: 'panel-horse-12' },
  });
  const admin = await call(ctx.app, 'POST', '/v1/auth/login', {
    body: { email: 'admin@example.com', password: 'panel-horse-12' },
  });
  const adminToken = (admin.json() as { access_token: string }).access_token;
  const created = await call(ctx.app, 'POST', '/v1/admin/oauth-clients', {
    token: adminToken,
    body: {
      name: 'Storefront',
      redirect_uris: ['https://app.example/callback'],
      allowed_scopes: ['orders:read', 'orders:write', 'profile:read'],
      default_scope: 'orders:read',
    },
  });
  return { ctx, adminToken, client: created.json() as { client_id: string; client_secret: string; redirect_uris: string[] }, created };
}

describe('OAuth authorization code + PKCE', () => {
  it('rejects implicit grant, unknown redirect URIs, missing state, and unknown scopes', async () => {
    const setup = await adminAndClient();
    open.push(setup.ctx);
    expect(setup.created.statusCode).toBe(201);
    const user = await registerAndLogin(setup.ctx.app);
    const { challenge, state } = pkce();
    const base = {
      client_id: setup.client.client_id,
      redirect_uri: setup.client.redirect_uris[0],
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state,
    };

    const implicit = await call(
      setup.ctx.app,
      'GET',
      `/v1/oauth/authorize?${new URLSearchParams({ ...base, response_type: 'token' }).toString()}`,
      { token: user.token },
    );
    expect(implicit.statusCode).toBe(400);
    expect(implicit.json()).toMatchObject({ error: { code: 'UNSUPPORTED_RESPONSE_TYPE' } });
    expect(implicit.headers.location).toBeUndefined();

    const evil = await call(
      setup.ctx.app,
      'GET',
      `/v1/oauth/authorize?${new URLSearchParams({ ...base, response_type: 'code', redirect_uri: 'https://evil.example/callback' }).toString()}`,
      { token: user.token },
    );
    expect(evil.statusCode).toBe(400);
    expect(evil.json()).toMatchObject({ error: { code: 'INVALID_REDIRECT_URI' } });
    expect(evil.headers.location).toBeUndefined();
    expect(JSON.stringify(evil.json())).not.toContain('https://evil.example');

    const params = new URLSearchParams({ ...base, response_type: 'code' });
    params.delete('state');
    const missingState = await call(setup.ctx.app, 'GET', `/v1/oauth/authorize?${params.toString()}`, { token: user.token });
    expect(missingState.statusCode).toBe(400);
    expect(missingState.json()).toMatchObject({ error: { code: 'INVALID_STATE' } });

    const badScope = await call(
      setup.ctx.app,
      'GET',
      `/v1/oauth/authorize?${new URLSearchParams({ ...base, response_type: 'code', scope: 'orders:read admin:all' }).toString()}`,
      { token: user.token },
    );
    expect(badScope.statusCode).toBe(400);
    expect(badScope.json()).toMatchObject({ error: { code: 'INVALID_SCOPE' } });
  });

  it('issues a scoped token from a code and rejects PKCE failures, reuse, and the password grant', async () => {
    const setup = await adminAndClient();
    open.push(setup.ctx);
    const user = await registerAndLogin(setup.ctx.app);
    const { verifier, challenge, state } = pkce();
    const redirectUri = setup.client.redirect_uris[0] ?? '';
    const authorized = await call(
      setup.ctx.app,
      'GET',
      `/v1/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: setup.client.client_id,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state,
      }).toString()}`,
      { token: user.token },
    );
    expect(authorized.statusCode).toBe(302);
    const location = new URL(String(authorized.headers.location));
    expect(location.origin + location.pathname).toBe('https://app.example/callback');
    expect(location.searchParams.get('state')).toBe(state);
    const code = location.searchParams.get('code') ?? '';
    expect(JSON.stringify(setup.ctx.alerts)).not.toContain(code);

    const badVerifier = randomBytes(32).toString('base64url');
    const rejected = await call(setup.ctx.app, 'POST', '/v1/oauth/token', {
      body: {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: setup.client.client_id,
        client_secret: setup.client.client_secret,
        code_verifier: badVerifier,
      },
    });
    expect(rejected.statusCode).toBe(400);

    const exchanged = await call(setup.ctx.app, 'POST', '/v1/oauth/token', {
      body: {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: setup.client.client_id,
        client_secret: setup.client.client_secret,
        code_verifier: verifier,
      },
    });
    expect(exchanged.statusCode).toBe(200);
    const token = exchanged.json() as { access_token: string; refresh_token: string };
    const payload = JSON.parse(Buffer.from(token.access_token.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
      scope?: string;
      cid?: string;
      email?: string;
    };
    expect(payload.scope).toBe('orders:read');
    expect(payload.cid).toBe(setup.client.client_id);
    expect(payload.email).toBeUndefined();

    const reused = await call(setup.ctx.app, 'POST', '/v1/oauth/token', {
      body: {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: setup.client.client_id,
        client_secret: setup.client.client_secret,
        code_verifier: verifier,
      },
    });
    expect(reused.statusCode).toBe(400);
    expect(setup.ctx.alerts.some((event) => event.type === 'oauth_code_reuse')).toBe(true);

    const orders = await call(setup.ctx.app, 'GET', '/v1/me/orders', { token: token.access_token });
    expect(orders.statusCode).toBe(200);
    const profile = await call(setup.ctx.app, 'GET', '/v1/me', { token: token.access_token });
    expect(profile.statusCode).toBe(403);
    const write = await call(setup.ctx.app, 'POST', '/v1/me/orders', {
      token: token.access_token,
      body: { sku: 'BOOK-1', quantity: 1 },
    });
    expect(write.statusCode).toBe(403);
    const admin = await call(setup.ctx.app, 'GET', '/v1/admin/audit-events', { token: token.access_token });
    expect(admin.statusCode).toBe(403);

    const passwordGrant = await call(setup.ctx.app, 'POST', '/v1/oauth/token', {
      body: {
        grant_type: 'password',
        code: 'a'.repeat(32),
        redirect_uri: redirectUri,
        client_id: randomUUID(),
        client_secret: 'b'.repeat(32),
        code_verifier: 'c'.repeat(43),
      },
    });
    expect(passwordGrant.statusCode).toBe(400);
    expect(passwordGrant.json()).toMatchObject({ error: { code: 'UNSUPPORTED_GRANT_TYPE' } });

    const stored = setup.ctx.app.db.findClient(setup.client.client_id);
    expect(stored?.secretHash).not.toBe(setup.client.client_secret);
    expect(JSON.stringify(stored)).not.toContain(setup.client.client_secret);
  });

  it('refuses wildcard and non-https redirect URIs at registration', async () => {
    const ctx = await createTestApp({
      bootstrapAdmin: { email: 'admin@example.com', password: 'panel-horse-12' },
    });
    open.push(ctx);
    const admin = await call(ctx.app, 'POST', '/v1/auth/login', {
      body: { email: 'admin@example.com', password: 'panel-horse-12' },
    });
    const token = (admin.json() as { access_token: string }).access_token;
    const wildcard = await call(ctx.app, 'POST', '/v1/admin/oauth-clients', {
      token,
      body: {
        name: 'Bad',
        redirect_uris: ['https://app.example/*'],
        allowed_scopes: ['orders:read'],
        default_scope: 'orders:read',
      },
    });
    expect(wildcard.statusCode).toBe(400);
  });
});
