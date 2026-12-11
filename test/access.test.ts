import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import type { RouteDef } from '../src/catalog.js';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

const EXPECTED_ROUTES: RouteDef[] = [
  { method: 'GET', url: '/health', auth: 'public' },
  { method: 'GET', url: '/ready', auth: 'public' },
  { method: 'POST', url: '/v1/auth/register', auth: 'public' },
  { method: 'POST', url: '/v1/auth/login', auth: 'public' },
  { method: 'POST', url: '/v1/auth/refresh', auth: 'public' },
  { method: 'POST', url: '/v1/auth/logout', auth: 'user' },
  { method: 'GET', url: '/v1/me', auth: 'user' },
  { method: 'GET', url: '/v1/me/orders', auth: 'user' },
  { method: 'POST', url: '/v1/me/orders', auth: 'user' },
  { method: 'GET', url: '/v1/me/orders/:id', auth: 'user' },
  { method: 'PATCH', url: '/v1/me/orders/:id', auth: 'user' },
  { method: 'DELETE', url: '/v1/me/orders/:id', auth: 'user' },
  { method: 'POST', url: '/v1/me/uploads', auth: 'user' },
  { method: 'GET', url: '/v1/me/uploads/:id', auth: 'user' },
  { method: 'GET', url: '/v1/oauth/authorize', auth: 'user' },
  { method: 'POST', url: '/v1/oauth/token', auth: 'public' },
  { method: 'POST', url: '/v1/admin/oauth-clients', auth: 'admin' },
  { method: 'GET', url: '/v1/admin/audit-events', auth: 'admin' },
];

describe('access control and output headers', () => {
  it('sends the hardening headers and does not fingerprint the stack', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const response = await call(ctx.app, 'GET', '/health');
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: 'ok' });
    expect(response.headers['x-content-type-options']).toBe('nosniff');
    expect(String(response.headers['x-frame-options']).toLowerCase()).toBe('deny');
    expect(response.headers['content-security-policy']).toBe("default-src 'none'");
    expect(response.headers['strict-transport-security']).toContain('max-age=31536000');
    expect(String(response.headers['content-type'])).toContain('application/json');
    expect(response.headers['x-powered-by']).toBeUndefined();
    expect(response.headers.server).toBeUndefined();
    expect(response.headers['x-aspnet-version']).toBeUndefined();
  });

  it('requires authentication on every non-public route', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    expect(ctx.app.routeCatalog).toEqual(EXPECTED_ROUTES);
    for (const route of ctx.app.routeCatalog) {
      if (route.auth === 'public' && route.method === 'GET') {
        const response = await call(ctx.app, route.method, route.url);
        expect(response.statusCode).not.toBe(401);
      }
      if (route.auth !== 'public') {
        const url = route.url.replace(':id', '00000000-0000-4000-8000-000000000000');
        const response = await call(ctx.app, route.method, url, route.method === 'GET' ? {} : { body: {} });
        expect(response.statusCode).toBe(401);
      }
    }
  });

  it('throttles login attempts', async () => {
    const ctx = await createTestApp({ rateLimitAuth: { limit: 3, windowMs: 60_000 } });
    open.push(ctx);
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const response = await call(ctx.app, 'POST', '/v1/auth/login', {
        body: { email: 'nobody@example.com', password: 'correct-horse-12' },
      });
      statuses.push(response.statusCode);
    }
    expect(statuses.slice(0, 3).every((status) => status === 401)).toBe(true);
    expect(statuses[3]).toBe(429);
  });

  it('keeps admin routes behind an IP allowlist that ignores a spoofed forwarding header', async () => {
    const blocked = await createTestApp({
      bootstrapAdmin: { email: 'admin@example.com', password: 'panel-horse-12' },
      adminIpAllowlist: ['10.0.0.8'],
      trustProxy: false,
    });
    open.push(blocked);
    const admin = await call(blocked.app, 'POST', '/v1/auth/login', {
      body: { email: 'admin@example.com', password: 'panel-horse-12' },
    });
    const token = (admin.json() as { access_token: string }).access_token;
    const spoofed = await call(blocked.app, 'GET', '/v1/admin/audit-events', {
      token,
      headers: { 'x-forwarded-for': '10.0.0.8' },
    });
    expect(spoofed.statusCode).toBe(403);
    expect(spoofed.json()).toMatchObject({ error: { code: 'IP_NOT_ALLOWED' } });

    const allowed = await call(blocked.app, 'GET', '/v1/admin/audit-events', {
      token,
      remoteAddress: '10.0.0.8',
    });
    expect(allowed.statusCode).toBe(200);

    const userCtx = await createTestApp({
      bootstrapAdmin: { email: 'admin@example.com', password: 'panel-horse-12' },
    });
    open.push(userCtx);
    const user = await registerAndLogin(userCtx.app);
    const forbidden = await call(userCtx.app, 'GET', '/v1/admin/audit-events', { token: user.token });
    expect(forbidden.statusCode).toBe(403);
    expect(forbidden.json()).toMatchObject({ error: { code: 'FORBIDDEN' } });
  });

  it('requires HTTPS for API routes when configured, except the local health checks', async () => {
    const ctx = await createTestApp({ requireHttps: true, trustProxy: true });
    open.push(ctx);
    expect((await call(ctx.app, 'GET', '/health')).statusCode).toBe(200);
    expect((await call(ctx.app, 'GET', '/v1/me')).statusCode).toBe(403);
    const forwarded = await call(ctx.app, 'GET', '/v1/me', { headers: { 'x-forwarded-proto': 'https' } });
    expect(forwarded.statusCode).toBe(401);

    const untrusted = await createTestApp({ requireHttps: true, trustProxy: false });
    open.push(untrusted);
    const spoofed = await call(untrusted.app, 'GET', '/v1/me', { headers: { 'x-forwarded-proto': 'https' } });
    expect(spoofed.statusCode).toBe(403);
  });

  it('does not list directories and rejects the wrong method, media type, and secrets in the URL', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const root = await call(ctx.app, 'GET', '/');
    const source = await call(ctx.app, 'GET', '/src/');
    expect(root.statusCode).toBe(404);
    expect(source.statusCode).toBe(404);
    expect(String(root.headers['content-type'])).toContain('application/json');
    expect(root.body).not.toContain('<a href');

    const wrongMethod = await call(ctx.app, 'PUT', '/v1/me/orders');
    expect(wrongMethod.statusCode).toBe(405);
    expect(wrongMethod.headers.allow).toContain('GET');
    expect(wrongMethod.headers.allow).toContain('POST');

    const xmlAccept = await call(ctx.app, 'GET', '/health', { headers: { accept: 'application/xml' } });
    expect(xmlAccept.statusCode).toBe(406);

    const xml = await ctx.app.inject({
      method: 'POST',
      url: '/v1/auth/login',
      headers: { 'content-type': 'application/xml', accept: 'application/json' },
      payload: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
    });
    expect(xml.statusCode).toBe(415);
    expect(xml.body).not.toContain('root:');
    expect(xml.body).not.toContain('passwd');
    expect(ctx.alerts.some((event) => event.type === 'xxe_probe' || event.type === 'dangerous_media_type')).toBe(true);

    const yaml = await ctx.app.inject({
      method: 'POST',
      url: '/v1/auth/login',
      headers: { 'content-type': 'application/yaml', accept: 'application/json' },
      payload: 'password: correct-horse-12',
    });
    expect(yaml.statusCode).toBe(415);

    const leaked = await call(ctx.app, 'GET', '/v1/me?access_token=super-secret-token');
    expect(leaked.statusCode).toBe(400);
    expect(leaked.json()).toMatchObject({ error: { code: 'SENSITIVE_QUERY_PARAM' } });
  });

  it('keeps the deployment controls that tests cannot execute', () => {
    const dockerfile = readFileSync('Dockerfile', 'utf8');
    const compose = readFileSync('docker-compose.yml', 'utf8');
    const caddy = readFileSync('deploy/Caddyfile', 'utf8');
    const ci = readFileSync('.github/workflows/ci.yml', 'utf8');
    expect(dockerfile).toContain('USER node');
    expect(compose).toContain('no-new-privileges:true');
    expect(compose).toContain('cap_drop:');
    expect(compose).toContain('read_only: true');
    expect(caddy).toContain('Strict-Transport-Security');
    expect(caddy).not.toContain('file_server');
    expect(ci).toContain('npm test');
    expect(ci).toContain('npm audit');
  });
});
