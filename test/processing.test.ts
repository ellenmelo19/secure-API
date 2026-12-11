import { afterEach, describe, expect, it } from 'vitest';
import { redactSensitive } from '../src/crypto.js';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

describe('processing, uploads, and monitoring', () => {
  it('accepts a file upload without holding the request for the scan, and refuses executable names', async () => {
    const ctx = await createTestApp({ uploadProcessDelayMs: 200 });
    open.push(ctx);
    const account = await registerAndLogin(ctx.app);
    const accepted = await call(ctx.app, 'POST', '/v1/me/uploads', {
      token: account.token,
      body: { filename: 'receipt.pdf', content_type: 'application/pdf', size_bytes: 1200 },
    });
    expect(accepted.statusCode).toBe(202);
    const body = accepted.json() as { id: string; status: string; upload: { url: string; method: string } };
    expect(body.status).toBe('accepted');
    expect(body.upload.method).toBe('PUT');
    expect(body.upload.url.startsWith('https://cdn.example/objects/')).toBe(true);
    expect(body.upload.url).not.toContain('data/');

    const mid = await call(ctx.app, 'GET', `/v1/me/uploads/${body.id}`, { token: account.token });
    expect(mid.json()).toMatchObject({ status: 'accepted', cdn_url: null });

    await ctx.app.taskQueue.whenIdle();
    const done = await call(ctx.app, 'GET', `/v1/me/uploads/${body.id}`, { token: account.token });
    expect(done.json()).toMatchObject({ status: 'stored' });

    const executable = await call(ctx.app, 'POST', '/v1/me/uploads', {
      token: account.token,
      body: { filename: 'payload.exe', content_type: 'application/pdf', size_bytes: 10 },
    });
    expect(executable.statusCode).toBe(400);
    const html = await call(ctx.app, 'POST', '/v1/me/uploads', {
      token: account.token,
      body: { filename: 'page.html', content_type: 'text/html', size_bytes: 10 },
    });
    expect(html.statusCode).toBe(400);
  });

  it('does not return or record exception details', async () => {
    const ctx = await createTestApp({ exposeErrorProbe: true });
    open.push(ctx);
    const response = await call(ctx.app, 'GET', '/__test/boom');
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ error: { code: 'INTERNAL', message: 'Internal server error' } });
    expect(response.body).not.toContain('marker-secret-do-not-leak');
    expect(response.body).not.toContain('at ');
    const audit = ctx.app.db.listAudit(20);
    expect(JSON.stringify(audit)).not.toContain('marker-secret-do-not-leak');
  });

  it('redacts sensitive fields before they can reach a log sink', () => {
    const redacted = redactSensitive({
      password: 'correct-horse-12',
      access_token: 'abc',
      nested: { email: 'ada@example.com', sku: 'BOOK-1' },
    }) as { password: string; nested: { email: string; sku: string } };
    expect(redacted.password).toBe('[REDACTED]');
    expect(redacted.nested.email).toBe('[REDACTED]');
    expect(redacted.nested.sku).toBe('BOOK-1');
  });
});
