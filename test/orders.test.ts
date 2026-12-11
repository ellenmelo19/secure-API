import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { call, createTestApp, registerAndLogin } from './helpers.js';

const open: Array<{ app: { close: () => Promise<void> } }> = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((item) => item.app.close()));
});

describe('orders', () => {
  it('uses UUIDs under /me and does not expose another person\'s order or a numeric user URL', async () => {
    const ctx = await createTestApp();
    open.push(ctx);
    const ada = await registerAndLogin(ctx.app, { email: 'ada@example.com' });
    const grace = await registerAndLogin(ctx.app, { email: 'grace@example.com' });
    const created = await call(ctx.app, 'POST', '/v1/me/orders', {
      token: ada.token,
      body: { sku: 'BOOK-1', quantity: 2 },
    });
    expect(created.statusCode).toBe(201);
    const order = created.json() as { id: string; sku: string };
    expect(order.id).toMatch(/^[0-9a-f-]{36}$/i);
    expect(Number.isInteger(Number(order.id))).toBe(false);

    const own = await call(ctx.app, 'GET', `/v1/me/orders/${order.id}`, { token: ada.token });
    expect(own.statusCode).toBe(200);
    const stolen = await call(ctx.app, 'GET', `/v1/me/orders/${order.id}`, { token: grace.token });
    expect(stolen.statusCode).toBe(404);
    const numeric = await call(ctx.app, 'GET', '/v1/users/242/orders', { token: grace.token });
    expect(numeric.statusCode).toBe(404);

    const injected = await call(ctx.app, 'POST', '/v1/me/orders', {
      token: ada.token,
      body: { sku: "a' OR '1'='1", quantity: 1 },
    });
    expect(injected.statusCode).toBe(400);

    const userId = (ada.registered.json() as { id: string }).id;
    const rawId = randomUUID();
    ctx.app.db.insertOrder({
      id: rawId,
      userId,
      sku: "a' OR '1'='1",
      quantity: 1,
      status: 'created',
      createdAt: Date.now(),
    });
    const list = await call(ctx.app, 'GET', '/v1/me/orders', { token: ada.token });
    const orders = (list.json() as { orders: Array<{ id: string; sku: string }> }).orders;
    expect(orders).toHaveLength(2);
    expect(orders.some((item) => item.sku === "a' OR '1'='1")).toBe(true);

    const removed = await call(ctx.app, 'DELETE', `/v1/me/orders/${order.id}`, { token: ada.token });
    expect(removed.statusCode).toBe(204);
    const missing = await call(ctx.app, 'DELETE', `/v1/me/orders/${order.id}`, { token: ada.token });
    expect(missing.statusCode).toBe(404);
  });
});
