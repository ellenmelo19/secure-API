import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { buildApp, type BuildOptions } from '../src/app.js';
import { testConfig, type AppConfig } from '../src/config.js';
import type { AlertEvent } from '../src/monitor.js';

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export async function createTestApp(overrides: Partial<AppConfig> = {}, extra: Partial<BuildOptions> = {}) {
  const alerts: AlertEvent[] = [];
  const config = testConfig(overrides);
  const app = await buildApp({
    ...extra,
    config,
    alerts: extra.alerts ?? {
      notify(event) {
        alerts.push(event);
      },
    },
  });
  return { app, alerts, config };
}

export function call(
  app: FastifyInstance,
  method: Method,
  url: string,
  options: {
    token?: string;
    body?: unknown;
    headers?: Record<string, string>;
    remoteAddress?: string;
  } = {},
) {
  const headers: Record<string, string> = { accept: 'application/json', ...(options.headers ?? {}) };
  if (options.body !== undefined) headers['content-type'] = 'application/json';
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  return app.inject({
    method,
    url,
    headers,
    payload: options.body as string | object | undefined,
    remoteAddress: options.remoteAddress,
  });
}

export async function registerAndLogin(
  app: FastifyInstance,
  extra: { email?: string; password?: string; name?: string } = {},
) {
  const email = extra.email ?? `user-${randomUUID()}@example.com`;
  const password = extra.password ?? 'correct-horse-12';
  const name = extra.name ?? 'Ada Lovelace';
  const registered = await call(app, 'POST', '/v1/auth/register', { body: { email, name, password } });
  const logged = await call(app, 'POST', '/v1/auth/login', { body: { email, password } });
  const body = logged.json() as { access_token?: string; refresh_token?: string };
  return {
    email,
    password,
    name,
    registered,
    logged,
    token: body.access_token ?? '',
    refresh: body.refresh_token ?? '',
  };
}
