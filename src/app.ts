import Fastify, { LogController, type FastifyInstance } from 'fastify';
import type { Logger } from 'pino';
import { testConfig, type AppConfig } from './config.js';
import { AppDatabase } from './db.js';
import type { AppDeps } from './deps.js';
import { installGuards } from './http/guards.js';
import { createRegistrar } from './http/registrar.js';
import { createLogger, createMonitor, webhookAlertSink, type AlertSink, type Monitor } from './monitor.js';
import { TaskQueue } from './queue.js';
import { RateLimiter } from './rate-limit.js';
import { registerAdmin } from './routes/admin.js';
import { registerAuth } from './routes/auth.js';
import { registerMeta } from './routes/meta.js';
import { registerOauth } from './routes/oauth.js';
import { registerOrders } from './routes/orders.js';
import { registerUploads } from './routes/uploads.js';
import { ensureBootstrapAdmin } from './services/session.js';
import './types.js';

export type BuildOptions = {
  config?: AppConfig;
  logger?: Logger;
  monitor?: Monitor;
  alerts?: AlertSink;
  now?: () => number;
};

export async function buildApp(options: BuildOptions = {}): Promise<FastifyInstance> {
  const config = options.config ?? testConfig();
  if (config.exposeErrorProbe && config.env !== 'test') {
    throw new Error('error probe is test-only');
  }
  if (config.env === 'production' && config.scrypt.N < 131072) {
    throw new Error('scrypt cost is too low for production');
  }

  const db = new AppDatabase(config.databasePath);
  const logger = options.logger ?? createLogger(config.env);
  const monitor =
    options.monitor ??
    createMonitor(logger);
  const alerts =
    options.alerts ??
    webhookAlertSink(config.alertWebhookUrl, (type) => {
      monitor.error({ request_id: '-', code: `alert_failed:${type}` });
    });
  const now = options.now ?? Date.now;
  const deps: AppDeps = {
    config,
    db,
    monitor,
    alerts,
    now,
    queue: new TaskQueue(),
    limiter: new RateLimiter(now),
  };

  try {
    await ensureBootstrapAdmin(deps);
  } catch (error) {
    db.close();
    throw error;
  }

  // pino's Logger and Fastify's default logger type are not the same generic.
  // The instance is still Fastify; the cast keeps every route on one server type.
  const app = Fastify({
    loggerInstance: logger,
    logController: new LogController({ disableRequestLogging: true }),
    bodyLimit: 16 * 1024,
    trustProxy: config.trustProxy,
    requestIdHeader: 'x-request-id',
    requestTimeout: 10_000,
    exposeHeadRoutes: false,
  }) as unknown as FastifyInstance;

  app.decorateRequest('principal', null);
  app.decorateRequest('startMs', 0);
  app.decorate('db', db);
  app.decorate('taskQueue', deps.queue);
  app.decorate('routeCatalog', []);

  installGuards(app, deps, app.routeCatalog);
  const registrar = createRegistrar(app, app.routeCatalog);
  registerMeta(registrar, deps);
  registerAuth(registrar, deps);
  registerOrders(registrar, deps);
  registerUploads(registrar, deps);
  registerOauth(registrar, deps);
  registerAdmin(registrar, deps);

  if (config.exposeErrorProbe) {
    registrar.add({ method: 'GET', url: '/__test/boom', auth: 'public' }, async () => {
      throw new Error('marker-secret-do-not-leak');
    });
  }

  app.addHook('onClose', async () => {
    db.close();
  });

  return app;
}
