import { loadConfig } from './config.js';
import { buildApp } from './app.js';
import { createLogger } from './monitor.js';

const config = loadConfig();
const logger = createLogger(config.env);
const app = await buildApp({ config, logger });

const shutdown = async (signal: string) => {
  app.log.info({ event: 'shutdown', signal }, 'shutting down');
  await app.close();
  process.exit(0);
};

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});

await app.listen({ host: config.host, port: config.port });
app.log.info(
  {
    event: 'started',
    host: config.host,
    port: config.port,
    access_ttl_sec: config.accessTtlSec,
    refresh_ttl_sec: config.refreshTtlSec,
    require_https: config.requireHttps,
    admin_allowlist_size: config.adminIpAllowlist.length,
  },
  'listening',
);
