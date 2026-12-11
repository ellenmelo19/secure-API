import type { AppConfig } from './config.js';
import type { AppDatabase } from './db.js';
import type { AlertSink, Monitor } from './monitor.js';
import type { TaskQueue } from './queue.js';
import type { RateLimiter } from './rate-limit.js';

export type AppDeps = {
  config: AppConfig;
  db: AppDatabase;
  monitor: Monitor;
  alerts: AlertSink;
  now: () => number;
  queue: TaskQueue;
  limiter: RateLimiter;
};

export type RequestMeta = {
  ip: string;
  requestId: string;
};
