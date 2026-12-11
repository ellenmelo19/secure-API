import { Writable } from 'node:stream';
import { pino, type Logger } from 'pino';
import { redactSensitive } from './crypto.js';

export type RequestLog = {
  request_id: string;
  method: string;
  route: string;
  status: number;
  duration_ms: number;
  ip: string;
};

export type SecurityLog = {
  type: string;
  message: string;
  ip: string | null;
  actor_id: string | null;
  request_id: string | null;
};

export type Monitor = {
  request(entry: RequestLog): void;
  error(entry: { request_id: string; code: string }): void;
  security(entry: SecurityLog): void;
};

export type AlertEvent = {
  type: string;
  message: string;
  ip?: string;
  actorId?: string;
  at: string;
};

export type AlertSink = {
  notify(event: AlertEvent): void;
};

export function createLogger(env: string, stream?: Writable): Logger {
  return pino(
    {
      level: env === 'test' ? 'silent' : env === 'production' ? 'info' : 'debug',
      base: { service: 'secure-api' },
      redact: {
        paths: [
          'req.headers.authorization',
          'req.headers.cookie',
          'password',
          'access_token',
          'refresh_token',
          'client_secret',
          'code',
          'code_verifier',
          'email',
          'authorization',
        ],
        censor: '[REDACTED]',
      },
    },
    stream,
  );
}

export function createMonitor(logger: Logger): Monitor {
  return {
    request(entry) {
      logger.info({ event: 'http_request', ...entry }, 'request completed');
    },
    error(entry) {
      logger.error({ event: 'http_error', request_id: entry.request_id, code: entry.code }, 'request failed');
    },
    security(entry) {
      logger.warn({ event: 'security', ...(redactSensitive(entry) as SecurityLog) }, 'security event');
    },
  };
}

export function webhookAlertSink(url: string | null, onError: (type: string) => void): AlertSink {
  return {
    notify(event) {
      if (!url) return;
      const body = JSON.stringify({
        text: `[secure-api] ${event.type}: ${event.message}`,
      });
      void fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
        signal: AbortSignal.timeout(2000),
      }).catch(() => onError(event.type));
    },
  };
}
