import { Buffer } from 'node:buffer';
import { PRODUCTION_SCRYPT, type ScryptParams, TEST_SCRYPT } from './crypto.js';

export type AppEnv = 'development' | 'test' | 'production';

export type AppConfig = {
  env: AppEnv;
  host: string;
  port: number;
  jwtSecret: Uint8Array;
  dataKey: Buffer;
  lookupKey: Buffer;
  accessTtlSec: number;
  refreshTtlSec: number;
  oauthCodeTtlSec: number;
  databasePath: string;
  trustProxy: boolean;
  requireHttps: boolean;
  adminIpAllowlist: string[];
  cdnBaseUrl: string;
  loginMaxAttempts: number;
  ipMaxFailures: number;
  jailMs: number;
  rateLimitGlobal: { limit: number; windowMs: number };
  rateLimitAuth: { limit: number; windowMs: number };
  scrypt: ScryptParams;
  alertWebhookUrl: string | null;
  bootstrapAdmin: { email: string; password: string } | null;
  uploadProcessDelayMs: number;
  exposeErrorProbe: boolean;
};

const PROD_MAX_ACCESS_TTL = 15 * 60;
const PROD_MAX_REFRESH_TTL = 24 * 60 * 60;
const PROD_MAX_CODE_TTL = 120;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const name = env.NODE_ENV ?? 'development';
  if (name !== 'development' && name !== 'test' && name !== 'production') {
    throw new Error('NODE_ENV must be development, test, or production');
  }
  if (name === 'production' && (env.DEBUG || env.APP_DEBUG)) {
    throw new Error('DEBUG must be unset in production');
  }

  const jwtSecret = decodeSecret(required(env, 'JWT_SECRET'), 'JWT_SECRET', 32);
  const dataKey = decodeExact(required(env, 'DATA_ENCRYPTION_KEY'), 'DATA_ENCRYPTION_KEY', 32);
  const lookupKey = decodeExact(required(env, 'LOOKUP_HMAC_KEY'), 'LOOKUP_HMAC_KEY', 32);
  if (dataKey.equals(lookupKey) || dataKey.equals(Buffer.from(jwtSecret))) {
    throw new Error('JWT, data, and lookup keys must be different');
  }
  if (name === 'production') {
    assertNotTrivial(Buffer.from(jwtSecret), 'JWT_SECRET');
    assertNotTrivial(dataKey, 'DATA_ENCRYPTION_KEY');
    assertNotTrivial(lookupKey, 'LOOKUP_HMAC_KEY');
  }

  const accessTtlSec = integer(env.ACCESS_TTL_SEC, 300);
  const refreshTtlSec = integer(env.REFRESH_TTL_SEC, 3600);
  const oauthCodeTtlSec = integer(env.OAUTH_CODE_TTL_SEC, 60);
  if (accessTtlSec < 60) throw new Error('ACCESS_TTL_SEC must be at least 60');
  if (refreshTtlSec <= accessTtlSec) throw new Error('REFRESH_TTL_SEC must be longer than ACCESS_TTL_SEC');
  if (name === 'production') {
    if (accessTtlSec > PROD_MAX_ACCESS_TTL) throw new Error('ACCESS_TTL_SEC is too long for production');
    if (refreshTtlSec > PROD_MAX_REFRESH_TTL) throw new Error('REFRESH_TTL_SEC is too long for production');
    if (oauthCodeTtlSec > PROD_MAX_CODE_TTL) throw new Error('OAUTH_CODE_TTL_SEC is too long for production');
  }

  const cdnBaseUrl = (env.CDN_BASE_URL ?? 'https://cdn.example/objects').replace(/\/$/, '');
  assertHttpsUrl(cdnBaseUrl, 'CDN_BASE_URL');

  const requireHttps = env.REQUIRE_HTTPS ? env.REQUIRE_HTTPS === 'true' : name === 'production';
  const webhook = blankToNull(env.ALERT_WEBHOOK_URL);
  if (webhook) assertHttpsUrl(webhook, 'ALERT_WEBHOOK_URL');

  const bootEmail = blankToNull(env.BOOTSTRAP_ADMIN_EMAIL);
  const bootPassword = blankToNull(env.BOOTSTRAP_ADMIN_PASSWORD);
  if ((bootEmail && !bootPassword) || (!bootEmail && bootPassword)) {
    throw new Error('BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must be set together');
  }

  return {
    env: name,
    host: env.HOST ?? '127.0.0.1',
    port: integer(env.PORT, 3000),
    jwtSecret,
    dataKey,
    lookupKey,
    accessTtlSec,
    refreshTtlSec,
    oauthCodeTtlSec,
    databasePath: env.DATABASE_PATH ?? 'data/secure-api.db',
    trustProxy: env.TRUST_PROXY === 'true',
    requireHttps,
    adminIpAllowlist: splitList(env.ADMIN_IP_ALLOWLIST ?? '127.0.0.1,::1'),
    cdnBaseUrl,
    loginMaxAttempts: integer(env.LOGIN_MAX_ATTEMPTS, 5),
    ipMaxFailures: integer(env.IP_MAX_FAILURES, 20),
    jailMs: integer(env.JAIL_SEC, 900) * 1000,
    rateLimitGlobal: {
      limit: integer(env.RATE_LIMIT_GLOBAL, 120),
      windowMs: integer(env.RATE_LIMIT_GLOBAL_WINDOW_SEC, 60) * 1000,
    },
    rateLimitAuth: {
      limit: integer(env.RATE_LIMIT_AUTH, 10),
      windowMs: integer(env.RATE_LIMIT_AUTH_WINDOW_SEC, 300) * 1000,
    },
    scrypt: PRODUCTION_SCRYPT,
    alertWebhookUrl: webhook,
    bootstrapAdmin: bootEmail && bootPassword ? { email: bootEmail, password: bootPassword } : null,
    uploadProcessDelayMs: 0,
    exposeErrorProbe: false,
  };
}

export function testConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const dataKey = Buffer.alloc(32, 3);
  dataKey[0] = 9;
  const lookupKey = Buffer.alloc(32, 5);
  lookupKey[0] = 8;
  const jwtSecret = Buffer.alloc(48, 7);
  jwtSecret[0] = 4;
  return {
    env: 'test',
    host: '127.0.0.1',
    port: 0,
    jwtSecret,
    dataKey,
    lookupKey,
    accessTtlSec: 300,
    refreshTtlSec: 3600,
    oauthCodeTtlSec: 60,
    databasePath: ':memory:',
    trustProxy: false,
    requireHttps: false,
    adminIpAllowlist: ['127.0.0.1', '::1'],
    cdnBaseUrl: 'https://cdn.example/objects',
    loginMaxAttempts: 5,
    ipMaxFailures: 20,
    jailMs: 15 * 60 * 1000,
    rateLimitGlobal: { limit: 10_000, windowMs: 60_000 },
    rateLimitAuth: { limit: 10_000, windowMs: 60_000 },
    scrypt: TEST_SCRYPT,
    alertWebhookUrl: null,
    bootstrapAdmin: null,
    uploadProcessDelayMs: 0,
    exposeErrorProbe: false,
    ...overrides,
  };
}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name];
  if (!value || !value.trim()) throw new Error(`${name} is required`);
  if (value.includes('replace-me')) throw new Error(`${name} is still a placeholder`);
  return value.trim();
}

function decodeSecret(value: string, name: string, minBytes: number): Uint8Array {
  const buf = Buffer.from(value, 'base64url');
  if (buf.length < minBytes) throw new Error(`${name} must decode to at least ${minBytes} bytes`);
  return buf;
}

function decodeExact(value: string, name: string, bytes: number): Buffer {
  const buf = Buffer.from(value, 'base64url');
  if (buf.length !== bytes) throw new Error(`${name} must decode to ${bytes} bytes`);
  return buf;
}

function assertNotTrivial(buf: Buffer, name: string): void {
  if (buf.every((byte) => byte === buf[0])) throw new Error(`${name} is not acceptable`);
}

function integer(value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`invalid integer: ${value}`);
  return parsed;
}

function blankToNull(value: string | undefined): string | null {
  const trimmed = value?.trim() ?? '';
  return trimmed.length === 0 ? null : trimmed;
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function assertHttpsUrl(value: string, name: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be a URL`);
  }
  if (url.protocol !== 'https:') throw new Error(`${name} must use https`);
}
