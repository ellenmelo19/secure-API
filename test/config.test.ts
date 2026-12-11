import { Buffer } from 'node:buffer';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';

function key(size: number, seed: number): string {
  const bytes = Buffer.alloc(size);
  for (let index = 0; index < size; index += 1) bytes[index] = (seed + index * 13) % 251;
  return bytes.toString('base64url');
}

function productionEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    JWT_SECRET: key(48, 4),
    DATA_ENCRYPTION_KEY: key(32, 8),
    LOOKUP_HMAC_KEY: key(32, 12),
    CDN_BASE_URL: 'https://cdn.example/objects',
    ADMIN_IP_ALLOWLIST: '10.0.0.8',
    ...extra,
  };
}

describe('production configuration', () => {
  it('boots with short token lifetimes and strong scrypt', () => {
    const config = loadConfig(productionEnv());
    expect(config.requireHttps).toBe(true);
    expect(config.accessTtlSec).toBe(300);
    expect(config.refreshTtlSec).toBe(3600);
    expect(config.scrypt.N).toBeGreaterThanOrEqual(131072);
    expect(config.exposeErrorProbe).toBe(false);
  });

  it('refuses debug mode, long TTLs, placeholders, and short secrets', () => {
    expect(() => loadConfig(productionEnv({ DEBUG: '1' }))).toThrow(/DEBUG/);
    expect(() => loadConfig(productionEnv({ ACCESS_TTL_SEC: '86400' }))).toThrow(/ACCESS_TTL_SEC/);
    expect(() => loadConfig(productionEnv({ JWT_SECRET: 'replace-me' }))).toThrow(/placeholder/);
    expect(() => loadConfig(productionEnv({ JWT_SECRET: key(8, 3) }))).toThrow(/JWT_SECRET/);
    expect(() => loadConfig({ NODE_ENV: 'production' })).toThrow(/JWT_SECRET/);
  });
});
