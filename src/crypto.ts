import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from 'node:crypto';
import { ApiError } from './errors.js';

function scryptAsync(
  password: string,
  salt: Buffer,
  keylen: number,
  options: ScryptParams,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, options, (error, derived) => {
      if (error) reject(error);
      else resolve(derived);
    });
  });
}

export type ScryptParams = {
  N: number;
  r: number;
  p: number;
  maxmem: number;
};

/** OWASP password storage: scrypt with N=2^17 in production. Not a custom hash. */
export const PRODUCTION_SCRYPT: ScryptParams = {
  N: 131072,
  r: 8,
  p: 1,
  maxmem: 256 * 1024 * 1024,
};

/** Same algorithm, lower cost so the suite finishes quickly. Production refuses this. */
export const TEST_SCRYPT: ScryptParams = {
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
};

const DENYLIST = new Set([
  'password1234',
  'passwordpassword',
  '123456789012',
  'qwertyuiop12',
  'changeme1234',
  'adminadmin12',
]);

export function assertPasswordPolicy(password: string, email: string): void {
  if (password.length < 12 || password.length > 128) {
    throw new ApiError(400, 'WEAK_PASSWORD', 'Password must be between 12 and 128 characters');
  }
  const lower = password.toLowerCase();
  if (DENYLIST.has(lower)) {
    throw new ApiError(400, 'WEAK_PASSWORD', 'Password is too common');
  }
  const local = email.trim().toLowerCase().split('@')[0] ?? '';
  if (local.length >= 4 && lower.includes(local)) {
    throw new ApiError(400, 'WEAK_PASSWORD', 'Password must not contain the email name');
  }
}

export async function hashPassword(password: string, params: ScryptParams): Promise<string> {
  if (password.length < 12 || password.length > 128) {
    throw new ApiError(400, 'WEAK_PASSWORD', 'Password must be between 12 and 128 characters');
  }
  const salt = randomBytes(16);
  const derived = (await scryptAsync(password, salt, 32, params)) as Buffer;
  return [
    'scrypt',
    String(params.N),
    String(params.r),
    String(params.p),
    salt.toString('base64url'),
    derived.toString('base64url'),
  ].join('$');
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const saltPart = parts[4];
  const hashPart = parts[5];
  // Stored parameters are ours, but a tampered row must not become a CPU bomb.
  if (!Number.isInteger(N) || N < 16384 || N > 262144 || r !== 8 || p !== 1) return false;
  if (!saltPart || !hashPart || password.length > 128) return false;
  const salt = Buffer.from(saltPart, 'base64url');
  const expected = Buffer.from(hashPart, 'base64url');
  if (salt.length < 16 || expected.length !== 32) return false;
  const maxmem = N >= 131072 ? PRODUCTION_SCRYPT.maxmem : TEST_SCRYPT.maxmem;
  const actual = (await scryptAsync(password, salt, expected.length, { N, r, p, maxmem })) as Buffer;
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

export function encryptString(plain: string, key: Buffer): string {
  if (key.length !== 32) throw new Error('data key must be 32 bytes');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}

export function decryptString(payload: string, key: Buffer): string {
  if (key.length !== 32) throw new Error('data key must be 32 bytes');
  const buf = Buffer.from(payload, 'base64url');
  if (buf.length < 12 + 16 + 1) throw new Error('ciphertext too short');
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const ciphertext = buf.subarray(28);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/** Keyed lookup token so a database dump does not reveal emails via a bare hash. */
export function emailHmac(email: string, key: Buffer): string {
  return createHmac('sha256', key).update(normalizeEmail(email)).digest('base64url');
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}

export function newOpaqueToken(): { token: string; hash: string } {
  const token = randomBytes(32).toString('base64url');
  return { token, hash: sha256(token) };
}

export function pkceS256(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

const SENSITIVE_KEYS = new Set([
  'password',
  'password_hash',
  'passwordhash',
  'new_password',
  'token',
  'access_token',
  'refresh_token',
  'client_secret',
  'secret',
  'code',
  'code_verifier',
  'authorization',
  'jwt',
  'jwt_secret',
  'data_encryption_key',
  'lookup_hmac_key',
  'email',
  'email_enc',
  'name',
  'name_enc',
]);

export function redactSensitive(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(value as Record<string, unknown>)) {
      out[key] = SENSITIVE_KEYS.has(key.toLowerCase()) ? '[REDACTED]' : redactSensitive(inner, depth + 1);
    }
    return out;
  }
  return value;
}
