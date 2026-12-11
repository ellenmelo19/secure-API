import { createHash, randomUUID } from 'node:crypto';
import { decodeProtectedHeader, jwtVerify, SignJWT } from 'jose';
import { ApiError } from './errors.js';

/**
 * The verifier never selects an algorithm from the token header.
 * `algorithms: ['HS256']` is fixed here, and the header is only an allowlist check.
 * See RFC 7519 and the "none" / algorithm-confusion class of bugs.
 */
export const JWT_ALGORITHM = 'HS256' as const;
export const JWT_ISSUER = 'secure-api';
export const JWT_AUDIENCE = 'secure-api';
const MAX_TOKEN_CHARS = 1024;

const ALLOWED_PAYLOAD_KEYS = new Set(['sub', 'jti', 'iss', 'aud', 'iat', 'exp', 'scope', 'cid']);

export type AccessClaims = {
  sub: string;
  jti: string;
  exp: number;
  scope: string | null;
  clientId: string | null;
};

export async function signAccessToken(input: {
  userId: string;
  secret: Uint8Array;
  ttlSec: number;
  scope?: string;
  clientId?: string;
}): Promise<{ token: string; jti: string; exp: number }> {
  const claims: Record<string, string> = {};
  if (input.scope) claims.scope = input.scope;
  if (input.clientId) claims.cid = input.clientId;
  for (const key of Object.keys(claims)) {
    if (!ALLOWED_PAYLOAD_KEYS.has(key)) {
      throw new Error(`refusing to put ${key} in a JWT`);
    }
  }
  const jti = randomUUID();
  const exp = Math.floor(Date.now() / 1000) + input.ttlSec;
  const token = await new SignJWT(claims)
    .setProtectedHeader({ alg: JWT_ALGORITHM, typ: 'JWT' })
    .setSubject(input.userId)
    .setJti(jti)
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(input.secret);
  if (token.length > MAX_TOKEN_CHARS) {
    throw new Error('JWT exceeded the size budget');
  }
  return { token, jti, exp };
}

export async function verifyAccessToken(token: string, secret: Uint8Array): Promise<AccessClaims> {
  if (token.length === 0 || token.length > MAX_TOKEN_CHARS) {
    throw unauthorized();
  }
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    throw unauthorized();
  }
  // Equality against a constant. This does not feed header.alg into the verifier.
  if (header.alg !== JWT_ALGORITHM || 'enc' in header || header.crit) {
    throw unauthorized();
  }
  try {
    const { payload, protectedHeader } = await jwtVerify(token, secret, {
      algorithms: [JWT_ALGORITHM],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
      clockTolerance: 5,
    });
    if (protectedHeader.alg !== JWT_ALGORITHM) throw unauthorized();
    if (!payload.sub || typeof payload.jti !== 'string' || typeof payload.exp !== 'number') {
      throw unauthorized();
    }
    for (const key of Object.keys(payload)) {
      if (!ALLOWED_PAYLOAD_KEYS.has(key)) throw unauthorized();
    }
    const scope = typeof payload.scope === 'string' ? payload.scope : null;
    const clientId = typeof payload.cid === 'string' ? payload.cid : null;
    return { sub: payload.sub, jti: payload.jti, exp: payload.exp, scope, clientId };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw unauthorized();
  }
}

export function fingerprintToken(token: string): string {
  return createHash('sha256').update(token).digest('base64url').slice(0, 12);
}

function unauthorized(): ApiError {
  return new ApiError(401, 'UNAUTHORIZED', 'Invalid or expired token');
}
