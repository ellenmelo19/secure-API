import { randomUUID } from 'node:crypto';
import { ApiError, retryAfterHeader } from '../errors.js';
import {
  assertPasswordPolicy,
  decryptString,
  emailHmac,
  encryptString,
  hashPassword,
  newOpaqueToken,
  normalizeEmail,
  sha256,
  verifyPassword,
} from '../crypto.js';
import { isUniqueConstraint, type UserRecord } from '../db.js';
import type { AppDeps, RequestMeta } from '../deps.js';
import { signAccessToken } from '../jwt.js';
import { recordSecurity } from '../security-events.js';

export type PublicUser = {
  id: string;
  email: string;
  name: string;
  role: 'user' | 'admin';
};

export type TokenPair = {
  token_type: 'Bearer';
  access_token: string;
  expires_in: number;
  refresh_token: string;
};

const dummyHashes = new WeakMap<AppDeps, Promise<string>>();

export async function registerUser(
  deps: AppDeps,
  input: { email: string; name: string; password: string },
  meta: RequestMeta,
): Promise<PublicUser> {
  return createUser(deps, input, 'user', meta);
}

export async function ensureBootstrapAdmin(deps: AppDeps): Promise<void> {
  const boot = deps.config.bootstrapAdmin;
  if (!boot) return;
  assertPasswordPolicy(boot.password, boot.email);
  const existing = deps.db.findUserByEmailHmac(emailHmac(boot.email, deps.config.lookupKey));
  if (existing) return;
  await createUser(deps, { email: boot.email, name: 'Administrator', password: boot.password }, 'admin', {
    ip: '127.0.0.1',
    requestId: 'bootstrap',
  });
}

export async function login(
  deps: AppDeps,
  input: { email: string; password: string },
  meta: RequestMeta,
): Promise<TokenPair> {
  const ipState = deps.db.getIp(meta.ip);
  if (ipState?.lockedUntil && ipState.lockedUntil > deps.now()) {
    throw new ApiError(423, 'IP_LOCKED', 'Too many failed attempts from this network', {
      headers: retryAfterHeader(ipState.lockedUntil, deps.now()),
    });
  }

  const user = deps.db.findUserByEmailHmac(emailHmac(input.email, deps.config.lookupKey));
  if (user?.lockedUntil && user.lockedUntil > deps.now()) {
    throw new ApiError(423, 'ACCOUNT_LOCKED', 'Account temporarily locked after too many failed logins', {
      headers: retryAfterHeader(user.lockedUntil, deps.now()),
    });
  }

  const hash = user?.passwordHash ?? (await dummyPasswordHash(deps));
  const passwordOk = await verifyPassword(input.password, hash);
  if (!user || !passwordOk) {
    noteIpFailure(deps, meta.ip);
    if (user) noteUserFailure(deps, user, meta);
    recordSecurity(deps, {
      type: 'login_failed',
      message: 'Login failed',
      ip: meta.ip,
      actorId: user?.id ?? null,
      requestId: meta.requestId,
    });
    throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid email or password');
  }

  deps.db.resetLoginFailures(user.id);
  deps.db.resetIp(meta.ip);
  recordSecurity(deps, {
    type: 'login_succeeded',
    message: 'Login succeeded',
    ip: meta.ip,
    actorId: user.id,
    requestId: meta.requestId,
  });
  return issueTokens(deps, user, { scope: null, clientId: null });
}

export async function refreshSession(deps: AppDeps, refreshToken: string, meta: RequestMeta): Promise<TokenPair> {
  const outcome = deps.db.withTransaction(() => {
    const row = deps.db.findRefreshByHash(sha256(refreshToken));
    if (!row) return { kind: 'invalid' as const };
    if (row.revokedAt !== null) {
      deps.db.revokeRefreshFamily(row.familyId, deps.now());
      return { kind: 'reuse' as const, userId: row.userId };
    }
    if (row.expiresAt <= deps.now()) return { kind: 'invalid' as const };
    const user = deps.db.findUserById(row.userId);
    if (!user) return { kind: 'invalid' as const };
    deps.db.revokeRefresh(row.id, deps.now());
    const next = newOpaqueToken();
    deps.db.insertRefresh({
      id: randomUUID(),
      userId: row.userId,
      tokenHash: next.hash,
      familyId: row.familyId,
      scope: row.scope,
      clientId: row.clientId,
      expiresAt: deps.now() + deps.config.refreshTtlSec * 1000,
      createdAt: deps.now(),
    });
    return {
      kind: 'ok' as const,
      user,
      scope: row.scope,
      clientId: row.clientId,
      refreshToken: next.token,
    };
  });

  if (outcome.kind === 'reuse') {
    recordSecurity(deps, {
      type: 'refresh_reuse',
      message: 'Revoked refresh token was presented again',
      ip: meta.ip,
      actorId: outcome.userId,
      requestId: meta.requestId,
    });
    throw new ApiError(401, 'INVALID_REFRESH', 'Invalid or expired refresh token');
  }
  if (outcome.kind !== 'ok') {
    throw new ApiError(401, 'INVALID_REFRESH', 'Invalid or expired refresh token');
  }
  const access = await signAccessToken({
    userId: outcome.user.id,
    secret: deps.config.jwtSecret,
    ttlSec: deps.config.accessTtlSec,
    ...(outcome.scope ? { scope: outcome.scope } : {}),
    ...(outcome.clientId ? { clientId: outcome.clientId } : {}),
  });
  return {
    token_type: 'Bearer',
    access_token: access.token,
    expires_in: deps.config.accessTtlSec,
    refresh_token: outcome.refreshToken,
  };
}

export function logout(
  deps: AppDeps,
  principal: { id: string; jti: string; exp: number },
  refreshToken: string | undefined,
): void {
  deps.db.purgeExpiredAccess(deps.now());
  deps.db.revokeAccess(principal.jti, principal.exp);
  if (!refreshToken) return;
  const row = deps.db.findRefreshByHash(sha256(refreshToken));
  if (row && row.userId === principal.id) {
    deps.db.revokeRefreshFamily(row.familyId, deps.now());
  }
}

export function toPublicUser(deps: AppDeps, user: UserRecord): PublicUser {
  try {
    return {
      id: user.id,
      email: decryptString(user.emailEnc, deps.config.dataKey),
      name: decryptString(user.nameEnc, deps.config.dataKey),
      role: user.role,
    };
  } catch {
    recordSecurity(deps, {
      type: 'data_integrity',
      message: 'Stored profile could not be decrypted',
      actorId: user.id,
    });
    throw new ApiError(500, 'INTERNAL', 'Internal server error');
  }
}

async function createUser(
  deps: AppDeps,
  input: { email: string; name: string; password: string },
  role: 'user' | 'admin',
  meta: RequestMeta,
): Promise<PublicUser> {
  assertPasswordPolicy(input.password, input.email);
  const passwordHash = await hashPassword(input.password, deps.config.scrypt);
  const user: UserRecord = {
    id: randomUUID(),
    emailHmac: emailHmac(input.email, deps.config.lookupKey),
    emailEnc: encryptString(normalizeEmail(input.email), deps.config.dataKey),
    nameEnc: encryptString(input.name.trim(), deps.config.dataKey),
    passwordHash,
    role,
    failedAttempts: 0,
    lockedUntil: null,
    createdAt: deps.now(),
  };
  try {
    deps.db.insertUser({
      id: user.id,
      emailHmac: user.emailHmac,
      emailEnc: user.emailEnc,
      nameEnc: user.nameEnc,
      passwordHash: user.passwordHash,
      role: user.role,
      createdAt: user.createdAt,
    });
  } catch (error) {
    if (isUniqueConstraint(error)) {
      throw new ApiError(409, 'EMAIL_IN_USE', 'An account with this email already exists');
    }
    throw error;
  }
  recordSecurity(deps, {
    type: role === 'admin' ? 'admin_bootstrapped' : 'user_registered',
    message: role === 'admin' ? 'Administrator account created' : 'User registered',
    ip: meta.ip,
    actorId: user.id,
    requestId: meta.requestId,
  });
  return toPublicUser(deps, user);
}

async function issueTokens(
  deps: AppDeps,
  user: UserRecord,
  ctx: { scope: string | null; clientId: string | null },
): Promise<TokenPair> {
  const access = await signAccessToken({
    userId: user.id,
    secret: deps.config.jwtSecret,
    ttlSec: deps.config.accessTtlSec,
    ...(ctx.scope ? { scope: ctx.scope } : {}),
    ...(ctx.clientId ? { clientId: ctx.clientId } : {}),
  });
  const refresh = newOpaqueToken();
  deps.db.insertRefresh({
    id: randomUUID(),
    userId: user.id,
    tokenHash: refresh.hash,
    familyId: randomUUID(),
    scope: ctx.scope,
    clientId: ctx.clientId,
    expiresAt: deps.now() + deps.config.refreshTtlSec * 1000,
    createdAt: deps.now(),
  });
  return {
    token_type: 'Bearer',
    access_token: access.token,
    expires_in: deps.config.accessTtlSec,
    refresh_token: refresh.token,
  };
}

export async function issueScopedTokens(
  deps: AppDeps,
  user: UserRecord,
  ctx: { scope: string; clientId: string; familyId: string },
): Promise<TokenPair> {
  const access = await signAccessToken({
    userId: user.id,
    secret: deps.config.jwtSecret,
    ttlSec: deps.config.accessTtlSec,
    scope: ctx.scope,
    clientId: ctx.clientId,
  });
  const refresh = newOpaqueToken();
  deps.db.insertRefresh({
    id: randomUUID(),
    userId: user.id,
    tokenHash: refresh.hash,
    familyId: ctx.familyId,
    scope: ctx.scope,
    clientId: ctx.clientId,
    expiresAt: deps.now() + deps.config.refreshTtlSec * 1000,
    createdAt: deps.now(),
  });
  return {
    token_type: 'Bearer',
    access_token: access.token,
    expires_in: deps.config.accessTtlSec,
    refresh_token: refresh.token,
  };
}

function noteUserFailure(deps: AppDeps, user: UserRecord, meta: RequestMeta): void {
  const attempts = user.failedAttempts + 1;
  if (attempts >= deps.config.loginMaxAttempts) {
    const until = deps.now() + deps.config.jailMs;
    deps.db.lockUser(user.id, until);
    deps.db.revokeAllRefreshForUser(user.id, deps.now());
    recordSecurity(deps, {
      type: 'account_jailed',
      message: 'Account locked after repeated failed logins',
      ip: meta.ip,
      actorId: user.id,
      requestId: meta.requestId,
    });
    return;
  }
  deps.db.setFailedAttempts(user.id, attempts);
}

function noteIpFailure(deps: AppDeps, ip: string): void {
  const current = deps.db.getIp(ip);
  const attempts = (current?.failedAttempts ?? 0) + 1;
  if (attempts >= deps.config.ipMaxFailures) {
    deps.db.saveIp({ ip, failedAttempts: 0, lockedUntil: deps.now() + deps.config.jailMs });
    recordSecurity(deps, {
      type: 'ip_jailed',
      message: 'Network locked after repeated failed logins',
      ip,
    });
    return;
  }
  deps.db.saveIp({ ip, failedAttempts: attempts, lockedUntil: null });
}

function dummyPasswordHash(deps: AppDeps): Promise<string> {
  const cached = dummyHashes.get(deps);
  if (cached) return cached;
  const created = hashPassword(`dummy-${randomUUID()}-pass`, deps.config.scrypt);
  dummyHashes.set(deps, created);
  return created;
}
