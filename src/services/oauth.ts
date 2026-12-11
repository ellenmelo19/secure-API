import { randomUUID } from 'node:crypto';
import { ApiError } from '../errors.js';
import { newOpaqueToken, pkceS256, sha256, timingSafeEqualString } from '../crypto.js';
import type { OauthClientRecord } from '../db.js';
import type { AppDeps, RequestMeta } from '../deps.js';
import { recordSecurity } from '../security-events.js';
import { issueScopedTokens, type TokenPair } from './session.js';

export const KNOWN_SCOPES = ['orders:read', 'orders:write', 'profile:read'] as const;
export type ScopeName = (typeof KNOWN_SCOPES)[number];

const KNOWN = new Set<string>(KNOWN_SCOPES);

export type CreatedClient = {
  client_id: string;
  client_secret: string;
  name: string;
  redirect_uris: string[];
  allowed_scopes: string[];
  default_scope: string;
};

export function createOauthClient(
  deps: AppDeps,
  input: {
    name: string;
    redirectUris: string[];
    allowedScopes: string[];
    defaultScope: string;
  },
  meta: RequestMeta,
  actorId: string,
): CreatedClient {
  if (input.redirectUris.length === 0) {
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'At least one redirect_uri is required');
  }
  const redirectUris = input.redirectUris.map((uri) => assertRegisterableRedirect(uri, deps.config.env));
  const allowedScopes = normalizeScopeList(input.allowedScopes);
  if (!allowedScopes.includes(input.defaultScope)) {
    throw new ApiError(400, 'INVALID_SCOPE', 'default_scope must be one of allowed_scopes');
  }
  if (!KNOWN.has(input.defaultScope)) {
    throw new ApiError(400, 'INVALID_SCOPE', 'Unknown scope');
  }
  const secret = newOpaqueToken();
  const id = randomUUID();
  deps.db.insertClient({
    id,
    name: input.name.trim(),
    secretHash: secret.hash,
    redirectUris,
    allowedScopes,
    defaultScope: input.defaultScope,
    createdAt: deps.now(),
  });
  recordSecurity(deps, {
    type: 'oauth_client_created',
    message: 'OAuth client registered',
    ip: meta.ip,
    actorId,
    requestId: meta.requestId,
  });
  return {
    client_id: id,
    client_secret: secret.token,
    name: input.name.trim(),
    redirect_uris: redirectUris,
    allowed_scopes: allowedScopes,
    default_scope: input.defaultScope,
  };
}

export function authorize(input: {
  deps: AppDeps;
  userId: string;
  responseType: string;
  clientId: string;
  redirectUri: string;
  scope: string | undefined;
  state: string | undefined;
  codeChallenge: string | undefined;
  codeChallengeMethod: string | undefined;
  meta: RequestMeta;
}): { location: string } {
  const { deps } = input;
  // Failures stay on this API as JSON. Redirecting an error would turn a bad redirect_uri into an open redirect.
  if (input.responseType !== 'code') {
    recordSecurity(deps, {
      type: 'oauth_rejected',
      message: 'Unsupported response_type',
      ip: input.meta.ip,
      actorId: input.userId,
      requestId: input.meta.requestId,
    });
    throw new ApiError(400, 'UNSUPPORTED_RESPONSE_TYPE', 'Only response_type=code is supported');
  }
  const client = deps.db.findClient(input.clientId);
  if (!client) throw new ApiError(400, 'INVALID_CLIENT', 'Unknown client');
  const redirectUri = matchRedirect(client, input.redirectUri);
  if (!input.state || !/^[A-Za-z0-9._~-]{16,128}$/.test(input.state)) {
    throw new ApiError(400, 'INVALID_STATE', 'state is required and must be a high-entropy string');
  }
  if (input.codeChallengeMethod !== 'S256') {
    throw new ApiError(400, 'INVALID_CODE_CHALLENGE', 'PKCE S256 is required');
  }
  if (!input.codeChallenge || !/^[A-Za-z0-9_-]{43}$/.test(input.codeChallenge)) {
    throw new ApiError(400, 'INVALID_CODE_CHALLENGE', 'code_challenge is invalid');
  }
  const scope = resolveScope(client, input.scope);
  const code = newOpaqueToken();
  deps.db.insertCode({
    codeHash: code.hash,
    clientId: client.id,
    userId: input.userId,
    redirectUri,
    scope,
    state: input.state,
    codeChallenge: input.codeChallenge,
    expiresAt: deps.now() + deps.config.oauthCodeTtlSec * 1000,
    usedAt: null,
    refreshFamilyId: null,
  });
  const location = new URL(redirectUri);
  location.searchParams.set('code', code.token);
  location.searchParams.set('state', input.state);
  return { location: location.toString() };
}

export async function exchangeCode(
  deps: AppDeps,
  input: {
    grantType: string;
    code: string;
    redirectUri: string;
    clientId: string;
    clientSecret: string;
    codeVerifier: string;
  },
  meta: RequestMeta,
): Promise<TokenPair> {
  if (input.grantType !== 'authorization_code') {
    throw new ApiError(400, 'UNSUPPORTED_GRANT_TYPE', 'Only authorization_code is supported');
  }
  const client = deps.db.findClient(input.clientId);
  const secretOk = client ? timingSafeEqualString(sha256(input.clientSecret), client.secretHash) : false;
  if (!client || !secretOk) {
    throw new ApiError(401, 'INVALID_CLIENT', 'Client authentication failed');
  }
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(input.codeVerifier)) {
    throw new ApiError(400, 'INVALID_GRANT', 'code_verifier is invalid');
  }

  const familyId = randomUUID();
  const consumed = deps.db.withTransaction(() => {
    const row = deps.db.findCode(sha256(input.code));
    if (!row || row.clientId !== client.id) return { kind: 'invalid' as const };
    if (row.usedAt !== null) {
      if (row.refreshFamilyId) deps.db.revokeRefreshFamily(row.refreshFamilyId, deps.now());
      return { kind: 'reuse' as const, userId: row.userId };
    }
    if (row.expiresAt <= deps.now()) return { kind: 'invalid' as const };
    if (row.redirectUri !== input.redirectUri) return { kind: 'invalid' as const };
    const challenge = pkceS256(input.codeVerifier);
    if (!timingSafeEqualString(challenge, row.codeChallenge)) return { kind: 'invalid' as const };
    deps.db.markCodeUsed(row.codeHash, deps.now(), familyId);
    return { kind: 'ok' as const, userId: row.userId, scope: row.scope };
  });

  if (consumed.kind === 'reuse') {
    recordSecurity(deps, {
      type: 'oauth_code_reuse',
      message: 'Authorization code was presented again',
      ip: meta.ip,
      actorId: consumed.userId,
      requestId: meta.requestId,
    });
    throw new ApiError(400, 'INVALID_GRANT', 'Authorization code is invalid');
  }
  if (consumed.kind !== 'ok') {
    throw new ApiError(400, 'INVALID_GRANT', 'Authorization code is invalid');
  }
  const user = deps.db.findUserById(consumed.userId);
  if (!user) throw new ApiError(400, 'INVALID_GRANT', 'Authorization code is invalid');
  return issueScopedTokens(deps, user, { scope: consumed.scope, clientId: client.id, familyId });
}

function matchRedirect(client: OauthClientRecord, requested: string): string {
  const canonical = client.redirectUris.find((uri) => uri === requested);
  if (!canonical) {
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'redirect_uri is not registered for this client');
  }
  return canonical;
}

function resolveScope(client: OauthClientRecord, requested: string | undefined): string {
  const raw = requested && requested.trim().length > 0 ? requested : client.defaultScope;
  const scopes = normalizeScopeList(raw.split(' ').filter((item) => item.length > 0));
  for (const scope of scopes) {
    if (!client.allowedScopes.includes(scope)) {
      throw new ApiError(400, 'INVALID_SCOPE', 'Requested scope is not allowed for this client');
    }
  }
  return scopes.join(' ');
}

function normalizeScopeList(scopes: string[]): string[] {
  if (scopes.length === 0) throw new ApiError(400, 'INVALID_SCOPE', 'At least one scope is required');
  const unique = [...new Set(scopes)];
  for (const scope of unique) {
    if (!KNOWN.has(scope)) throw new ApiError(400, 'INVALID_SCOPE', 'Unknown scope');
  }
  return unique;
}

function assertRegisterableRedirect(uri: string, env: string): string {
  if (uri.includes('*')) {
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'redirect_uri must be an exact URL');
  }
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'redirect_uri must be an absolute URL');
  }
  if (url.hash || url.search || url.username || url.password) {
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'redirect_uri must not contain credentials, a query, or a fragment');
  }
  const loopback = url.hostname === '127.0.0.1' || url.hostname === 'localhost';
  if (url.protocol === 'https:') return url.toString();
  if (env !== 'production' && loopback && url.protocol === 'http:') return url.toString();
  throw new ApiError(400, 'INVALID_REDIRECT_URI', 'redirect_uri must use https');
}
