import type { FastifyRequest } from 'fastify';
import { ApiError } from './errors.js';
import type { Principal } from './types.js';

export function requirePrincipal(request: FastifyRequest): Principal {
  if (!request.principal) {
    throw new ApiError(401, 'UNAUTHORIZED', 'Authentication required');
  }
  return request.principal;
}

export function requireScope(principal: Principal, scope: string): void {
  // First-party sessions are limited to the caller's own /me resources by the route, not by OAuth scope.
  if (!principal.clientId) return;
  const granted = new Set((principal.scope ?? '').split(' ').filter((item) => item.length > 0));
  if (!granted.has(scope)) {
    throw new ApiError(403, 'INSUFFICIENT_SCOPE', 'Token scope does not allow this operation');
  }
}

export function normalizeIp(ip: string): string {
  const stripped = ip.replace(/^::ffff:/, '');
  if (stripped === '::1') return '127.0.0.1';
  return stripped;
}

export function ipAllowed(ip: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return false;
  const normalized = normalizeIp(ip);
  return allowlist.some((entry) => normalizeIp(entry) === normalized);
}
