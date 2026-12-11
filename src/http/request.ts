import type { FastifyRequest } from 'fastify';
import { normalizeIp } from '../authz.js';
import type { RequestMeta } from '../deps.js';

export function requestMeta(request: FastifyRequest): RequestMeta {
  return { ip: normalizeIp(request.ip), requestId: request.id };
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

export function queryValue(query: unknown, key: string): string | undefined {
  if (!query || typeof query !== 'object') return undefined;
  const value = (query as Record<string, unknown>)[key];
  return typeof value === 'string' ? value : undefined;
}
