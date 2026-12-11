import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ipAllowed, normalizeIp } from '../authz.js';
import type { RouteDef } from '../catalog.js';
import type { AppDeps } from '../deps.js';
import { ApiError } from '../errors.js';
import { inspectText, inspectUrl } from '../ids.js';
import { verifyAccessToken } from '../jwt.js';
import { recordSecurity } from '../security-events.js';
import { findSensitiveQueryKey, normalizePath, pathPatternMatches } from './path.js';

const AUTH_PATHS = new Set(['/v1/auth/login', '/v1/auth/refresh', '/v1/oauth/token']);

export function installGuards(app: FastifyInstance, deps: AppDeps, catalog: RouteDef[]): void {
  app.addContentTypeParser(
    ['application/xml', 'text/xml', 'application/yaml', 'text/yaml', 'application/x-yaml', 'text/x-yaml'],
    { parseAs: 'string', bodyLimit: 1024 },
    (request, body, done) => {
      const text = typeof body === 'string' ? body : '';
      const probe = inspectText(text);
      recordSecurity(deps, {
        type: probe ?? 'dangerous_media_type',
        message: 'XML or YAML body was rejected before parsing',
        ip: normalizeIp(request.ip),
        requestId: request.id,
      });
      done(new ApiError(415, 'XML_YAML_DISABLED', 'XML and YAML parsing is disabled'));
    },
  );

  app.addHook('onRequest', async (request, reply) => {
    request.principal = null;
    request.startMs = deps.now();
    applySecurityHeaders(request, reply);

    const rawUrl = request.raw.url ?? '/';
    const path = normalizePath(rawUrl);
    if (deps.config.requireHttps && path !== '/health' && path !== '/ready' && !isHttps(request, deps.config.trustProxy)) {
      throw new ApiError(403, 'HTTPS_REQUIRED', 'HTTPS is required');
    }

    const authorization = request.headers.authorization;
    if (typeof authorization === 'string' && authorization.startsWith('Basic ')) {
      throw new ApiError(401, 'BASIC_AUTH_DISABLED', 'Basic authentication is not supported');
    }

    if (findSensitiveQueryKey(rawUrl)) {
      throw new ApiError(400, 'SENSITIVE_QUERY_PARAM', 'Credentials must not be sent in the URL');
    }

    const probe = inspectUrl(rawUrl);
    if (probe) {
      recordSecurity(deps, {
        type: probe,
        message: 'Request matched a probe signature',
        ip: normalizeIp(request.ip),
        requestId: request.id,
      });
      throw new ApiError(400, 'REJECTED', 'Request was rejected');
    }

    if (path !== '/health' && path !== '/ready') {
      const sensitive = request.method === 'POST' && AUTH_PATHS.has(path);
      const rule = sensitive ? deps.config.rateLimitAuth : deps.config.rateLimitGlobal;
      const decision = deps.limiter.consume(
        `${sensitive ? 'auth' : 'global'}:${normalizeIp(request.ip)}`,
        rule.limit,
        rule.windowMs,
      );
      if (!decision.allowed) {
        throw new ApiError(429, 'RATE_LIMITED', 'Too many requests', {
          headers: { 'retry-after': String(decision.retryAfterSec) },
        });
      }
    }
  });

  app.addHook('preHandler', async (request) => {
    const accept = request.headers.accept;
    if (typeof accept === 'string' && accept.length > 0 && !acceptsJson(accept)) {
      throw new ApiError(406, 'NOT_ACCEPTABLE', 'Only application/json responses are available');
    }

    const pattern = request.routeOptions.url;
    if (!pattern) return;
    const def = catalog.find((item) => item.method === request.method && item.url === pattern);
    if (!def || def.auth === 'public') return;

    const header = request.headers.authorization;
    if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
      throw new ApiError(401, 'UNAUTHORIZED', 'Authentication required');
    }
    const token = header.slice('Bearer '.length).trim();
    const claims = await verifyAccessToken(token, deps.config.jwtSecret);
    deps.db.purgeExpiredAccess(Math.floor(Date.now() / 1000));
    if (deps.db.isAccessRevoked(claims.jti)) {
      throw new ApiError(401, 'UNAUTHORIZED', 'Invalid or expired token');
    }
    const user = deps.db.findUserById(claims.sub);
    if (!user) throw new ApiError(401, 'UNAUTHORIZED', 'Invalid or expired token');
    request.principal = {
      id: user.id,
      role: user.role,
      jti: claims.jti,
      exp: claims.exp,
      scope: claims.scope,
      clientId: claims.clientId,
    };

    if (def.auth === 'admin') {
      if (request.principal.clientId || request.principal.role !== 'admin') {
        throw new ApiError(403, 'FORBIDDEN', 'Admin access required');
      }
      if (!ipAllowed(request.ip, deps.config.adminIpAllowlist)) {
        throw new ApiError(403, 'IP_NOT_ALLOWED', 'Private API is not reachable from this network');
      }
    }
  });

  app.addHook('onSend', async (request, reply, payload) => {
    applySecurityHeaders(request, reply);
    const status = reply.statusCode;
    if (status !== 204 && status !== 301 && status !== 302) {
      reply.header('content-type', 'application/json; charset=utf-8');
    }
    return payload;
  });

  app.addHook('onResponse', async (request, reply) => {
    deps.monitor.request({
      request_id: request.id,
      method: request.method,
      route: request.routeOptions.url ?? 'unmatched',
      status: reply.statusCode,
      duration_ms: Math.max(0, deps.now() - request.startMs),
      ip: normalizeIp(request.ip),
    });
  });

  app.setNotFoundHandler((request, reply) => {
    const path = normalizePath(request.raw.url ?? '/');
    const matches = catalog.filter((item) => pathPatternMatches(item.url, path));
    if (matches.length > 0) {
      const allow = [...new Set(matches.map((item) => item.method))].join(', ');
      return reply.code(405).header('allow', allow).send({
        error: { code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed' },
      });
    }
    return reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'Resource not found' } });
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof ApiError) {
      if (error.headers) {
        for (const [key, value] of Object.entries(error.headers)) reply.header(key, value);
      }
      return reply.code(error.statusCode).send({
        error: {
          code: error.code,
          message: error.message,
          ...(error.details ? { details: error.details } : {}),
        },
      });
    }

    const wrapped = error as { statusCode?: number; code?: string };
    const status = wrapped.statusCode ?? 500;
    const fastifyCode = wrapped.code ?? '';
    if (status === 413 || fastifyCode === 'FST_ERR_CTP_BODY_TOO_LARGE') {
      return reply.code(413).send({ error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body is too large' } });
    }
    if (status === 415 || fastifyCode === 'FST_ERR_CTP_INVALID_MEDIA_TYPE') {
      return reply.code(415).send({ error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'Content-Type is not supported' } });
    }
    if (fastifyCode.startsWith('FST_ERR_CTP') || status === 400) {
      return reply.code(400).send({ error: { code: 'INVALID_JSON', message: 'Request body must be valid JSON' } });
    }

    deps.monitor.error({ request_id: request.id, code: 'INTERNAL' });
    return reply.code(500).send({ error: { code: 'INTERNAL', message: 'Internal server error' } });
  });
}

function applySecurityHeaders(request: FastifyRequest, reply: FastifyReply): void {
  reply.header('x-content-type-options', 'nosniff');
  reply.header('x-frame-options', 'DENY');
  reply.header('content-security-policy', "default-src 'none'");
  reply.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
  reply.header('referrer-policy', 'no-referrer');
  reply.header('permissions-policy', 'interest-cohort=()');
  reply.header('x-permitted-cross-domain-policies', 'none');
  reply.header('cache-control', 'no-store');
  reply.header('x-request-id', request.id);
  reply.removeHeader('x-powered-by');
  reply.removeHeader('server');
  reply.removeHeader('x-aspnet-version');
  reply.removeHeader('x-aspnetmvc-version');
}

function acceptsJson(accept: string): boolean {
  return accept.split(',').some((part) => {
    const media = part.split(';')[0]?.trim().toLowerCase();
    return media === 'application/json' || media === '*/*';
  });
}

function isHttps(request: FastifyRequest, trustProxy: boolean): boolean {
  if (request.protocol === 'https') return true;
  if (!trustProxy) return false;
  const value = request.headers['x-forwarded-proto'];
  const first = Array.isArray(value) ? value[0] : value;
  return first?.split(',')[0]?.trim().toLowerCase() === 'https';
}
