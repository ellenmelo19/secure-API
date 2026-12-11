import { requirePrincipal, requireScope } from '../authz.js';
import type { AppDeps } from '../deps.js';
import { ApiError } from '../errors.js';
import type { Registrar } from '../http/registrar.js';
import { requestMeta } from '../http/request.js';
import { login, logout, refreshSession, registerUser, toPublicUser } from '../services/session.js';
import { loginSchema, logoutSchema, parseBody, refreshSchema, registerSchema } from '../validate.js';

export function registerAuth(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'POST', url: '/v1/auth/register', auth: 'public' }, async (request, reply) => {
    const body = parseBody(registerSchema, request.body);
    const user = await registerUser(deps, body, requestMeta(request));
    return reply.code(201).send(user);
  });

  registrar.add({ method: 'POST', url: '/v1/auth/login', auth: 'public' }, async (request) => {
    const body = parseBody(loginSchema, request.body);
    return login(deps, body, requestMeta(request));
  });

  registrar.add({ method: 'POST', url: '/v1/auth/refresh', auth: 'public' }, async (request) => {
    const body = parseBody(refreshSchema, request.body);
    return refreshSession(deps, body.refresh_token, requestMeta(request));
  });

  registrar.add({ method: 'POST', url: '/v1/auth/logout', auth: 'user' }, async (request, reply) => {
    const body = parseBody(logoutSchema, request.body ?? {});
    const principal = requirePrincipal(request);
    logout(deps, principal, body.refresh_token);
    return reply.code(204).send();
  });

  registrar.add({ method: 'GET', url: '/v1/me', auth: 'user' }, async (request) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'profile:read');
    const user = deps.db.findUserById(principal.id);
    if (!user) throw new ApiError(401, 'UNAUTHORIZED', 'Invalid or expired token');
    return toPublicUser(deps, user);
  });
}
