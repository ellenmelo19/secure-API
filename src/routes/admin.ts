import { requirePrincipal } from '../authz.js';
import type { AppDeps } from '../deps.js';
import type { Registrar } from '../http/registrar.js';
import { requestMeta } from '../http/request.js';
import { createOauthClient } from '../services/oauth.js';
import { oauthClientSchema, parseBody } from '../validate.js';

export function registerAdmin(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'POST', url: '/v1/admin/oauth-clients', auth: 'admin' }, async (request, reply) => {
    const principal = requirePrincipal(request);
    const body = parseBody(oauthClientSchema, request.body);
    const created = createOauthClient(
      deps,
      {
        name: body.name,
        redirectUris: body.redirect_uris,
        allowedScopes: body.allowed_scopes,
        defaultScope: body.default_scope,
      },
      requestMeta(request),
      principal.id,
    );
    return reply.code(201).send(created);
  });

  registrar.add({ method: 'GET', url: '/v1/admin/audit-events', auth: 'admin' }, async () => {
    return {
      events: deps.db.listAudit(100).map((event) => ({
        id: event.id,
        at: new Date(event.at).toISOString(),
        type: event.type,
        actor_id: event.actorId,
        ip: event.ip,
        detail: event.detail,
      })),
    };
  });
}
