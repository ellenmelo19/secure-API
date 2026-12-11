import { requirePrincipal } from '../authz.js';
import type { AppDeps } from '../deps.js';
import { ApiError } from '../errors.js';
import type { Registrar } from '../http/registrar.js';
import { queryValue, requestMeta } from '../http/request.js';
import { authorize, exchangeCode } from '../services/oauth.js';
import { oauthTokenSchema, parseBody } from '../validate.js';

export function registerOauth(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'GET', url: '/v1/oauth/authorize', auth: 'user' }, async (request, reply) => {
    const principal = requirePrincipal(request);
    if (principal.clientId) {
      throw new ApiError(403, 'FORBIDDEN', 'Resource owner authentication required');
    }
    const result = authorize({
      deps,
      userId: principal.id,
      responseType: queryValue(request.query, 'response_type') ?? '',
      clientId: queryValue(request.query, 'client_id') ?? '',
      redirectUri: queryValue(request.query, 'redirect_uri') ?? '',
      scope: queryValue(request.query, 'scope'),
      state: queryValue(request.query, 'state'),
      codeChallenge: queryValue(request.query, 'code_challenge'),
      codeChallengeMethod: queryValue(request.query, 'code_challenge_method'),
      meta: requestMeta(request),
    });
    return reply.code(302).header('cache-control', 'no-store').header('location', result.location).send();
  });

  registrar.add({ method: 'POST', url: '/v1/oauth/token', auth: 'public' }, async (request) => {
    const body = parseBody(oauthTokenSchema, request.body);
    return exchangeCode(
      deps,
      {
        grantType: body.grant_type,
        code: body.code,
        redirectUri: body.redirect_uri,
        clientId: body.client_id,
        clientSecret: body.client_secret,
        codeVerifier: body.code_verifier,
      },
      requestMeta(request),
    );
  });
}
