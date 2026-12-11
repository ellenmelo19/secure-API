import { ApiError } from '../errors.js';
import type { AppDeps } from '../deps.js';
import type { Registrar } from '../http/registrar.js';

export function registerMeta(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'GET', url: '/health', auth: 'public' }, async () => ({ status: 'ok' }));

  registrar.add({ method: 'GET', url: '/ready', auth: 'public' }, async () => {
    try {
      deps.db.ping();
    } catch {
      throw new ApiError(503, 'NOT_READY', 'Service is not ready');
    }
    return { status: 'ok' };
  });
}
