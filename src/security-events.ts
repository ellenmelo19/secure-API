import { randomUUID } from 'node:crypto';
import type { AppDeps } from './deps.js';

export function recordSecurity(
  deps: AppDeps,
  event: {
    type: string;
    message: string;
    ip?: string | null;
    actorId?: string | null;
    requestId?: string | null;
  },
): void {
  deps.db.insertAudit({
    id: randomUUID(),
    at: deps.now(),
    type: event.type,
    actorId: event.actorId ?? null,
    ip: event.ip ?? null,
    detail: event.message,
  });
  deps.monitor.security({
    type: event.type,
    message: event.message,
    ip: event.ip ?? null,
    actor_id: event.actorId ?? null,
    request_id: event.requestId ?? null,
  });
  deps.alerts.notify({
    type: event.type,
    message: event.message,
    at: new Date(deps.now()).toISOString(),
    ...(event.ip ? { ip: event.ip } : {}),
    ...(event.actorId ? { actorId: event.actorId } : {}),
  });
}
