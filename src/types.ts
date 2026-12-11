import type { RouteDef } from './catalog.js';

export type Principal = {
  id: string;
  role: 'user' | 'admin';
  jti: string;
  exp: number;
  scope: string | null;
  clientId: string | null;
};

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal | null;
    startMs: number;
  }

  interface FastifyInstance {
    db: import('./db.js').AppDatabase;
    routeCatalog: RouteDef[];
    taskQueue: import('./queue.js').TaskQueue;
  }
}

export type { RouteDef };
