import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { RouteDef } from '../catalog.js';

export type RouteHandler = (request: FastifyRequest, reply: FastifyReply) => Promise<unknown> | unknown;

export type Registrar = {
  add(def: RouteDef, handler: RouteHandler): void;
};

export function createRegistrar(app: FastifyInstance, catalog: RouteDef[]): Registrar {
  return {
    add(def, handler) {
      catalog.push(def);
      app.route({ method: def.method, url: def.url, handler });
    },
  };
}
