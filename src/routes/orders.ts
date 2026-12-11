import { randomUUID } from 'node:crypto';
import { requirePrincipal, requireScope } from '../authz.js';
import type { AppDeps } from '../deps.js';
import { ApiError } from '../errors.js';
import type { Registrar } from '../http/registrar.js';
import { isUuid } from '../http/request.js';
import { orderCreateSchema, orderPatchSchema, parseBody } from '../validate.js';

export function registerOrders(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'GET', url: '/v1/me/orders', auth: 'user' }, async (request) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'orders:read');
    const limit = readLimit(request.query);
    return { orders: deps.db.listOrders(principal.id, limit).map(viewOrder) };
  });

  registrar.add({ method: 'POST', url: '/v1/me/orders', auth: 'user' }, async (request, reply) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'orders:write');
    const body = parseBody(orderCreateSchema, request.body);
    const order = {
      id: randomUUID(),
      userId: principal.id,
      sku: body.sku,
      quantity: body.quantity,
      status: 'created' as const,
      createdAt: deps.now(),
    };
    deps.db.insertOrder(order);
    return reply.code(201).send(viewOrder(order));
  });

  registrar.add({ method: 'GET', url: '/v1/me/orders/:id', auth: 'user' }, async (request) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'orders:read');
    return viewOrder(loadOwnOrder(deps, principal.id, routeId(request.params)));
  });

  registrar.add({ method: 'PATCH', url: '/v1/me/orders/:id', auth: 'user' }, async (request) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'orders:write');
    const id = routeId(request.params);
    const body = parseBody(orderPatchSchema, request.body);
    loadOwnOrder(deps, principal.id, id);
    deps.db.updateOrderStatus(principal.id, id, body.status);
    return viewOrder(loadOwnOrder(deps, principal.id, id));
  });

  registrar.add({ method: 'DELETE', url: '/v1/me/orders/:id', auth: 'user' }, async (request, reply) => {
    const principal = requirePrincipal(request);
    requireScope(principal, 'orders:write');
    const id = routeId(request.params);
    if (!deps.db.deleteOrder(principal.id, id)) {
      throw new ApiError(404, 'NOT_FOUND', 'Resource not found');
    }
    return reply.code(204).send();
  });
}

function routeId(params: unknown): string {
  const id = (params as { id?: unknown }).id;
  if (typeof id !== 'string' || !isUuid(id)) {
    throw new ApiError(404, 'NOT_FOUND', 'Resource not found');
  }
  return id;
}

function readLimit(query: unknown): number {
  const raw = (query as { limit?: unknown }).limit;
  if (raw === undefined) return 50;
  if (typeof raw !== 'string' || !/^[1-9]\d{0,2}$/.test(raw)) {
    throw new ApiError(400, 'VALIDATION_FAILED', 'Request validation failed');
  }
  const limit = Number(raw);
  if (limit > 100) throw new ApiError(400, 'VALIDATION_FAILED', 'Request validation failed');
  return limit;
}

function loadOwnOrder(deps: AppDeps, userId: string, id: string) {
  const order = deps.db.findOrder(userId, id);
  if (!order) throw new ApiError(404, 'NOT_FOUND', 'Resource not found');
  return order;
}

function viewOrder(order: {
  id: string;
  sku: string;
  quantity: number;
  status: string;
  createdAt: number;
}) {
  return {
    id: order.id,
    sku: order.sku,
    quantity: order.quantity,
    status: order.status,
    created_at: new Date(order.createdAt).toISOString(),
  };
}
