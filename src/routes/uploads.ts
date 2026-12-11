import { randomUUID } from 'node:crypto';
import { requirePrincipal } from '../authz.js';
import type { AppDeps } from '../deps.js';
import { ApiError } from '../errors.js';
import type { Registrar } from '../http/registrar.js';
import { isUuid } from '../http/request.js';
import { parseBody, uploadSchema } from '../validate.js';

const ALLOWED_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'application/pdf', 'text/plain']);
const ALLOWED_EXT = new Set(['jpg', 'jpeg', 'png', 'webp', 'pdf', 'txt']);

export function registerUploads(registrar: Registrar, deps: AppDeps): void {
  registrar.add({ method: 'POST', url: '/v1/me/uploads', auth: 'user' }, async (request, reply) => {
    const principal = requirePrincipal(request);
    if (principal.clientId) {
      throw new ApiError(403, 'INSUFFICIENT_SCOPE', 'Uploads require a first-party session');
    }
    const body = parseBody(uploadSchema, request.body);
    assertUpload(body.filename, body.content_type);
    const id = randomUUID();
    const createdAt = deps.now();
    deps.db.insertUpload({
      id,
      userId: principal.id,
      filename: body.filename,
      contentType: body.content_type,
      sizeBytes: body.size_bytes,
      status: 'accepted',
      cdnUrl: null,
      createdAt,
    });
    const objectUrl = `${deps.config.cdnBaseUrl}/${id}`;
    deps.queue.enqueue(async () => {
      if (deps.config.uploadProcessDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, deps.config.uploadProcessDelayMs));
      }
      deps.db.markUpload(id, 'stored', objectUrl);
    });
    return reply.code(202).send({
      id,
      status: 'accepted',
      upload: {
        method: 'PUT',
        url: objectUrl,
        expires_in: 300,
        headers: {
          'content-type': body.content_type,
          'x-content-type-options': 'nosniff',
        },
      },
    });
  });

  registrar.add({ method: 'GET', url: '/v1/me/uploads/:id', auth: 'user' }, async (request) => {
    const principal = requirePrincipal(request);
    const id = (request.params as { id?: unknown }).id;
    if (typeof id !== 'string' || !isUuid(id)) {
      throw new ApiError(404, 'NOT_FOUND', 'Resource not found');
    }
    const upload = deps.db.findUpload(principal.id, id);
    if (!upload) throw new ApiError(404, 'NOT_FOUND', 'Resource not found');
    return {
      id: upload.id,
      filename: upload.filename,
      content_type: upload.contentType,
      size_bytes: upload.sizeBytes,
      status: upload.status,
      cdn_url: upload.cdnUrl,
      created_at: new Date(upload.createdAt).toISOString(),
    };
  });
}

function assertUpload(filename: string, contentType: string): void {
  const parts = filename.toLowerCase().split('.');
  const ext = parts.at(-1);
  if (!ext || parts.length !== 2 || !ALLOWED_EXT.has(ext) || !ALLOWED_TYPES.has(contentType)) {
    throw new ApiError(400, 'UPLOAD_REJECTED', 'File type is not allowed');
  }
}
