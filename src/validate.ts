import { z, type ZodType } from 'zod';
import { ApiError, type FieldIssue } from './errors.js';

export function parseBody<T>(schema: ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw new ApiError(400, 'VALIDATION_FAILED', 'Request validation failed', {
      details: zodDetails(result.error),
    });
  }
  return result.data;
}

function zodDetails(error: z.ZodError): FieldIssue[] {
  return error.issues.map((issue) => ({
    path: issue.path.length > 0 ? issue.path.join('.') : '(body)',
    code: issue.code,
  }));
}

const password = z.string().min(12).max(128);
const email = z.string().trim().email().max(254);
const name = z.string().trim().min(1).max(80);

export const registerSchema = z
  .object({
    email,
    name,
    password,
  })
  .strict();

export const loginSchema = z
  .object({
    email,
    password: z.string().min(1).max(128),
  })
  .strict();

export const refreshSchema = z
  .object({
    refresh_token: z.string().min(20).max(200),
  })
  .strict();

export const logoutSchema = z
  .object({
    refresh_token: z.string().min(20).max(200).optional(),
  })
  .strict();

export const orderCreateSchema = z
  .object({
    sku: z.string().regex(/^[A-Za-z0-9._-]{1,40}$/),
    quantity: z.number().int().min(1).max(100),
  })
  .strict();

export const orderPatchSchema = z
  .object({
    status: z.enum(['created', 'paid', 'cancelled']),
  })
  .strict();

export const uploadSchema = z
  .object({
    filename: z.string().regex(/^[A-Za-z0-9._-]{1,80}$/),
    content_type: z.string().min(1).max(120),
    size_bytes: z.number().int().min(1).max(10_485_760),
  })
  .strict();

export const oauthClientSchema = z
  .object({
    name: z.string().trim().min(1).max(80),
    redirect_uris: z.array(z.string().min(8).max(300)).min(1).max(10),
    allowed_scopes: z.array(z.string()).min(1).max(10),
    default_scope: z.string().min(1).max(80),
  })
  .strict();

export const oauthTokenSchema = z
  .object({
    grant_type: z.string().min(1).max(40),
    code: z.string().min(20).max(200),
    redirect_uri: z.string().min(8).max(300),
    client_id: z.string().uuid(),
    client_secret: z.string().min(20).max(200),
    code_verifier: z.string().min(43).max(128),
  })
  .strict();
