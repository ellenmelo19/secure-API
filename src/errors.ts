export type FieldIssue = {
  path: string;
  code: string;
};

export class ApiError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly details?: FieldIssue[];
  readonly headers?: Record<string, string>;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    options?: { details?: FieldIssue[]; headers?: Record<string, string> },
  ) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = options?.details;
    this.headers = options?.headers;
  }
}

export function retryAfterHeader(untilMs: number, nowMs: number): Record<string, string> {
  const seconds = Math.max(1, Math.ceil((untilMs - nowMs) / 1000));
  return { 'retry-after': String(seconds) };
}
