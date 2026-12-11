export function normalizePath(url: string): string {
  const noQuery = url.split('?')[0] ?? '/';
  if (noQuery.length > 1 && noQuery.endsWith('/')) return noQuery.slice(0, -1);
  return noQuery.length === 0 ? '/' : noQuery;
}

export function pathPatternMatches(pattern: string, path: string): boolean {
  const expected = pattern.split('/').filter((segment) => segment.length > 0);
  const actual = path.split('/').filter((segment) => segment.length > 0);
  if (expected.length !== actual.length) return false;
  for (let index = 0; index < expected.length; index += 1) {
    const patternSegment = expected[index];
    const pathSegment = actual[index];
    if (patternSegment === undefined || pathSegment === undefined) return false;
    if (patternSegment.startsWith(':')) {
      if (pathSegment.length === 0) return false;
      continue;
    }
    if (patternSegment !== pathSegment) return false;
  }
  return true;
}

const BANNED_QUERY_KEYS = new Set([
  'password',
  'passwd',
  'token',
  'access_token',
  'refresh_token',
  'client_secret',
  'code',
  'code_verifier',
  'authorization',
]);

export function findSensitiveQueryKey(url: string): string | null {
  const queryIndex = url.indexOf('?');
  if (queryIndex < 0) return null;
  const params = new URLSearchParams(url.slice(queryIndex + 1));
  for (const key of params.keys()) {
    if (BANNED_QUERY_KEYS.has(key.toLowerCase())) return key.toLowerCase();
  }
  return null;
}
