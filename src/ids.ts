const PATH_TRAVERSAL = /\.\.|%2e%2e|%252e/i;
const ENTITY = /<!entity|<!doctype|<\?xml/i;
const SQLI = /\bunion\s+select\b|\bor\s+1\s*=\s*1\b/i;

export type Probe = 'path_traversal' | 'xxe_probe' | 'sql_injection_probe';

/** Application sensor. A network IDS (Suricata, Wazuh) still belongs in front of the host. */
export function inspectUrl(url: string): Probe | null {
  if (PATH_TRAVERSAL.test(url)) return 'path_traversal';
  if (ENTITY.test(url)) return 'xxe_probe';
  if (SQLI.test(url)) return 'sql_injection_probe';
  return null;
}

export function inspectText(value: string): Probe | null {
  if (ENTITY.test(value)) return 'xxe_probe';
  if (SQLI.test(value)) return 'sql_injection_probe';
  return null;
}
