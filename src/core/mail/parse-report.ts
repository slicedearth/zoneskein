import { parseDmarcAggregateXml } from './dmarc-aggregate';
import { parseTlsAggregateJson } from './tlsrpt';
import type { MailReportPayload } from './report-archive';
import type { ParsedReport } from './report-groups';
export async function parseReportPayload(
  container: string,
  payload: MailReportPayload,
): Promise<ParsedReport> {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(payload.bytes);
  const hash = await crypto.subtle.digest('SHA-256', Uint8Array.from(payload.bytes));
  const common = {
    name: container === payload.name ? container : container + ' › ' + payload.name,
    octets: payload.bytes.length,
    digest: Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join(''),
  };
  return payload.name.toLowerCase().endsWith('.json') || text.trimStart().startsWith('{')
    ? { ...common, kind: 'tls', report: parseTlsAggregateJson(text) }
    : { ...common, kind: 'dmarc', report: parseDmarcAggregateXml(text) };
}
