import { observedAnswer } from '../dns/response-view';
import { dnsRecordTypeCode, parseGenericRecordType } from '../dns/record-types';
import { DNS_RECORD_TYPES, type DnsRecordType, type DnsResponse } from '../dns/types';
import { bindRecord } from '../dns/presentation';
import { parseZoneSnippet } from '../zone/parser';
import { canonicalRdataKey } from '../zone/record-semantics';
import type { ZoneDocument, ZoneRecord } from '../zone/types';
import type { DiffReport } from './types';

export interface VerificationTarget {
  owner: string;
  type: string;
  before: readonly ZoneRecord[];
  after: readonly ZoneRecord[];
}
export function verificationTargets(
  before: ZoneDocument,
  after: ZoneDocument,
  report: DiffReport,
): VerificationTarget[] {
  if (before.incomplete || after.incomplete || report.status !== 'complete') return [];
  const keys = new Map<string, VerificationTarget>();
  const id = (owner: string, type: string) => owner.toLowerCase() + '|' + type.toUpperCase();
  for (const c of report.changes)
    if (c.category !== 'formatting-only')
      keys.set(id(c.owner, c.type), { owner: c.owner, type: c.type, before: [], after: [] });
  for (const [side, doc] of [
    ['before', before],
    ['after', after],
  ] as const) {
    const grouped = new Map<string, ZoneRecord[]>();
    for (const r of doc.records) {
      const k = id(r.owner, r.type);
      if (!keys.has(k)) continue;
      const group = grouped.get(k) ?? [];
      group.push(r);
      grouped.set(k, group);
    }
    for (const [k, rows] of grouped) {
      const target = keys.get(k);
      if (target) target[side] = rows;
    }
  }
  return [...keys.values()];
}
export function verifiableType(type: string): DnsRecordType | null {
  if ((DNS_RECORD_TYPES as readonly string[]).includes(type)) return type as DnsRecordType;
  const n = dnsRecordTypeCode(type);
  if (n === null) return null;
  const generic = parseGenericRecordType(String(n));
  return generic.ok ? generic.type : null;
}
function setKey(records: readonly ZoneRecord[]) {
  const keys = records.map((r) =>
    r.className.toUpperCase() === 'IN' ? canonicalRdataKey(r) : null,
  );
  return keys.includes(null) ? null : JSON.stringify([...new Set(keys)].sort());
}
export function verifyChangeAnswer(target: VerificationTarget, response: DnsResponse) {
  const view = observedAnswer(response);
  const previous = setKey(target.before),
    intended = setKey(target.after);
  const records = view.records.map(
    (r) => parseZoneSnippet(bindRecord(r), { origin: '.' }).records[0],
  );
  const rows = records.flatMap((r) => (r ? [r] : []));
  const actual = setKey(rows);
  const name = response.question.name.absolute.toLowerCase();
  let status = 'Inconclusive';
  // A target reached through an alias is not the RRset at the planned owner.
  if (
    name === target.owner.toLowerCase() &&
    dnsRecordTypeCode(response.question.type) === dnsRecordTypeCode(target.type) &&
    ((view.kind !== 'empty' && view.kind !== 'missing') ||
      response.message.flags.authoritativeAnswer ||
      response.message.authorities.some(
        (r) =>
          r.type === 'SOA' &&
          r.class === 'IN' &&
          (r.owner === '.' ||
            name === r.owner.toLowerCase() ||
            name.endsWith('.' + r.owner.toLowerCase())),
      )) &&
    !view.aliases.length &&
    ['empty', 'missing', 'records'].includes(view.kind) &&
    previous !== null &&
    intended !== null &&
    actual !== null &&
    rows.length === records.length
  ) {
    status =
      actual === intended && actual === previous
        ? 'Values unchanged; TTL shown separately'
        : actual === intended
          ? 'Intended state seen'
          : actual === previous
            ? 'Previous state still seen'
            : 'Different answer';
  }
  return {
    status,
    outcome: view.label,
    ttl: view.records.map((r) => r.ttl),
    when: response.receivedAt,
    resolver: response.resolver.label,
    values: view.records.map(bindRecord),
  };
}
