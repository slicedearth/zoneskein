import { validateDnsName } from '../dns/names';
import { dnsRecordTypeCode } from '../dns/record-types';
import { decodeDnsMessage, MAX_DNS_MESSAGE_BYTES } from '../dns/wire';
import { RESOLVERS } from '../doh/resolvers';
import type { DnsResponse, ResolverId, DnsRecordType } from '../dns/types';
import { DNSSEC_APPLICATION_TYPES, type DnssecApplicationType } from './application';
import { validateDnssecChain } from './chain';
import { ROOT_TRUST_ANCHOR_SOURCE } from './trust-anchors';
import { wireQuestionMatches } from './wire-evidence';

export const MAX_REPLAY_BYTES = 10 * 1024 * 1024;
type CaptureFields = Partial<
  Record<
    | 'validatorVersion'
    | 'evidence'
    | 'target'
    | 'validatedAt'
    | 'trustAnchorSource'
    | 'keysetSha256'
    | 'requestedType'
    | 'application'
    | 'type'
    | 'name'
    | 'rawDnsBase64'
    | 'receivedAt'
    | 'resolverId',
    unknown
  >
>;
function obj(v: unknown): CaptureFields {
  if (!v || typeof v !== 'object' || Array.isArray(v))
    throw new Error('Invalid DNSSEC evidence structure.');
  return v;
}
function date(v: unknown) {
  if (
    typeof v !== 'string' ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(v) ||
    !Number.isFinite(Date.parse(v)) ||
    new Date(v).toISOString() !== v
  )
    throw new Error('Invalid capture time.');
  return v;
}
export async function replayDnssec(source: string, signal?: AbortSignal) {
  if (
    source.length > MAX_REPLAY_BYTES ||
    new TextEncoder().encode(source).length > MAX_REPLAY_BYTES
  )
    throw new Error('Evidence exceeds the 10 MiB limit.');
  const doc = obj(JSON.parse(source) as unknown);
  if (
    doc.validatorVersion !== 4 ||
    !Array.isArray(doc.evidence) ||
    doc.evidence.length > 80 ||
    typeof doc.target !== 'string'
  )
    throw new Error('Unsupported DNSSEC bundle or too many questions.');
  const target = validateDnsName(doc.target);
  if (!target.ok) throw new Error('Invalid validation target.');
  const asOf = date(doc.validatedAt),
    fingerprint = doc.trustAnchorSource ? obj(doc.trustAnchorSource).keysetSha256 : undefined;
  if (fingerprint !== undefined && fingerprint !== ROOT_TRUST_ANCHOR_SOURCE.keysetSha256)
    throw new Error('The captured anchor set differs from the one available locally.');
  const requested =
    doc.requestedType ?? (doc.application ? obj(doc.application).type : undefined);
  if (
    requested !== undefined &&
    !(DNSSEC_APPLICATION_TYPES as readonly unknown[]).includes(requested)
  )
    throw new Error('Unsupported application record type.');
  const packets = new Map<string, (DnsResponse | null)[]>();
  for (const value of doc.evidence) {
    if (signal?.aborted) throw new Error('Replay cancelled.');
    const e = obj(value);
    if (
      typeof e.name !== 'string' ||
      typeof e.type !== 'string' ||
      dnsRecordTypeCode(e.type) === null
    )
      throw new Error('Invalid captured question.');
    const parsed = validateDnsName(e.name);
    if (!parsed.ok) throw new Error('Invalid captured DNS name.');
    const key = parsed.value.absolute + '|' + e.type;
    const entries = packets.get(key) ?? [];
    packets.set(key, entries);
    if (e.rawDnsBase64 === undefined) {
      entries.push(null);
      continue;
    }
    if (
      typeof e.rawDnsBase64 !== 'string' ||
      e.rawDnsBase64.length > 4 * Math.ceil(MAX_DNS_MESSAGE_BYTES / 3) ||
      e.rawDnsBase64.length % 4 !== 0 ||
      !/^[A-Za-z0-9+/]+={0,2}$/u.test(e.rawDnsBase64)
    )
      throw new Error('Invalid encoded DNS packet.');
    if (typeof e.resolverId !== 'string' || !Object.hasOwn(RESOLVERS, e.resolverId))
      throw new Error('Unknown captured resolver.');
    const bytes = Uint8Array.from(atob(e.rawDnsBase64), (c) => c.charCodeAt(0));
    const message = decodeDnsMessage(bytes),
      receivedAt = date(e.receivedAt);
    if (receivedAt > asOf) throw new Error('A packet is dated after validation.');
    const type = e.type as DnsRecordType;
    const response: DnsResponse = {
      message,
      question: { name: parsed.value, type },
      resolver: RESOLVERS[e.resolverId as ResolverId],
      receivedAt,
      queryTimeMs: 0,
      cache: 'miss',
    };
    const q = message.questions[0];
    if (
      message.id !== 0 ||
      message.flags.truncated ||
      message.questions.length !== 1 ||
      q?.class !== 'IN' ||
      dnsRecordTypeCode(q.type) !== dnsRecordTypeCode(type) ||
      !wireQuestionMatches(response, parsed.value.absolute, type)
    )
      throw new Error('A packet does not match its captured question.');
    entries.push(response);
  }
  const missing: string[] = [];
  const report = await validateDnssecChain(
    target.value.absolute,
    (name, type) => {
      const row = packets.get(name.toLowerCase() + '|' + type)?.shift();
      if (!row) {
        missing.push(name + ' ' + type);
        return Promise.reject(new Error('Missing packet: ' + name + ' ' + type));
      }
      return Promise.resolve(row);
    },
    {
      now: Date.parse(asOf),
      ...(signal ? { signal } : {}),
      ...(requested ? { rrsetType: requested as DnssecApplicationType } : {}),
    },
  );
  return { report, missing, asOf, anchorRecorded: fingerprint !== undefined };
}
