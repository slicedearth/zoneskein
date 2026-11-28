import { validateDnsName } from '../dns/names';
import ipaddr from 'ipaddr.js';
import { parseZoneSnippet } from '../zone/parser';
import { recordTarget } from '../zone/record-semantics';
import type { ZoneDocument } from '../zone/types';

export interface AuthoritySample {
  server: string;
  capturedAt: string;
  text: string;
}
export function compareSerial(serial: number, reference: number) {
  const delta = (serial - reference) >>> 0;
  return delta === 0
    ? 'Same'
    : delta === 0x80000000
      ? 'Order undefined'
      : delta < 0x80000000
        ? 'Ahead'
        : 'Behind';
}
function sample(input: string, zone: string) {
  if (!input.trim() || input.length > 65536)
    throw new Error('Paste between 1 and 65,536 characters per observation.');
  const document = parseZoneSnippet(input, { origin: zone });
  if (document.incomplete || document.diagnostics.some((d) => d.severity === 'error'))
    throw new Error(
      'A pasted record could not be read. Use zone-format records or dig output.',
    );
  const flags = /^;;\s*flags:\s*([^;\n]+)/imu.exec(input)?.[1];
  return {
    document,
    aa:
      flags === undefined
        ? 'Not recorded'
        : flags.split(/\s+/u).includes('aa')
          ? 'Set'
          : 'Clear',
  };
}
function names(doc: ZoneDocument, zone: string) {
  return [
    ...new Set(
      doc.records
        .filter(
          (r) => r.owner.toLowerCase() === zone && r.type === 'NS' && r.className === 'IN',
        )
        .flatMap((r) => recordTarget(r, 0)?.absolute.toLowerCase() ?? []),
    ),
  ].sort();
}
function addresses(doc: ZoneDocument, owner: string) {
  return [
    ...new Set(
      doc.records
        .filter(
          (r) =>
            r.owner.toLowerCase() === owner &&
            ['A', 'AAAA'].includes(r.type) &&
            r.className === 'IN',
        )
        .flatMap((r) => {
          const data = r.rdata[0]?.value;
          return data && ipaddr.isValid(data)
            ? [r.type + ' ' + ipaddr.parse(data).toString()]
            : [];
        }),
    ),
  ].sort();
}
export function delegationConsistency(
  name: string,
  parentText: string,
  children: readonly AuthoritySample[],
) {
  const value = validateDnsName(name);
  if (!value.ok || !value.value.ascii) throw new Error('Enter the delegated zone name.');
  if (!children.length || children.length > 12)
    throw new Error('Use one to twelve nameserver observations.');
  const zone = value.value.absolute,
    parent = sample(parentText, zone),
    referral = names(parent.document, zone);
  if (!referral.length) throw new Error('The parent sample needs NS records for ' + zone);
  const rows = children.map((input) => {
    const child = sample(input.text, zone),
      childNames = names(child.document, zone);
    const soa = child.document.records.filter(
      (r) => r.owner.toLowerCase() === zone && r.type === 'SOA' && r.className === 'IN',
    );
    const token = soa[0]?.rdata[2]?.value ?? '';
    const serial =
      soa.length === 1 && /^\d{1,10}$/u.test(token) && Number(token) <= 0xffffffff
        ? Number(token)
        : null;
    return {
      server: input.server.trim() || 'Unnamed server',
      capturedAt: input.capturedAt,
      aa: child.aa,
      names: childNames,
      serial,
      ns: !childNames.length
        ? 'Not recorded'
        : JSON.stringify(referral) === JSON.stringify(childNames)
          ? 'Match'
          : 'Differ',
      glue: referral
        .filter((n) => n === zone || n.endsWith('.' + zone))
        .map((owner) => {
          const a = addresses(parent.document, owner),
            b = addresses(child.document, owner);
          return {
            owner,
            parent: a,
            child: b,
            state: !a.length
              ? 'No glue in parent sample'
              : !b.length
                ? 'Child address not recorded'
                : JSON.stringify(a) === JSON.stringify(b)
                  ? 'Match'
                  : 'Differ',
          };
        }),
    };
  });
  const first = rows.find((v) => v.serial !== null);
  return {
    referral,
    reference: first?.server ?? null,
    rows: rows.map((r) => ({
      ...r,
      serialOrder:
        r.serial === null || first?.serial == null
          ? 'Not recorded'
          : compareSerial(r.serial, first.serial),
    })),
  };
}
