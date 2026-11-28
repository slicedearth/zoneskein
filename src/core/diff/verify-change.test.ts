import { encode } from '@dnsquery/dns-packet';
import { expect, it } from 'vitest';
import { decodeDnsMessage } from '../dns/wire';
import { validateDnsName } from '../dns/names';
import { observedAnswer } from '../dns/response-view';
import { RESOLVERS } from '../doh/resolvers';
import { parseZoneSnippet } from '../zone/parser';
import { compareZoneDocuments } from './compare';
import { verificationTargets, verifyChangeAnswer } from './verify-change';
const label = 'www.example.org.';
function zone(data: string) {
  return parseZoneSnippet(data, { origin: 'example.org' });
}
function target(before: string, after: string) {
  const a = zone(before),
    b = zone(after);
  const t = verificationTargets(a, b, compareZoneDocuments(a, b))[0];
  if (!t) throw new Error('Missing change');
  return t;
}
function reply(values: string[], flags = 0x8180, alias = false) {
  const q = validateDnsName(label);
  if (!q.ok) throw new Error(q.error.message);
  const answers = values.map((data) => ({
    type: 'A' as const,
    name: label,
    data,
    class: 'IN' as const,
    ttl: 63,
  }));
  const msg = decodeDnsMessage(
    encode({
      type: 'response',
      id: 0,
      flags,
      questions: [{ name: label, type: 'A' }],
      answers: alias
        ? [{ type: 'CNAME', name: label, data: 'alias.example.org.', ttl: 60 }]
        : answers,
    }),
  );
  return {
    message: msg,
    question: { type: 'A' as const, name: q.value },
    receivedAt: '2026-11-28T01:00:00Z',
    resolver: RESOLVERS.google,
    cache: 'miss' as const,
    queryTimeMs: 2,
  };
}
const line = (v: string, ttl = 300) => 'www ' + String(ttl) + ' IN A ' + v;
it('compares the full intended RRset rather than accepting one matching record', () => {
  const t = target(line('192.0.2.1'), line('192.0.2.2') + '\n' + line('192.0.2.3'));
  expect(verifyChangeAnswer(t, reply(['192.0.2.3', '192.0.2.2'])).status).toBe(
    'Intended state seen',
  );
  expect(verifyChangeAnswer(t, reply(['192.0.2.1'])).status).toBe('Previous state still seen');
  expect(verifyChangeAnswer(t, reply(['192.0.2.2'])).status).toBe('Different answer');
});
it('separates TTL changes, negative responses and incomplete observations', () => {
  const ttl = target(line('192.0.2.1'), line('192.0.2.1', 60));
  expect(verifyChangeAnswer(ttl, reply(['192.0.2.1']))).toMatchObject({
    status: 'Values unchanged; TTL shown separately',
    ttl: [63],
  });
  const remove = target(line('192.0.2.1'), '');
  expect(verifyChangeAnswer(remove, reply([])).status).toBe('Inconclusive');
  expect(verifyChangeAnswer(remove, reply([], 0x8580))).toMatchObject({
    outcome: 'No A records returned',
    status: 'Intended state seen',
  });
  expect(verifyChangeAnswer(remove, reply([], 0x8583))).toMatchObject({
    outcome: 'Name does not exist',
    status: 'Intended state seen',
  });
  for (const response of [
    reply([], 0x8182),
    reply([], 0x8185),
    reply([], 0x8383),
    reply([], 0x8180, true),
  ])
    expect(verifyChangeAnswer(remove, response).status).toBe('Inconclusive');
  const policy = reply([], 0x8583);
  expect(
    observedAnswer({
      ...policy,
      message: {
        ...policy.message,
        edns: {
          udpPayloadSize: 1232,
          version: 0,
          extendedResponseCode: 0,
          dnssecOk: false,
          extendedErrors: [{ code: 15, name: 'Blocked' }],
        },
      },
    }).label,
  ).toBe('Answer restricted by resolver policy');
  expect(observedAnswer(reply([], 0x8183, true)).label).toBe('Alias target does not exist');
});
