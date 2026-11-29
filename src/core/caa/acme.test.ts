import { it, expect, vi } from 'vitest';
import { challengeNames, checkDnsChallenge } from './acme';
import { DnsQueryRun } from '../doh/query-run';
import { RESOLVERS } from '../doh/resolvers';
import type { DnsRecord, DnsResolver } from '../dns/types';
it.each(['CNAME', 'DNAME'] as const)(
  'follows %s for wildcard TXT but checks CAA on the original identifier',
  async (alias) => {
    const target = alias === 'CNAME' ? 'validation.example.net' : '_acme-challenge.example.net';
    const value = 'a'.repeat(43),
      calls: string[] = [];
    const lookup: DnsResolver = {
      definition: RESOLVERS.google,
      query: vi.fn<DnsResolver['query']>(async (q) => {
        await Promise.resolve();
        calls.push(q.name.ascii + ' ' + q.type);
        const fixture = (type: string, typeCode: number, data: unknown): DnsRecord => ({
          type,
          typeCode,
          data,
          owner: q.name.absolute,
          class: 'IN',
          ttl: 300,
          rawRdata:
            type === 'TXT'
              ? Uint8Array.from([43, ...new TextEncoder().encode(value)])
              : new Uint8Array(),
          section: 'answer',
        });
        const answers =
          q.type === 'TXT'
            ? q.name.ascii === '_acme-challenge.example.org'
              ? [
                  alias === 'CNAME'
                    ? fixture('CNAME', 5, target + '.')
                    : { ...fixture('DNAME', 39, 'example.net.'), owner: 'example.org.' },
                ]
              : [fixture('TXT', 16, [Uint8Array.from(new TextEncoder().encode(value))])]
            : q.type === 'CAA'
              ? [fixture('CAA', 257, { flags: 0, tag: 'issuewild', value: 'ca.example' })]
              : [fixture('NS', 2, 'ns.example.net.')];
        return {
          cache: 'miss',
          queryTimeMs: 1,
          receivedAt: new Date().toISOString(),
          question: q,
          resolver: RESOLVERS.google,
          message: {
            answers,
            authorities: [],
            additionals: [],
            responseCode: 'NOERROR',
            raw: new Uint8Array(),
            questions: [],
            id: 0,
            messageBytes: 0,
            flags: {
              authenticatedData: false,
              authoritativeAnswer: false,
              checkingDisabled: false,
              recursionAvailable: true,
              recursionDesired: true,
              truncated: false,
            },
          },
        };
      }),
    };
    const result = await checkDnsChallenge('*.example.org', value, lookup, new DnsQueryRun());
    expect(calls).toEqual([
      '_acme-challenge.example.org TXT',
      target + ' TXT',
      target + ' NS',
      'example.org CAA',
    ]);
    expect(result).toMatchObject({
      status: 'Expected TXT found',
      tag: 'issuewild',
      caaOwner: 'example.org',
      hops: [target],
      ns: ['ns.example.net.'],
    });
    expect(() => challengeNames('example.*.org')).toThrow();
    await expect(
      checkDnsChallenge('example.org', 'not a public digest', lookup, new DnsQueryRun()),
    ).rejects.toThrow(/43-character/);
  },
);
