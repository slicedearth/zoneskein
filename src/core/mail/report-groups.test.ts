import { gzipSync, zipSync } from 'fflate';
import { expect, it } from 'vitest';
import { extractMailReportPayloads } from './report-archive';
import { groupMailReports } from './report-groups';
import { parseReportPayload } from './parse-report';
const input = (count: number) =>
  new TextEncoder().encode(
    JSON.stringify({
      'organization-name': 'Sender',
      'report-id': 'A',
      policies: [
        {
          policy: { 'policy-domain': 'example.org', 'policy-type': 'sts' },
          summary: {
            'total-successful-session-count': count,
            'total-failure-session-count': 0,
          },
        },
      ],
    }),
  );
it('counts the same bytes once across raw, ZIP and gzip inputs and retains each source', async () => {
  const bytes = input(3);
  const sources: [string, Uint8Array][] = [
    ['first.json', bytes],
    ['second.zip', zipSync({ 'nested.json': bytes })],
    ['third.json.gz', gzipSync(bytes)],
  ];
  const parsed = await Promise.all(
    sources.flatMap(([name, source]) =>
      extractMailReportPayloads(name, source).map((p) => parseReportPayload(name, p)),
    ),
  );
  const groups = groupMailReports(parsed);
  expect(groups).toHaveLength(1);
  expect(groups[0]).toMatchObject({
    conflict: false,
    names: ['first.json', 'second.zip › nested.json', 'third.json.gz › third.json'],
    report: { summary: { successful: 3 } },
  });
  const different = await parseReportPayload('different.json', {
    name: 'different.json',
    bytes: input(4),
  });
  expect(groupMailReports([...parsed, different]).map((g) => g.conflict)).toEqual([true, true]);
});
it('does not merge merely similar filenames or unknown report identities', async () => {
  const a = await parseReportPayload('mail.json', { name: 'mail.json', bytes: input(3) });
  if (a.kind !== 'tls') throw new Error('Expected TLS');
  const b = { ...a, digest: 'different', report: { ...a.report, reportId: '' } };
  expect(groupMailReports([a, b]).map((g) => g.conflict)).toEqual([false, false]);
});
