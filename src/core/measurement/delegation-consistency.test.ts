import { expect, it } from 'vitest';
import { compareSerial, delegationConsistency } from './delegation-consistency';
const parent =
  '@ 300 IN NS ns\n@ 300 IN NS outside.test.\nns 90 IN A 192.0.2.1\noutside.test. 60 IN A 192.0.2.9';
const child = (serial: number) =>
  ';; flags: qr aa; QUERY: 1\n@ 300 IN SOA ns hostmaster ' +
  String(serial) +
  ' 10 20 30 40\n@ 300 IN NS ns\nns 100 IN A 192.0.2.2';
it('distinguishes absent observations, true disagreement and serial wraparound', () => {
  const result = delegationConsistency('example.org', parent, [
    { server: 'one', capturedAt: '', text: child(4294967295) },
    { server: 'two', capturedAt: '', text: child(0) },
    { server: 'three', capturedAt: '', text: '@ 60 IN TXT "sample"' },
  ]);
  expect(result.rows[0]).toMatchObject({
    ns: 'Differ',
    aa: 'Set',
    glue: [
      {
        owner: 'ns.example.org.',
        state: 'Differ',
        parent: ['A 192.0.2.1'],
        child: ['A 192.0.2.2'],
      },
    ],
  });
  expect(result.rows[1]?.serialOrder).toBe('Ahead');
  expect(result.rows[2]).toMatchObject({
    ns: 'Not recorded',
    aa: 'Not recorded',
    serial: null,
    glue: [{ state: 'Child address not recorded' }],
  });
  expect(compareSerial(0x80000000, 0)).toBe('Order undefined');
  expect(compareSerial(0xffffffff, 0)).toBe('Behind');
});
it('requires a real parent referral and bounded child observations', () => {
  expect(() => delegationConsistency('example.org', child(1), [])).toThrow(/one to twelve/);
  expect(() =>
    delegationConsistency('example.org', '@ 60 IN A 192.0.2.1', [
      { server: 'a', capturedAt: '', text: child(0) },
    ]),
  ).toThrow(/needs NS/);
});
