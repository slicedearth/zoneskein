import { ROOT_DNSKEY_CAPTURE } from '../../test/root-dnskey-capture';
import { bytesBase64 } from '../technical-text';
import { encode } from '@dnsquery/dns-packet';
import { expect, it, vi } from 'vitest';
import { replayDnssec } from './replay';
import { ROOT_TRUST_ANCHOR_SOURCE } from './trust-anchors';
const date = '2026-08-13T12:00:00.000Z';
const capture = {
  target: 'example.com.',
  validatorVersion: 4,
  validatedAt: date,
  evidence: [],
  state: 'secure',
  trustAnchorSource: ROOT_TRUST_ANCHOR_SOURCE,
};
it('ignores a stored verdict and never resolves missing packets', async () => {
  const fetch = vi.spyOn(globalThis, 'fetch');
  try {
    const r = await replayDnssec(JSON.stringify(capture));
    expect(r.report.state).toBe('incomplete');
    expect(r.missing).toContain('. DNSKEY');
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});
it('validates local packet binding, capture dates and anchor identity', async () => {
  const packet = {
    name: '.',
    type: 'DNSKEY',
    resolverId: 'google',
    receivedAt: date,
    rawDnsBase64: bytesBase64(
      encode({
        type: 'response',
        id: 0,
        questions: [{ name: '.', class: 'IN', type: 'DNSKEY' }],
      }),
    ),
  };
  const run = (over: object) => replayDnssec(JSON.stringify({ ...capture, ...over }));
  const imported = await run({
    evidence: [packet],
    trustAnchorSource: {},
    steps: [{ state: 'secure' }],
  });
  expect(imported.report.state).not.toBe('secure');
  expect(imported.anchorRecorded).toBe(false);
  expect(imported.report.evidence[0]?.rawDnsBase64).toBe(packet.rawDnsBase64);
  await expect(run({ evidence: [{ ...packet, name: 'example.com.' }] })).rejects.toThrow(
    /match/,
  );
  await expect(
    run({ evidence: [{ ...packet, receivedAt: '2027-01-01T00:00:00.000Z' }] }),
  ).rejects.toThrow(/after validation/);
  await expect(run({ trustAnchorSource: { keysetSha256: 'untrusted' } })).rejects.toThrow(
    /anchor set/,
  );
  await expect(run({ evidence: Array.from({ length: 81 }) })).rejects.toThrow(/too many/);
});

it('revalidates a signed public root packet offline without trusting the saved conclusion', async () => {
  const fetch = vi.spyOn(globalThis, 'fetch');
  try {
    const result = await replayDnssec(
      JSON.stringify({ ...ROOT_DNSKEY_CAPTURE, state: 'bogus' }),
    );
    expect(result.missing).toEqual([]);
    expect(result.report.state).toBe('secure');
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});
