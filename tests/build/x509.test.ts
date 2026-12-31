import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { expect, it } from 'vitest';

import { inspectCertificate } from '../../src/core/mail/certificate.ts';

it('preserves the certificate and public key bytes used for TLSA matching', async () => {
  const pem = await readFile('scripts/icann-root-ca.pem', 'utf8');
  const reference = new X509Certificate(pem);
  const { der, inspection } = await inspectCertificate(pem);

  expect(inspection.subject).toContain('CN=ICANN Root CA');
  expect(inspection.extensions).toContain('2.5.29.19');
  expect(inspection.fingerprintSha256).toBe(reference.fingerprint256.replaceAll(':', ''));
  expect(der).toEqual(new Uint8Array(reference.raw));
  expect(inspection.spki).toEqual(
    new Uint8Array(reference.publicKey.export({ format: 'der', type: 'spki' })),
  );
});
