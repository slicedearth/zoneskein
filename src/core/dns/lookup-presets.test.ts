import { describe, expect, it } from 'vitest';

import { commonLookupDomain } from './lookup-presets';

describe('eligibility for common lookup names', () => {
  it.each([
    ['example.org', 'example.org'],
    [' Example.COM.AU. ', 'example.com.au'],
    ['example.co.uk', 'example.co.uk'],
    ['www.ck', 'www.ck'],
    ['example.tenant.ck', 'example.tenant.ck'],
    ['täst.de', 'xn--tst-qla.de'],
    ['例子.公司.cn', 'xn--fsqu00a.xn--55qx5d.cn'],
  ])('recognises the exact registered name %s', (input, ascii) => {
    expect(commonLookupDomain(input)?.ascii).toBe(ascii);
  });

  it.each([
    'mail.example.org',
    'WWW.Example.COM.AU.',
    'mail.example.co.uk',
    'mx.eu.example.org',
    '_dmarc.example.org',
    'rotate._domainkey.example.org',
    'tenant.github.io',
    'mail.www.ck',
    'mail.example.tenant.ck',
    '邮件.例子.公司.cn',
    'co.uk',
    'com.au',
    'tenant.ck',
    '.',
    '',
    'example.invalid',
    'localhost',
    '127.0.0.1',
    '2001:db8::1',
    '192.in-addr.arpa',
    'https://example.org/path',
  ])('does not offer shortcuts for %j', (input) => {
    expect(commonLookupDomain(input)).toBeNull();
  });
});
