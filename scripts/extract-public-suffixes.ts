import { readFileSync } from 'node:fs';
import { domainToASCII } from 'node:url';

const sourceFile = process.argv[2];
if (sourceFile === undefined)
  throw new Error('Usage: node scripts/extract-public-suffixes.ts <public_suffix_list.dat>');

const source = readFileSync(sourceFile, 'utf8').replaceAll('\r\n', '\n');
const licence =
  /^\/\/ This Source Code Form[^\n]*\n\/\/ License, v\. 2\.0\.[^\n]*\n\/\/ file,[^\n]*https:\/\/mozilla\.org\/MPL\/2\.0\/\./u.exec(
    source,
  )?.[0];
const version = /^\/\/ VERSION: [\w-]+$/mu.exec(source)?.[0];
const commit = /^\/\/ COMMIT: [a-f0-9]{40}$/mu.exec(source)?.[0];
const section =
  /\/\/ ===BEGIN ICANN DOMAINS===\n([\s\S]*?)\n\/\/ ===END ICANN DOMAINS===/u.exec(source)?.[1];
if (!licence || !version || !commit || !section)
  throw new Error('Expected an official Public Suffix List snapshot.');

const rules = section
  .split('\n')
  .map((line) => line.trim())
  .filter((line) => line !== '' && !line.startsWith('//'))
  .map((line) => {
    const prefix = line.startsWith('*.') ? '*.' : line.startsWith('!') ? '!' : '';
    const ascii = domainToASCII(line.slice(prefix.length));
    if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/u.test(ascii))
      throw new Error('The public suffix list contains an invalid rule.');
    return prefix + ascii;
  });
if (rules.length < 1_000 || rules.length > 12_000 || new Set(rules).size !== rules.length) {
  throw new Error('Unexpected public suffix rule count or duplicates.');
}

process.stdout.write(
  [
    licence,
    '',
    '// ICANN rules in ASCII form, extracted from https://publicsuffix.org/list/public_suffix_list.dat.',
    version,
    commit,
    '',
    ...rules,
    '',
  ].join('\n'),
);
