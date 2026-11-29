import { validateDnsName } from './names';
import suffixRules from './public-suffix-icann.txt?raw';
import type { DnsRecordType, ValidatedDnsName } from './types';

const publicSuffixes = new Set(
  suffixRules.split('\n').filter((line) => line !== '' && !line.startsWith('//')),
);

export const COMMON_LOOKUP_PRESETS = [
  { label: 'www', prefix: 'www', types: ['A', 'AAAA', 'CNAME'] },
  { label: 'mail', prefix: 'mail', types: ['A', 'AAAA', 'CNAME'] },
  { label: 'Mail routing (MX)', prefix: '', types: ['MX'] },
  { label: 'DMARC', prefix: '_dmarc', types: ['TXT'] },
] as const satisfies readonly {
  readonly label: string;
  readonly prefix: string;
  readonly types: readonly DnsRecordType[];
}[];

export function commonLookupDomain(input: string): ValidatedDnsName | null {
  const name = validateDnsName(input);
  if (!name.ok || name.value.ascii.includes('_') || name.value.ascii.endsWith('.arpa')) {
    return null;
  }
  const labels = name.value.ascii.split('.');
  let suffixLength = 0;
  for (let index = 0; index < labels.length; index += 1) {
    const suffix = labels.slice(index).join('.');
    const length = labels.length - index;
    if (publicSuffixes.has('!' + suffix)) return index === 0 ? name.value : null;
    if (publicSuffixes.has(suffix)) suffixLength = Math.max(suffixLength, length);
    if (index > 0 && publicSuffixes.has('*.' + suffix)) {
      suffixLength = Math.max(suffixLength, length + 1);
    }
  }
  return suffixLength > 0 && labels.length === suffixLength + 1 ? name.value : null;
}
