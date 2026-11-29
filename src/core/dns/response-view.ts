import { reachableAnswerRecords } from './answer-chain';
import type { DnsQueryErrorCode, DnsRecord, DnsResponse } from './types';

export const queryFailureLabels: Record<DnsQueryErrorCode, string> = {
  aborted: 'Lookup cancelled',
  'budget-exhausted': 'Query limit reached',
  cooldown: 'Resolver cooling down',
  'http-error': 'Connection failed',
  'invalid-response': 'Invalid reply',
  'rate-limited': 'Too many requests',
  timeout: 'Resolver timed out',
  'transport-error': 'Could not reach resolver',
};

export function replyLabel(code: string): string {
  switch (code) {
    case 'NOERROR':
      return 'Resolver replied';
    case 'NXDOMAIN':
      return 'Name does not exist';
    case 'SERVFAIL':
      return 'Resolver could not answer';
    case 'REFUSED':
      return 'Resolver refused the query';
    case 'FORMERR':
      return 'Resolver rejected the question';
    case 'NOTIMP':
      return 'Query not supported';
    default:
      return 'Unexpected resolver reply';
  }
}

export function observedAnswer(response: DnsResponse): {
  kind: 'records' | 'empty' | 'missing' | 'alias' | 'referral' | 'unknown';
  label: string;
  records: readonly DnsRecord[];
  aliases: readonly DnsRecord[];
} {
  const { question, message } = response;
  const chain = reachableAnswerRecords(question.name.absolute, message.answers, question.type);
  const other = { records: [], aliases: chain.aliases };
  if (message.flags.truncated || chain.error)
    return { ...other, kind: 'unknown', label: 'Incomplete answer' };
  if (message.edns?.extendedErrors.some((e) => [15, 16, 17, 18].includes(e.code)))
    return { ...other, kind: 'unknown', label: 'Answer restricted by resolver policy' };
  if (message.responseCode === 'NXDOMAIN' && chain.records.length)
    return { ...other, kind: 'unknown', label: 'Conflicting answer' };
  if (message.responseCode === 'NXDOMAIN')
    return {
      ...other,
      kind: 'missing',
      label: chain.aliases.length ? 'Alias target does not exist' : 'Name does not exist',
    };
  if (message.responseCode !== 'NOERROR')
    return { ...other, kind: 'unknown', label: replyLabel(message.responseCode) };
  if (chain.records.length) {
    const count = chain.records.length;
    const label =
      question.type === 'A' || question.type === 'AAAA'
        ? count === 1
          ? 'address'
          : 'addresses'
        : count === 1
          ? 'record'
          : 'records';
    return {
      kind: 'records',
      label: `${String(count)} ${label}`,
      records: chain.records,
      aliases: chain.aliases,
    };
  }
  if (chain.aliases.length)
    return {
      ...other,
      kind: 'alias',
      label: `Alias returned without a ${question.type} answer`,
    };
  if (
    message.authorities.some((r) => r.type === 'NS') &&
    !message.authorities.some((r) => r.type === 'SOA')
  )
    return { ...other, kind: 'referral', label: 'Referred to another nameserver' };
  return { ...other, kind: 'empty', label: `No ${question.type} records returned` };
}
