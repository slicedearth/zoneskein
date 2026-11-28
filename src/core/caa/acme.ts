import { validateDnsName } from '../dns/names';
import { queryPolicyRecords, type PolicyQueryResult } from '../dns/policy-query';
import { reachableAnswerRecords } from '../dns/answer-chain';
import type { DnsResolver } from '../dns/types';
import type { DnsQueryRun } from '../doh/query-run';
import { caaParentWalk } from './parser';
import { discoverCaaPolicy } from './discovery';

export function challengeNames(input: string) {
  const trimmed = input.trim(),
    wildcard = trimmed.startsWith('*.');
  const domain = validateDnsName(wildcard ? trimmed.slice(2) : trimmed);
  if (!domain.ok || !domain.value.ascii || domain.value.ascii.includes('_'))
    throw new Error('Enter a certificate domain, optionally starting with *.');
  const owner = validateDnsName('_acme-challenge.' + domain.value.ascii);
  if (!owner.ok) throw new Error(owner.error.message);
  return { domain: domain.value.ascii, owner: owner.value.ascii, wildcard };
}

export async function checkDnsChallenge(
  input: string,
  expected: string,
  resolver: DnsResolver,
  run: DnsQueryRun,
) {
  const { domain, owner, wildcard } = challengeNames(input);
  const digest = expected.trim();
  if (digest && !/^[A-Za-z0-9_-]{43}$/u.test(digest))
    throw new Error('Use the 43-character public TXT value from your certificate client.');
  async function ask(name: string, type: 'TXT' | 'NS' | 'CAA') {
    if (run.cancelled) throw new Error('Check cancelled.');
    return queryPolicyRecords(resolver, run, name, type);
  }
  const hops: string[] = [],
    seen = new Set<string>([owner]);
  let current = owner,
    txt: PolicyQueryResult;
  // Recursive answers normally include the target. Some resolvers return only the alias.
  for (;;) {
    txt = await ask(current, 'TXT');
    if (txt.error || txt.responseCode !== 'NOERROR') break;
    const chain = reachableAnswerRecords(current, txt.answers, 'TXT');
    if (chain.error) throw new Error(chain.error);
    let next = current;
    for (const alias of chain.aliases) {
      if (alias.type !== 'CNAME' || typeof alias.data !== 'string') continue;
      const validated = validateDnsName(alias.data);
      if (!validated.ok) throw new Error('Invalid challenge alias.');
      next = validated.value.ascii;
      if (seen.has(next) || hops.length >= 8)
        throw new Error('The challenge alias chain loops or is too long.');
      seen.add(next);
      hops.push(next);
    }
    if (next === current || txt.records.length) {
      current = next;
      break;
    }
    current = next;
  }
  const enclosing = caaParentWalk(current, 12);
  let ns: PolicyQueryResult | undefined,
    nsOwner = current;
  for (const name of enclosing.names) {
    nsOwner = name;
    ns = await ask(name, 'NS');
    if (ns.error || !['NOERROR', 'NXDOMAIN'].includes(ns.responseCode) || ns.records.length)
      break;
  }
  const parents = caaParentWalk(domain);
  const policy = await discoverCaaPolicy(
    parents.names,
    (name) => ask(name, 'CAA'),
    () => run.cancelled,
  );
  const caaIncomplete =
    policy.errors.length > 0 || (!policy.records.length && parents.truncated);
  const tag =
    wildcard && policy.records.some((r) => r.tag.toLowerCase() === 'issuewild')
      ? 'issuewild'
      : 'issue';
  const complete =
    !txt.error && (txt.responseCode === 'NOERROR' || txt.responseCode === 'NXDOMAIN');
  return {
    owner,
    hops,
    values: txt.values,
    observedAt: new Date().toISOString(),
    resolver: resolver.definition.label,
    status: !complete
      ? 'Could not check TXT'
      : !txt.values.length
        ? 'No challenge TXT returned'
        : !digest
          ? 'Challenge TXT found'
          : txt.values.includes(digest)
            ? 'Expected TXT found'
            : 'Expected TXT not found',
    nsOwner,
    ns: (ns?.records ?? []).flatMap((r) => (typeof r.data === 'string' ? [r.data] : [])),
    nsUnavailable:
      !ns ||
      !!ns.error ||
      !['NOERROR', 'NXDOMAIN'].includes(ns.responseCode) ||
      (enclosing.truncated && !ns.records.length),
    caaOwner: policy.source ?? domain,
    caa: policy.records.filter((r) => r.tag.toLowerCase() === tag),
    policyRecords: policy.records,
    tag,
    caaIncomplete,
  };
}
