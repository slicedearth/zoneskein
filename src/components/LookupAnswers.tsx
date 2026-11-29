import { useMemo } from 'react';
import ipaddr from 'ipaddr.js';
import { dnsRecordIdentity } from '../core/dns/record-identity';
import { parseRecordView } from '../core/dns/records';
import { observedAnswer, queryFailureLabels } from '../core/dns/response-view';
import type {
  DnsQueryError,
  DnsQuestion,
  DnsRecord,
  DnsResponse,
  ResolverId,
} from '../core/dns/types';
import { RESOLVERS } from '../core/doh/resolvers';
import { escapeTechnicalText } from '../core/technical-text';
import { compareDnsGraphObservations } from '../core/evidence/resolver-comparison';

export type LookupObservation = { question: DnsQuestion; resolverId: ResolverId } & (
  { outcome: 'response'; response: DnsResponse } | { outcome: 'error'; error: DnsQueryError }
);

interface AnswerGroup {
  hasAnswers: boolean;
  records: readonly DnsRecord[];
  label: string;
  sources: string[];
  ttls: Map<string, number[]>;
}

function summarise(results: readonly LookupObservation[]) {
  const byType = new Map<string, Map<string, AnswerGroup>>();
  for (const result of results) {
    const type = result.question.type;
    let groups = byType.get(type);
    if (!groups) {
      groups = new Map();
      byType.set(type, groups);
    }
    const reply = result.outcome === 'response' ? observedAnswer(result.response) : null;
    const label =
      result.outcome === 'error'
        ? queryFailureLabels[result.error.code]
        : (reply?.label ?? 'No response');
    const records = reply ? [...reply.aliases, ...reply.records] : [];
    const key = JSON.stringify([
      reply?.kind ?? 'error',
      label,
      records.map(dnsRecordIdentity).sort(),
    ]);
    let group = groups.get(key);
    if (!group) {
      group = {
        hasAnswers: reply?.kind === 'records',
        records,
        label,
        sources: [],
        ttls: new Map(),
      };
      groups.set(key, group);
    }
    group.sources.push(RESOLVERS[result.resolverId].label);
    for (const r of records) {
      const id = dnsRecordIdentity(r);
      const ttls = group.ttls.get(id) ?? [];
      ttls.push(r.ttl);
      group.ttls.set(id, ttls);
    }
  }
  return byType;
}

function ttlLabel(ttls: readonly number[]) {
  const low = Math.min(...ttls),
    high = Math.max(...ttls);
  return low === high ? `${String(low)} s` : `${String(low)}–${String(high)} s`;
}

export function LookupAnswers({
  results,
  compare,
}: {
  results: readonly LookupObservation[];
  compare: boolean;
}) {
  const groups = useMemo(() => summarise(results), [results]);
  const assessments = useMemo(
    () =>
      compare
        ? compareDnsGraphObservations(
            results.map((r) => ({
              questionName: r.question.name.absolute,
              questionType: r.question.type,
              resolverLabel: RESOLVERS[r.resolverId].label,
              ...(r.outcome === 'response'
                ? { response: r.response }
                : { error: r.error.message }),
            })),
          )
        : [],
    [compare, results],
  );
  return (
    <table className="lookup-answers">
      <caption className="visually-hidden">DNS answers by record type</caption>
      <colgroup>
        <col className="answer-type-column" />
        <col />
        <col className="answer-ttl-column" />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">Type</th>
          <th scope="col">Answer</th>
          <th scope="col">TTL</th>
        </tr>
      </thead>
      {[...groups].map(([type, groupMap]) => {
        const assessment = assessments.find((a) => a.questionType === type);
        const differences = assessment?.differences.filter((d) => d.kind !== 'ttl') ?? [];
        const note =
          assessment?.state === 'incomplete' || assessment?.state === 'unavailable'
            ? 'Comparison incomplete'
            : differences.map((d) => d.label).join(' · ');
        return (
          <tbody key={type}>
            {[...groupMap.values()].map((group, gi) => {
              const rows = group.records.length ? group.records : [null];
              return rows.map((r, ri) => {
                const otherOwner =
                  r &&
                  r.owner.replace(/\.$/u, '').toLowerCase() !== results[0]?.question.name.ascii;
                return (
                  <tr key={String(gi) + '-' + String(ri)}>
                    <th scope="row">{r?.type ?? type}</th>
                    <td>
                      {r ? (
                        <>
                          <code className="technical-value" dir="ltr">
                            {r.type === 'AAAA' &&
                            typeof r.data === 'string' &&
                            ipaddr.IPv6.isValid(r.data)
                              ? ipaddr.IPv6.parse(r.data).toRFC5952String()
                              : parseRecordView(r).text}
                          </code>
                          {otherOwner ? (
                            <small>
                              Owner: <bdi dir="ltr">{escapeTechnicalText(r.owner)}</bdi>
                            </small>
                          ) : null}
                        </>
                      ) : (
                        group.label
                      )}
                      {r && ri === rows.length - 1 && !group.hasAnswers ? (
                        <small>{group.label}</small>
                      ) : null}
                      {compare && groupMap.size > 1 && ri === 0 ? (
                        <small>{group.sources.join(' · ')}</small>
                      ) : null}
                      {ri === 0 && gi === 0 && note ? (
                        <small className="comparison-note">{note}</small>
                      ) : null}
                    </td>
                    <td>
                      {r ? ttlLabel(group.ttls.get(dnsRecordIdentity(r)) ?? [r.ttl]) : '—'}
                    </td>
                  </tr>
                );
              });
            })}
          </tbody>
        );
      })}
    </table>
  );
}
