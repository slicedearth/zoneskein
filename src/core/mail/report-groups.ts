import type { DmarcAggregateReport } from './dmarc-aggregate';
import type { TlsAggregateReport } from './tlsrpt';

export type ParsedReport = {
  readonly name: string;
  readonly digest: string;
  readonly octets: number;
} & (
  | { readonly kind: 'dmarc'; readonly report: DmarcAggregateReport }
  | { readonly kind: 'tls'; readonly report: TlsAggregateReport }
);

function identity(item: ParsedReport): string | undefined {
  const { report } = item;
  if (!report.organisation.trim() || !report.reportId.trim()) return;
  const domains =
    item.kind === 'dmarc' ? [item.report.domain] : item.report.policies.map((p) => p.domain);
  const scope = [
    ...new Set(domains.map((d) => d.trim().toLowerCase().replace(/\.$/u, ''))),
  ].sort();
  if (!scope.length || scope.includes('')) return;
  return JSON.stringify([
    item.kind,
    report.organisation.trim().toLowerCase(),
    report.reportId.trim(),
    scope,
  ]);
}

export function groupMailReports(items: readonly ParsedReport[]) {
  const byDigest = new Map<string, { item: ParsedReport; names: string[] }>();
  const byId = new Map<string, Set<string>>();
  for (const item of items) {
    const existing = byDigest.get(item.digest);
    if (existing) {
      existing.names.push(item.name);
      continue;
    }
    byDigest.set(item.digest, { item, names: [item.name] });
    const id = identity(item);
    if (id) {
      const digests = byId.get(id) ?? new Set();
      digests.add(item.digest);
      byId.set(id, digests);
    }
  }
  return [...byDigest.values()].map(({ item, names }) => ({
    ...item,
    names,
    conflict: (byId.get(identity(item) ?? '')?.size ?? 0) > 1,
  }));
}
