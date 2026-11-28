import { useMemo, useState } from 'react';
import { validateDnsName } from '../core/dns/names';
import type { DiffReport } from '../core/diff/types';
import type { ZoneDocument } from '../core/zone/types';
import {
  verificationTargets,
  verifiableType,
  verifyChangeAnswer,
} from '../core/diff/verify-change';
import {
  createDnsResolver,
  SELECTABLE_RESOLVER_IDS,
  resolverOptionLabel,
  resolverSelectionNote,
  type SelectableResolverId,
} from '../core/doh/resolvers';
import { escapeTechnicalText } from '../core/technical-text';
import { useQueryTask } from './use-query-task';

export function VerifyChange({
  before,
  after,
  report,
}: {
  before: ZoneDocument;
  after: ZoneDocument;
  report: DiffReport;
}) {
  const targets = useMemo(
    () => verificationTargets(before, after, report),
    [before, after, report],
  );
  const [index, setIndex] = useState(0),
    [choice, setChoice] = useState<SelectableResolverId | 'all'>('all');
  const task = useQueryTask<ReturnType<typeof verifyChangeAnswer>[]>();
  if (!targets.length) return null;
  return (
    <details className="method-note">
      <summary>Verify this change</summary>
      <form
        className="workbench-form"
        onSubmit={(e) => {
          e.preventDefault();
          void task.start(async (run) => {
            const t = targets[index];
            if (!t) throw new Error('Choose a changed record set.');
            const name = validateDnsName(t.owner),
              type = verifiableType(t.type);
            if (!name.ok || !type)
              throw new Error('This owner or record type cannot be queried here.');
            return Promise.all(
              (choice === 'all' ? SELECTABLE_RESOLVER_IDS : [choice]).map(async (id) => {
                const resolver = createDnsResolver(id);
                try {
                  return verifyChangeAnswer(
                    t,
                    await run.query(
                      resolver,
                      { name: name.value, type },
                      { dnssecOk: true, checkingDisabled: false, refresh: true },
                    ),
                  );
                } catch {
                  return {
                    status: 'Inconclusive',
                    outcome: 'Resolver unavailable',
                    ttl: [],
                    when: new Date().toISOString(),
                    resolver: resolver.definition.label,
                    values: [],
                  };
                }
              }),
            );
          });
        }}
      >
        <label className="field-group">
          Changed record set
          <select
            value={index}
            onChange={(e) => {
              task.reset();
              setIndex(Number(e.target.value));
            }}
          >
            {targets.map((t, i) => (
              <option key={t.owner + ' ' + t.type} value={i}>
                {t.owner} {t.type}
              </option>
            ))}
          </select>
        </label>
        <div className="field-group">
          <label htmlFor="verification-resolver">Check with</label>
          <select
            id="verification-resolver"
            value={choice}
            aria-describedby={
              choice === 'all' || choice === 'quad9' ? 'verify-relay' : undefined
            }
            onChange={(e) => {
              task.reset();
              setChoice(e.target.value as typeof choice);
            }}
          >
            <option value="all">All three resolvers</option>
            {SELECTABLE_RESOLVER_IDS.map((id) => (
              <option key={id} value={id}>
                {resolverOptionLabel(id)}
              </option>
            ))}
          </select>
          {(choice === 'all' || choice === 'quad9') && (
            <small id="verify-relay">{resolverSelectionNote('quad9')}</small>
          )}
        </div>
        <div className="form-actions">
          <button className="primary-button" disabled={task.busy}>
            Check published records
          </button>
          {task.busy && (
            <button type="button" onClick={task.reset}>
              Cancel
            </button>
          )}
        </div>
      </form>
      {task.error && <p role="alert">{task.error}</p>}
      {task.result && (
        <ul className="diagnostic-list" aria-label="Published observations">
          {task.result.map((r) => (
            <li key={r.resolver}>
              <div>
                <strong>
                  {r.resolver} · {r.status}
                </strong>
                <p>
                  {r.outcome} · {new Date(r.when).toLocaleTimeString()}
                  {r.ttl.length ? ' · TTL ' + [...new Set(r.ttl)].join(', ') + ' s' : ''}
                </p>
                {r.values.map((v, i) => (
                  <code className="record-value" key={i}>
                    {escapeTechnicalText(v)}
                  </code>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}
