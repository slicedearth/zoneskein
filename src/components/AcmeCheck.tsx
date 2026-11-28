import { useState } from 'react';
import { checkDnsChallenge } from '../core/caa/acme';
import {
  createDnsResolver,
  SELECTABLE_RESOLVER_IDS,
  resolverOptionLabel,
  resolverSelectionNote,
  type SelectableResolverId,
} from '../core/doh/resolvers';
import { escapeTechnicalText } from '../core/technical-text';
import { useQueryTask } from './use-query-task';

export function AcmeCheck() {
  const [domain, setDomain] = useState(''),
    [value, setValue] = useState(''),
    [resolver, setResolver] = useState<SelectableResolverId | 'all'>('google');
  const task = useQueryTask<Awaited<ReturnType<typeof checkDnsChallenge>>[]>();

  return (
    <section aria-label="ACME DNS-01">
      <form
        className="workbench-form"
        onSubmit={(e) => {
          e.preventDefault();
          void task.start((run) =>
            Promise.all(
              (resolver === 'all' ? SELECTABLE_RESOLVER_IDS : [resolver]).map((id) =>
                checkDnsChallenge(domain, value, createDnsResolver(id), run),
              ),
            ),
          );
        }}
      >
        <label className="field-group">
          Certificate domain
          <input
            value={domain}
            placeholder="*.example.com"
            onChange={(e) => {
              task.reset();
              setDomain(e.target.value);
            }}
            required
          />
        </label>
        <label className="field-group">
          Expected TXT value (optional)
          <input
            value={value}
            maxLength={128}
            onChange={(e) => {
              task.reset();
              setValue(e.target.value);
            }}
          />
        </label>
        <div className="field-group">
          <label htmlFor="acme-resolver">Resolver</label>
          <select
            id="acme-resolver"
            value={resolver}
            aria-describedby={
              resolver === 'quad9' || resolver === 'all' ? 'acme-relay' : undefined
            }
            onChange={(e) => {
              task.reset();
              setResolver(e.target.value as typeof resolver);
            }}
          >
            <option value="all">All three resolvers</option>
            {SELECTABLE_RESOLVER_IDS.map((id) => (
              <option value={id} key={id}>
                {resolverOptionLabel(id)}
              </option>
            ))}
          </select>
          {(resolver === 'quad9' || resolver === 'all') && (
            <small id="acme-relay">{resolverSelectionNote('quad9')}</small>
          )}
        </div>
        <div className="form-actions">
          <button className="primary-button" disabled={task.busy}>
            Check DNS challenge
          </button>
          {task.busy && (
            <button type="button" onClick={task.reset}>
              Cancel
            </button>
          )}
        </div>
      </form>
      {task.error && <p role="alert">{task.error}</p>}
      {task.result?.map((r) => (
        <div className="results" key={r.resolver}>
          <h2>{r.status}</h2>
          <p>
            {r.owner} · {r.resolver} · {new Date(r.observedAt).toLocaleTimeString()}
          </p>
          {r.hops.length > 0 && <p>Alias path: {[r.owner, ...r.hops].join(' → ')}</p>}
          {r.values.map((v, i) => (
            <code key={i} className="record-value">
              {escapeTechnicalText(v)}
            </code>
          ))}
          <p>
            Nameservers for {r.nsOwner}:{' '}
            {r.nsUnavailable
              ? 'Could not check'
              : r.ns.length
                ? r.ns.join(', ')
                : 'None returned at this name'}
          </p>
          <p>
            CAA for {r.caaOwner}:{' '}
            {r.caaIncomplete
              ? 'Could not check'
              : r.caa.length
                ? r.caa
                    .map((v) => v.tag + ' ' + v.value)
                    .map(escapeTechnicalText)
                    .join(' · ')
                : 'No ' + r.tag + ' restriction returned'}
          </p>
          {r.policyRecords.some(
            (v) =>
              (v.flags & 128) !== 0 &&
              !['issue', 'issuewild', 'iodef', 'issuemail'].includes(v.tag.toLowerCase()),
          ) && <p>Unknown critical CAA property: issuance may be blocked.</p>}
        </div>
      ))}
    </section>
  );
}
