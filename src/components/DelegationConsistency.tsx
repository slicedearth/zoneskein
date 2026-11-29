import { useState } from 'react';
import {
  delegationConsistency,
  type AuthoritySample,
} from '../core/measurement/delegation-consistency';
const blank = (): AuthoritySample => ({ server: '', capturedAt: '', text: '' });
export function DelegationConsistency() {
  const [zone, setZone] = useState(''),
    [parent, setParent] = useState(''),
    [children, setChildren] = useState([blank()]);
  const [result, setResult] = useState<ReturnType<typeof delegationConsistency> | null>(null),
    [error, setError] = useState('');
  const clear = () => {
    setResult(null);
    setError('');
  };
  function update(index: number, change: Partial<AuthoritySample>) {
    clear();
    setChildren((rows) => rows.map((r, i) => (i === index ? { ...r, ...change } : r)));
  }
  return (
    <>
      <form
        className="workbench-form zone-form"
        onSubmit={(e) => {
          e.preventDefault();
          clear();
          try {
            setResult(delegationConsistency(zone, parent, children));
          } catch (err) {
            setError(err instanceof Error ? err.message : 'Could not read observations.');
          }
        }}
      >
        <label className="field-group">
          Delegated zone
          <input
            required
            value={zone}
            placeholder="example.com"
            onChange={(e) => {
              clear();
              setZone(e.target.value);
            }}
          />
        </label>
        <label className="field-group field-wide">
          Parent referral and glue
          <textarea
            required
            rows={4}
            maxLength={65536}
            value={parent}
            onChange={(e) => {
              clear();
              setParent(e.target.value);
            }}
          />
        </label>
        {children.map((c, i) => (
          <fieldset className="field-wide" key={i}>
            <legend>Nameserver {i + 1}</legend>
            <label className="field-group">
              Server or viewpoint
              <input
                required
                value={c.server}
                maxLength={253}
                onChange={(e) => update(i, { server: e.target.value })}
              />
            </label>
            <label className="field-group">
              Observed at (optional)
              <input
                type="datetime-local"
                value={c.capturedAt}
                onChange={(e) => update(i, { capturedAt: e.target.value })}
              />
            </label>
            <label className="field-group">
              Child NS, SOA and address records
              <textarea
                required
                rows={4}
                maxLength={65536}
                value={c.text}
                onChange={(e) => update(i, { text: e.target.value })}
              />
            </label>
            {children.length > 1 && (
              <button
                type="button"
                onClick={() => {
                  clear();
                  setChildren(children.filter((_, n) => n !== i));
                }}
              >
                Remove observation {i + 1}
              </button>
            )}
          </fieldset>
        ))}
        <div className="form-actions">
          <button
            type="button"
            disabled={children.length >= 12}
            onClick={() => {
              clear();
              setChildren([...children, blank()]);
            }}
          >
            Add nameserver
          </button>
          <button className="primary-button">Compare observations</button>
        </div>
      </form>
      {error && <p role="alert">{error}</p>}
      {result && (
        <div className="results">
          <h2>Delegation comparison</h2>
          <p>Parent nameservers: {result.referral.join(', ')}</p>
          {result.rows.map((r, i) => (
            <section className="result-panel" key={i}>
              <h3>{r.server}</h3>
              <p>
                {r.capturedAt || 'Time not recorded'} · NS: {r.ns} · Authoritative flag: {r.aa}
              </p>
              {r.ns === 'Differ' && <p>Child nameservers: {r.names.join(', ')}</p>}
              <p>
                SOA serial: {r.serial ?? 'Not recorded'}
                {r.serial !== null
                  ? ' · ' +
                    r.serialOrder +
                    ' relative to ' +
                    (result.reference ?? 'the first serial')
                  : ''}
              </p>
              {r.glue.map((g) => (
                <p key={g.owner}>
                  Glue for {g.owner}: {g.state}
                  {g.state === 'Differ' && (
                    <small>
                      {' '}
                      · Parent: {g.parent.join(', ')} · Child: {g.child.join(', ')}
                    </small>
                  )}
                </p>
              ))}
            </section>
          ))}
        </div>
      )}
    </>
  );
}
