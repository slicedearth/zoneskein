import { useQueryTask } from './use-query-task';
import type { replayDnssec } from '../core/dnssec/replay';

export function DnssecReplay() {
  const task = useQueryTask<Awaited<ReturnType<typeof replayDnssec>>>();
  return (
    <details className="method-note">
      <summary>Replay DNSSEC evidence offline</summary>
      <label className="field-group">
        DNSSEC evidence JSON
        <input
          type="file"
          accept=".json,application/json"
          onChange={(e) => {
            const file = e.currentTarget.files?.[0];
            e.currentTarget.value = '';
            if (!file) return;
            void task.start(async (run) => {
              const { MAX_REPLAY_BYTES, replayDnssec } = await import('../core/dnssec/replay');
              if (file.size > MAX_REPLAY_BYTES)
                throw new Error('Evidence exceeds the 10 MiB limit.');
              return replayDnssec(await file.text(), run.signal);
            });
          }}
        />
      </label>
      {task.busy && (
        <button type="button" onClick={task.reset}>
          Cancel replay
        </button>
      )}
      {task.error && <p role="alert">{task.error}</p>}
      {task.result && (
        <div role="status">
          <h3>
            {task.result.report.target} ·{' '}
            {task.result.missing.length ? 'incomplete' : task.result.report.state}
          </h3>
          <p>
            At the stated capture time: {task.result.asOf}. {task.result.report.explanation}
          </p>
          {!task.result.anchorRecorded && (
            <p>
              This older capture did not identify its anchor set. The locally bundled anchors
              were used.
            </p>
          )}
          {task.result.missing.length > 0 && <p>Missing: {task.result.missing.join(', ')}</p>}
        </div>
      )}
    </details>
  );
}
