import { useEffect, useRef, useState } from 'react';
import { DnsQueryRun } from '../core/doh/query-run';

/** Only an explicit action starts work; old completions cannot replace newer results. */
export function useQueryTask<T>() {
  const active = useRef<DnsQueryRun | null>(null);
  const [result, setResult] = useState<T | null>(null),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  useEffect(
    () => () => {
      active.current?.cancel();
      active.current = null;
    },
    [],
  );
  function reset() {
    active.current?.cancel();
    active.current = null;
    setResult(null);
    setError('');
    setBusy(false);
  }
  async function start(work: (run: DnsQueryRun) => Promise<T>) {
    reset();
    const run = new DnsQueryRun();
    active.current = run;
    setBusy(true);
    try {
      const value = await work(run);
      if (active.current === run) setResult(value);
    } catch (e) {
      if (active.current === run)
        setError(e instanceof Error ? e.message : 'The check could not finish.');
    } finally {
      if (active.current === run) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  return { busy, error, result, reset, start };
}
