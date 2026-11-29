import { useId, useRef, useState } from 'react';

import { validateDkimSelector } from '../core/dkim/parser';
import { COMMON_LOOKUP_PRESETS } from '../core/dns/lookup-presets';
import { validateDnsName } from '../core/dns/names';
import type { DnsRecordType, ValidatedDnsName } from '../core/dns/types';

interface LookupShortcutsProps {
  readonly domain: ValidatedDnsName;
  readonly onUse: (name: ValidatedDnsName, types: readonly DnsRecordType[]) => void;
}

export function LookupShortcuts({ domain, onUse }: LookupShortcutsProps) {
  const disclosure = useRef<HTMLDetailsElement>(null);
  const [showDkim, setShowDkim] = useState(false);
  const [selector, setSelector] = useState('');
  const [error, setError] = useState('');
  const id = useId();

  function prepareName(prefix: string, types: readonly DnsRecordType[]) {
    const name = validateDnsName(
      prefix === '' ? domain.display : `${prefix}.${domain.display}`,
    );
    if (!name.ok) {
      setError(name.error.message);
      return;
    }
    onUse(name.value, types);
    if (disclosure.current !== null) disclosure.current.open = false;
    setShowDkim(false);
    setSelector('');
    setError('');
  }

  function prepareDkim() {
    const selectorError = validateDkimSelector(selector);
    if (selectorError !== null) {
      setError(selectorError);
      return;
    }
    prepareName(`${selector.trim()}._domainkey`, ['TXT']);
  }

  return (
    <details className="lookup-shortcuts" ref={disclosure}>
      <summary>Common names</summary>
      <div className="lookup-shortcut-buttons">
        {COMMON_LOOKUP_PRESETS.map(({ label, prefix, types }) => (
          <button
            className="quiet-button"
            type="button"
            key={label}
            onClick={() => prepareName(prefix, types)}
          >
            {label}
          </button>
        ))}
        <button
          className="quiet-button"
          type="button"
          aria-controls={`${id}-dkim`}
          aria-expanded={showDkim}
          onClick={() => {
            setShowDkim(!showDkim);
            setError('');
          }}
        >
          DKIM key
        </button>
      </div>
      <div className="lookup-selector" id={`${id}-dkim`} hidden={!showDkim}>
        <div className="field-group">
          <label htmlFor={`${id}-selector`}>DKIM selector</label>
          <input
            id={`${id}-selector`}
            value={selector}
            maxLength={253}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={error !== ''}
            aria-describedby={error === '' ? undefined : `${id}-error`}
            onChange={(event) => {
              setSelector(event.currentTarget.value);
              setError('');
            }}
            onKeyDown={(event) => {
              if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
              event.preventDefault();
              prepareDkim();
            }}
          />
        </div>
        <button className="quiet-button" type="button" onClick={prepareDkim}>
          Use DKIM name
        </button>
      </div>
      {error !== '' ? (
        <p className="form-error" id={`${id}-error`} role="alert">
          {error}
        </p>
      ) : null}
    </details>
  );
}
