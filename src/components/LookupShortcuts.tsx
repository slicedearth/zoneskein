import { useId, useState } from 'react';

import { validateDkimSelector } from '../core/dkim/parser';
import { COMMON_LOOKUP_PRESETS } from '../core/dns/lookup-presets';
import { validateDnsName } from '../core/dns/names';
import type { DnsRecordType, ValidatedDnsName } from '../core/dns/types';

const DKIM_LABEL = 'DKIM key';
export type LookupShortcutLabel =
  (typeof COMMON_LOOKUP_PRESETS)[number]['label'] | typeof DKIM_LABEL;

interface LookupShortcutsProps {
  readonly domain: ValidatedDnsName;
  readonly selected: LookupShortcutLabel | null;
  readonly onUse: (
    label: LookupShortcutLabel,
    name: ValidatedDnsName,
    types: readonly DnsRecordType[],
  ) => void;
  readonly onClear: () => void;
}

export function LookupShortcuts({ domain, selected, onUse, onClear }: LookupShortcutsProps) {
  const [showDkim, setShowDkim] = useState(false);
  const [selector, setSelector] = useState('');
  const [error, setError] = useState('');
  const id = useId();

  function resetSelector() {
    setShowDkim(false);
    setSelector('');
    setError('');
  }

  function clearShortcut() {
    onClear();
    resetSelector();
  }

  function prepareName(
    label: LookupShortcutLabel,
    prefix: string,
    types: readonly DnsRecordType[],
  ) {
    const name = validateDnsName(
      prefix === '' ? domain.display : `${prefix}.${domain.display}`,
    );
    if (!name.ok) {
      setError(name.error.message);
      return;
    }
    onUse(label, name.value, types);
    resetSelector();
  }

  function prepareDkim() {
    const selectorError = validateDkimSelector(selector);
    if (selectorError !== null) {
      setError(selectorError);
      return;
    }
    prepareName(DKIM_LABEL, `${selector.trim()}._domainkey`, ['TXT']);
  }

  return (
    <details className="lookup-shortcuts">
      <summary>Common names</summary>
      <div className="lookup-shortcut-buttons">
        {COMMON_LOOKUP_PRESETS.map(({ label, prefix, types }) => (
          <button
            className="quiet-button"
            type="button"
            key={label}
            aria-pressed={selected === label}
            onClick={() =>
              selected === label ? clearShortcut() : prepareName(label, prefix, types)
            }
          >
            {label}
          </button>
        ))}
        <button
          className="quiet-button"
          type="button"
          data-selected={selected === DKIM_LABEL ? '' : undefined}
          aria-label={selected === DKIM_LABEL ? `${DKIM_LABEL} selected` : undefined}
          aria-controls={`${id}-dkim`}
          aria-expanded={showDkim}
          onClick={() => {
            setShowDkim(!showDkim);
            setError('');
          }}
        >
          {DKIM_LABEL}
        </button>
        {selected === null ? null : (
          <button className="quiet-button" type="button" onClick={clearShortcut}>
            Clear shortcut
          </button>
        )}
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
