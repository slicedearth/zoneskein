import { useState } from 'react';
import { validateDnsName } from '../core/dns/names';
import { useDomainThread } from '../core/domain-thread';

export function HomeLookup({ open }: { readonly open: () => void }) {
  const thread = useDomainThread();
  const [name, setName] = useState(() => thread.domain?.display ?? '');
  const [error, setError] = useState('');
  return (
    <form
      className="home-lookup"
      aria-label="Open DNS lookup"
      onSubmit={(event) => {
        event.preventDefault();
        const value = name.trim();
        if (value) {
          const parsed = validateDnsName(value);
          if (!parsed.ok) {
            setError(parsed.error.message);
            return;
          }
          thread.setDomain(parsed.value);
        } else {
          thread.clearDomain();
        }
        open();
      }}
    >
      <label htmlFor="home-dns-name">DNS name</label>
      <div>
        <input
          id="home-dns-name"
          type="text"
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="none"
          maxLength={1024}
          dir="ltr"
          placeholder="example.org"
          value={name}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? 'home-dns-error' : undefined}
          onChange={(e) => {
            setName(e.currentTarget.value);
            setError('');
          }}
        />
        <button className="primary-button" type="submit">
          Open lookup <span aria-hidden="true">→</span>
        </button>
      </div>
      {error && (
        <p id="home-dns-error" className="form-error" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}
