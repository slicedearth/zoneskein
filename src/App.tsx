import { lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore } from 'react';

import { HomeLookup } from './components/HomeLookup';
import type { MailAuthenticationEvidence } from './core/mail/evidence';
import type { ActiveChangeWorkspace, ChangeWorkspace } from './core/project';
import type { ChangeLabInput } from './routes/DiffPage';
import { applyDocumentSeo } from './seo';

const AboutPage = lazy(() =>
  import('./routes/AboutPage').then((module) => ({ default: module.AboutPage })),
);
const CaaPage = lazy(() =>
  import('./routes/CaaPage').then((module) => ({ default: module.CaaPage })),
);
const ChangeWorkspacePage = lazy(() =>
  import('./routes/ChangeWorkspacePage').then((module) => ({
    default: module.ChangeWorkspacePage,
  })),
);
const DiffPage = lazy(() =>
  import('./routes/DiffPage').then((module) => ({ default: module.DiffPage })),
);
const DkimPage = lazy(() =>
  import('./routes/DkimPage').then((module) => ({ default: module.DkimPage })),
);
const DmarcPage = lazy(() =>
  import('./routes/DmarcPage').then((module) => ({ default: module.DmarcPage })),
);
const DnssecPage = lazy(() =>
  import('./routes/DnssecPage').then((module) => ({ default: module.DnssecPage })),
);
const DelegationPage = lazy(() =>
  import('./routes/DelegationPage').then((module) => ({ default: module.DelegationPage })),
);
const EvidenceMapPage = lazy(() =>
  import('./routes/EvidenceMapPage').then((module) => ({ default: module.EvidenceMapPage })),
);
const LookupPage = lazy(() =>
  import('./routes/LookupPage').then((module) => ({ default: module.LookupPage })),
);
const MailLabPage = lazy(() =>
  import('./routes/MailLabPage').then((module) => ({ default: module.MailLabPage })),
);
const PublicDocumentPage = lazy(() =>
  import('./routes/PublicDocumentPage').then((module) => ({
    default: module.PublicDocumentPage,
  })),
);
const ProtocolLabPage = lazy(() =>
  import('./routes/ProtocolLabPage').then((module) => ({ default: module.ProtocolLabPage })),
);
const SourceChecksumPage = lazy(() =>
  import('./routes/PublicDocumentPage').then((module) => ({
    default: module.SourceChecksumPage,
  })),
);
const RecordStudioPage = lazy(() =>
  import('./routes/RecordStudioPage').then((module) => ({ default: module.RecordStudioPage })),
);
const SpfPage = lazy(() =>
  import('./routes/SpfPage').then((module) => ({ default: module.SpfPage })),
);
const SnapshotsPage = lazy(() =>
  import('./routes/SnapshotsPage').then((module) => ({ default: module.SnapshotsPage })),
);
const ZoneLintPage = lazy(() =>
  import('./routes/ZoneLintPage').then((module) => ({ default: module.ZoneLintPage })),
);
const ZoneExchangePage = lazy(() =>
  import('./routes/ZoneExchangePage').then((module) => ({ default: module.ZoneExchangePage })),
);

type Theme = 'light' | 'dark';

interface NavigationLink {
  path: string;
  label: string;
}

const inspectLinks = [
  { path: 'lookup/', label: 'Lookup' },
  { path: 'map/', label: 'Skein Map' },
  { path: 'delegation/', label: 'Delegation Lab' },
  { path: 'protocol/', label: 'Protocol Lab' },
  { path: 'mail/', label: 'Mail Lab' },
  { path: 'dnssec/', label: 'DNSSEC' },
  { path: 'spf/', label: 'SPF' },
  { path: 'dmarc/', label: 'DMARC' },
  { path: 'dkim/', label: 'DKIM' },
  { path: 'caa/', label: 'CAA' },
] as const satisfies readonly NavigationLink[];

const prepareLinks = [
  { path: 'zone-lint/', label: 'Zone Lint' },
  { path: 'zone-exchange/', label: 'Zone Exchange' },
  { path: 'studio/', label: 'Record Studio' },
  { path: 'diff/', label: 'Change Lab' },
  { path: 'workspace/', label: 'Change Workspace' },
] as const satisfies readonly NavigationLink[];

const directLinks = [
  { path: 'snapshots/', label: 'Snapshots' },
  { path: 'about/', label: 'About' },
] as const satisfies readonly NavigationLink[];

function applicationPath(): string {
  return window.location.pathname.replace(/^\/+|\/+$/g, '');
}

function href(path: string): string {
  return `/${path}`;
}

function normalisePath(path: string): string {
  return path.replace(/^\/+|\/+$/g, '');
}

const tools = [
  {
    path: 'dnssec/',
    label: 'DNSSEC',
    description: 'Verify a signature from the root down.',
  },
  {
    path: 'spf/',
    label: 'SPF',
    description: 'Find out which senders a policy permits.',
  },
  {
    path: 'zone-lint/',
    label: 'Zone Lint',
    description: 'Find the line that needs fixing.',
  },
  {
    path: 'diff/',
    label: 'Change Lab',
    description: 'Compare records before and after a change.',
  },
] as const;

const lightScheme = '(prefers-color-scheme: light)';

function systemTheme(): Theme {
  return typeof window.matchMedia === 'function' && window.matchMedia(lightScheme).matches
    ? 'light'
    : 'dark';
}

function subscribeTheme(onChange: () => void): () => void {
  if (typeof window.matchMedia !== 'function') return () => undefined;
  const scheme = window.matchMedia(lightScheme);
  scheme.addEventListener('change', onChange);
  return () => scheme.removeEventListener('change', onChange);
}

export function App() {
  const preferredTheme = useSyncExternalStore(subscribeTheme, systemTheme);
  const [chosenTheme, setChosenTheme] = useState<Theme | null>(null);
  const theme = chosenTheme ?? preferredTheme;
  const [route, setRoute] = useState(() => applicationPath());
  const [openNavGroups, setOpenNavGroups] = useState({ inspect: false, prepare: false });
  const [activeWorkspace, setActiveWorkspace] = useState<ActiveChangeWorkspace | null>(null);
  const [changeLabInput, setChangeLabInput] = useState<ChangeLabInput | undefined>();
  const [mailAuthenticationEvidence, setMailAuthenticationEvidence] =
    useState<MailAuthenticationEvidence | null>(null);
  const workspaceRef = useRef<ActiveChangeWorkspace | null>(null);
  const navigationRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    document.documentElement.dataset['theme'] = theme;
    document
      .querySelector<HTMLMetaElement>('meta[name="theme-color"]')
      ?.setAttribute('content', theme === 'dark' ? '#152920' : '#faf7ee');
  }, [theme]);

  useEffect(() => {
    applyDocumentSeo(route, document);
  }, [route]);

  useEffect(() => {
    const updateRoute = () => {
      const nextRoute = applicationPath();
      setRoute(nextRoute);
      setOpenNavGroups({ inspect: false, prepare: false });
      queueMicrotask(() => document.querySelector<HTMLElement>('#main-content')?.focus());
    };
    window.addEventListener('popstate', updateRoute);
    return () => window.removeEventListener('popstate', updateRoute);
  }, []);

  useEffect(() => {
    const closeOutside = (event: PointerEvent) => {
      if (
        navigationRef.current !== null &&
        event.target instanceof Node &&
        !navigationRef.current.contains(event.target)
      )
        setOpenNavGroups({ inspect: false, prepare: false });
    };
    document.addEventListener('pointerdown', closeOutside);
    return () => document.removeEventListener('pointerdown', closeOutside);
  }, []);

  function openRoute(path: string): void {
    window.history.pushState(null, '', href(path));
    const nextRoute = normalisePath(path);
    setRoute(nextRoute);
    setOpenNavGroups({ inspect: false, prepare: false });
    queueMicrotask(() => document.querySelector<HTMLElement>('#main-content')?.focus());
  }

  function openWorkspace(value: ChangeWorkspace): void {
    const retained = workspaceRef.current;
    const inheritedIntegrity =
      retained?.integrity.state === 'mismatch-accepted' &&
      route === 'diff' &&
      changeLabInput?.workspace === retained.workspace
        ? retained.integrity
        : { state: 'not-checked' as const };
    const active: ActiveChangeWorkspace =
      retained?.workspace === value
        ? retained
        : {
            integrity: inheritedIntegrity,
            workspace: value,
          };
    workspaceRef.current = active;
    setActiveWorkspace(active);
    openRoute('workspace/');
  }

  function openWorkspaceInChangeLab(input: ChangeLabInput): void {
    const active = workspaceRef.current;
    setChangeLabInput(
      active === null
        ? input
        : {
            current: active.workspace.current.source,
            currentIncompleteReasons: active.workspace.current.incompleteReasons,
            currentOrigin: active.workspace.current.origin,
            currentStatus: active.workspace.current.status,
            intended: active.workspace.intended.source,
            intendedIncompleteReasons: active.workspace.intended.incompleteReasons,
            intendedOrigin: active.workspace.intended.origin,
            intendedStatus: active.workspace.intended.status,
            workspace: active.workspace,
          },
    );
    openRoute('diff/');
  }

  function retainActiveWorkspace(value: ActiveChangeWorkspace): void {
    workspaceRef.current = value;
    setActiveWorkspace(value);
  }

  function openDmarcWithEvidence(value: MailAuthenticationEvidence): void {
    setMailAuthenticationEvidence(value);
    openRoute('dmarc/');
  }

  return (
    <div className="app-shell">
      <header className="site-header">
        <a
          className="brand"
          href={href('')}
          aria-current={route === '' ? 'page' : undefined}
          aria-label="ZoneSkein home"
        >
          <img src={href('logo.svg')} alt="" width="40" height="40" />
          <svg
            className="brand-wordmark"
            viewBox="0 0 150 31"
            width="120"
            height="25"
            aria-hidden="true"
            focusable="false"
          >
            <use className="wordmark-zone" href={href('wordmark.svg#zone')} />
            <use className="wordmark-skein" href={href('wordmark.svg#skein')} />
          </svg>
        </a>
        <nav
          className="primary-nav"
          aria-label="Primary navigation"
          ref={navigationRef}
          onKeyDown={(event) => {
            if (event.key !== 'Escape') return;
            const summary = event.currentTarget.querySelector<HTMLElement>(
              '.nav-group[open] > summary',
            );
            if (summary === null) return;
            event.preventDefault();
            setOpenNavGroups({ inspect: false, prepare: false });
            queueMicrotask(() => summary.focus());
          }}
        >
          <details
            className="nav-group"
            onToggle={(event) => {
              const open = event.currentTarget.open;
              setOpenNavGroups((current) => ({
                ...current,
                inspect: open,
                prepare: open ? false : current.prepare,
              }));
            }}
            open={openNavGroups.inspect}
          >
            <summary>Inspect</summary>
            <div className="nav-group-links">
              {inspectLinks.map((link) => (
                <a
                  aria-current={normalisePath(link.path) === route ? 'page' : undefined}
                  href={href(link.path)}
                  key={link.path}
                >
                  {link.label}
                </a>
              ))}
            </div>
          </details>
          <details
            className="nav-group"
            onToggle={(event) => {
              const open = event.currentTarget.open;
              setOpenNavGroups((current) => ({
                ...current,
                inspect: open ? false : current.inspect,
                prepare: open,
              }));
            }}
            open={openNavGroups.prepare}
          >
            <summary>Prepare</summary>
            <div className="nav-group-links">
              {prepareLinks.map((link) => (
                <a
                  aria-current={normalisePath(link.path) === route ? 'page' : undefined}
                  href={href(link.path)}
                  key={link.path}
                >
                  {link.label}
                </a>
              ))}
            </div>
          </details>
          {directLinks.map((link) => (
            <a
              aria-current={normalisePath(link.path) === route ? 'page' : undefined}
              href={href(link.path)}
              key={link.path}
            >
              {link.label}
            </a>
          ))}
        </nav>
        <span id="theme-toggle-description" className="visually-hidden">
          Switch to {theme === 'dark' ? 'light' : 'dark'} theme
        </span>
        <button
          className="theme-toggle"
          type="button"
          onClick={() => setChosenTheme(theme === 'dark' ? 'light' : 'dark')}
          aria-describedby="theme-toggle-description"
          title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        >
          <span className="theme-toggle-label">Theme:</span>{' '}
          <strong>{theme === 'dark' ? 'Dark' : 'Light'}</strong>
          <span
            className={`theme-toggle-symbol theme-toggle-symbol-${theme}`}
            aria-hidden="true"
          />
        </button>
      </header>

      <main id="main-content" tabIndex={-1}>
        <Suspense
          fallback={
            <section className="page-intro" aria-live="polite">
              <p className="eyebrow">ZoneSkein</p>
              <h1>Opening the workbench…</h1>
            </section>
          }
        >
          {route === 'snapshots' ? (
            <SnapshotsPage />
          ) : route === 'licence' ? (
            <PublicDocumentPage documentId="licence" />
          ) : route === 'privacy' ? (
            <PublicDocumentPage documentId="privacy" />
          ) : route === 'security' ? (
            <PublicDocumentPage documentId="security" />
          ) : route === 'source' ? (
            <PublicDocumentPage documentId="source" />
          ) : route === 'source-checksum' ? (
            <SourceChecksumPage />
          ) : route === 'terms' ? (
            <PublicDocumentPage documentId="terms" />
          ) : route === 'third-party-notices' ? (
            <PublicDocumentPage documentId="third-party-notices" />
          ) : route === 'trademarks' ? (
            <PublicDocumentPage documentId="trademarks" />
          ) : route === 'about' ? (
            <AboutPage />
          ) : route === 'caa' ? (
            <CaaPage />
          ) : route === 'dkim' ? (
            <DkimPage onUseForDmarc={openDmarcWithEvidence} />
          ) : route === 'dmarc' ? (
            <DmarcPage
              {...(mailAuthenticationEvidence === null
                ? {}
                : { initialEvidence: mailAuthenticationEvidence })}
              onEvidenceChange={setMailAuthenticationEvidence}
            />
          ) : route === 'diff' ? (
            <DiffPage
              {...(changeLabInput === undefined ? {} : { initialInput: changeLabInput })}
              onCreateWorkspace={openWorkspace}
            />
          ) : route === 'studio' ? (
            <RecordStudioPage onCreateWorkspace={openWorkspace} />
          ) : route === 'workspace' ? (
            <ChangeWorkspacePage
              initialActiveWorkspace={activeWorkspace ?? undefined}
              onActiveWorkspaceChange={retainActiveWorkspace}
              onOpenChangeLab={openWorkspaceInChangeLab}
            />
          ) : route === 'zone-lint' ? (
            <ZoneLintPage />
          ) : route === 'zone-exchange' ? (
            <ZoneExchangePage />
          ) : route === 'spf' ? (
            <SpfPage onUseForDmarc={openDmarcWithEvidence} />
          ) : route === 'dnssec' ? (
            <DnssecPage />
          ) : route === 'protocol' ? (
            <ProtocolLabPage />
          ) : route === 'delegation' ? (
            <DelegationPage />
          ) : route === 'map' ? (
            <EvidenceMapPage />
          ) : route === 'mail' ? (
            <MailLabPage />
          ) : route === 'lookup' ? (
            <LookupPage />
          ) : route === '' ? (
            <section className="hero" aria-labelledby="home-title">
              <div className="hero-copy">
                <h1 id="home-title">
                  Untangle <span>DNS.</span>
                </h1>
                <p className="lede">
                  Look up a record, check a signature or compare a change before you publish.
                </p>
                <HomeLookup open={() => openRoute('lookup/')} />
                <a className="map-link" href={href('map/')}>
                  Explore the DNS map <span aria-hidden="true">→</span>
                </a>
              </div>
              <figure className="answer-specimen">
                <figcaption>
                  <span>Example records</span>
                  <code>example.org.</code>
                </figcaption>
                <div className="specimen-body">
                  <svg
                    viewBox="0 0 62 102"
                    preserveAspectRatio="none"
                    aria-hidden="true"
                    focusable="false"
                  >
                    <g fill="none" stroke="currentColor" strokeWidth="1.8">
                      <path d="M7 0v58M7 0c0 12 8 18 23 18h26" />
                      <path className="branch-mx" d="M7 24c0 15 7 28 23 28h26" />
                      <path className="branch-txt" d="M7 58c0 15 7 28 23 28h26" />
                    </g>
                    <g fill="currentColor">
                      <circle cx="56" cy="18" r="2.7" />
                      <circle className="branch-mx" cx="56" cy="52" r="2.7" />
                      <circle className="branch-txt" cx="56" cy="86" r="2.7" />
                    </g>
                  </svg>
                  <dl>
                    {[
                      ['A', '192.0.2.42'],
                      ['MX', '10 mail.example.org.'],
                      ['TXT', 'v=spf1 -all'],
                    ].map(([type, answer]) => (
                      <div key={type}>
                        <dt>{type}</dt>
                        <dd>
                          <code>{answer}</code>
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </figure>
              <section className="tool-index" aria-labelledby="tool-index-title">
                <h2 id="tool-index-title">On the workbench</h2>
                <ul>
                  {tools.map((tool) => (
                    <li key={tool.path}>
                      <a href={href(tool.path)}>
                        <strong>{tool.label}</strong> <span>{tool.description}</span>
                        <i aria-hidden="true">→</i>
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            </section>
          ) : (
            <section className="page-intro" aria-labelledby="route-title">
              <p className="eyebrow">ZoneSkein</p>
              <h1 id="route-title">This thread goes nowhere.</h1>
              <p className="lede">There is no page at this address in the static build.</p>
              <a className="text-link" href={href('')}>
                Back to the workbench
              </a>
            </section>
          )}
        </Suspense>
      </main>

      <footer>
        <div>
          <a href={href('privacy/')}>Privacy</a>
          <a href={href('source/')}>Source</a>
          <a href={href('terms/')}>Terms</a>
          <a href={href('licence/')}>Legal</a>
          <span>© 2026 slicedearth</span>
        </div>
      </footer>
    </div>
  );
}
