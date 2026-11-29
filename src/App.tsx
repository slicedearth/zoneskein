import { lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore } from 'react';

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

const toolGroups = [
  {
    id: 'inspect',
    heading: 'Inspect live DNS',
    links: inspectLinks,
    featured: [
      {
        path: 'dnssec/',
        label: 'Trace DNSSEC trust',
        description: 'Check a signed answer against the chain of trust.',
        colour: 'coral',
      },
      {
        path: 'spf/',
        label: 'Unwind SPF',
        description: 'See which servers can send mail for a domain.',
        colour: 'mango',
      },
    ],
  },
  {
    id: 'prepare',
    heading: 'Prepare a change',
    links: [...prepareLinks, directLinks[0]],
    featured: [
      {
        path: 'zone-lint/',
        label: 'Tidy a zone snippet',
        description: 'Find mistakes and the lines they’re on.',
        colour: 'mint',
      },
      {
        path: 'diff/',
        label: 'Rehearse a DNS change',
        description: 'Compare records and check what needs rolling back.',
        colour: 'sky',
      },
    ],
  },
] as const;

const lightScheme = '(prefers-color-scheme: light)';
const compactHeaderQuery = '(max-width: 720px)';

function matchesMedia(query: string): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia(query).matches;
}

function subscribeMedia(query: string, onChange: () => void): () => void {
  if (typeof window.matchMedia !== 'function') return () => undefined;
  const media = window.matchMedia(query);
  media.addEventListener('change', onChange);
  return () => media.removeEventListener('change', onChange);
}

const systemTheme = (): Theme => (matchesMedia(lightScheme) ? 'light' : 'dark');
const subscribeTheme = (onChange: () => void) => subscribeMedia(lightScheme, onChange);
const compactHeaderMatches = () => matchesMedia(compactHeaderQuery);
const subscribeCompactHeader = (onChange: () => void) =>
  subscribeMedia(compactHeaderQuery, onChange);

function closeNavigation(navigation: HTMLElement | null): void {
  navigation?.querySelectorAll<HTMLDetailsElement>('details[open]').forEach((group) => {
    group.open = false;
  });
}

export function App() {
  const preferredTheme = useSyncExternalStore(subscribeTheme, systemTheme);
  const compactHeader = useSyncExternalStore(subscribeCompactHeader, compactHeaderMatches);
  const [chosenTheme, setChosenTheme] = useState<Theme | null>(null);
  const theme = chosenTheme ?? preferredTheme;
  const [route, setRoute] = useState(() => applicationPath());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeWorkspace, setActiveWorkspace] = useState<ActiveChangeWorkspace | null>(null);
  const [changeLabInput, setChangeLabInput] = useState<ChangeLabInput | undefined>();
  const [mailAuthenticationEvidence, setMailAuthenticationEvidence] =
    useState<MailAuthenticationEvidence | null>(null);
  const workspaceRef = useRef<ActiveChangeWorkspace | null>(null);
  const navigationRef = useRef<HTMLDivElement | null>(null);
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    document.documentElement.dataset['theme'] = theme;
    document
      .querySelector<HTMLMetaElement>('meta[name="theme-color"]')
      ?.setAttribute('content', theme === 'dark' ? '#17102f' : '#fff3dc');
  }, [theme]);

  useEffect(() => {
    applyDocumentSeo(route, document);
  }, [route]);

  useEffect(() => {
    const updateRoute = () => {
      const nextRoute = applicationPath();
      setRoute(nextRoute);
      closeNavigation(navigationRef.current);
      setMobileMenuOpen(false);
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
      ) {
        closeNavigation(navigationRef.current);
        setMobileMenuOpen(false);
      }
    };
    document.addEventListener('pointerdown', closeOutside);
    return () => document.removeEventListener('pointerdown', closeOutside);
  }, []);

  function openRoute(path: string): void {
    window.history.pushState(null, '', href(path));
    const nextRoute = normalisePath(path);
    setRoute(nextRoute);
    closeNavigation(navigationRef.current);
    setMobileMenuOpen(false);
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

  const themeToggle = (
    <button
      className="theme-toggle"
      key="theme-toggle"
      type="button"
      onClick={() => setChosenTheme(theme === 'dark' ? 'light' : 'dark')}
      aria-describedby="theme-toggle-description"
      title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
    >
      <span className="theme-toggle-label">Theme:</span>{' '}
      <strong>{theme === 'dark' ? 'Dark' : 'Light'}</strong>
      <span className={`theme-toggle-symbol theme-toggle-symbol-${theme}`} aria-hidden="true" />
    </button>
  );

  return (
    <div className="app-shell">
      <header className="site-header">
        <a
          className="brand"
          href={href('')}
          aria-current={route === '' ? 'page' : undefined}
          aria-label="ZoneSkein home"
        >
          <img src={href('logo.svg')} alt="" width="54" height="44" />
          <span className="brand-wordmark">
            <span>Zone</span>
            <span>Skein</span>
          </span>
        </a>
        {compactHeader ? themeToggle : null}
        <div
          className="site-navigation"
          ref={navigationRef}
          onBlur={(event) => {
            if (
              event.relatedTarget instanceof Node &&
              !event.currentTarget.contains(event.relatedTarget)
            ) {
              closeNavigation(event.currentTarget);
              setMobileMenuOpen(false);
            }
          }}
          onKeyDown={(event) => {
            if (event.key !== 'Escape') return;
            const summary = event.currentTarget.querySelector<HTMLElement>(
              '.nav-group[open] > summary',
            );
            if (summary !== null) {
              event.preventDefault();
              closeNavigation(event.currentTarget);
              summary.focus();
            } else if (mobileMenuOpen) {
              event.preventDefault();
              setMobileMenuOpen(false);
              menuButtonRef.current?.focus();
            }
          }}
        >
          <button
            className="menu-toggle"
            type="button"
            aria-label="Menu"
            aria-expanded={mobileMenuOpen}
            aria-controls="primary-navigation"
            ref={menuButtonRef}
            onClick={() => {
              if (mobileMenuOpen) closeNavigation(navigationRef.current);
              setMobileMenuOpen(!mobileMenuOpen);
            }}
          >
            <svg viewBox="0 0 26 22" width="26" height="22" fill="none" aria-hidden="true">
              {mobileMenuOpen ? (
                <path d="m6 4 14 14M20 4 6 18" />
              ) : (
                <g className="menu-strands">
                  <path d="M3 5c6-4 12 4 20 0" />
                  <path d="M3 11c6 4 13-4 20 0" />
                  <path d="M3 17c6-4 12 4 20 0" />
                </g>
              )}
            </svg>
          </button>
          <nav
            aria-label="Primary navigation"
            className="primary-nav"
            data-menu-open={mobileMenuOpen}
            id="primary-navigation"
          >
            <details className="nav-group" name="primary-navigation">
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
            <details className="nav-group" name="primary-navigation">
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
        </div>
        <span id="theme-toggle-description" className="visually-hidden">
          Switch to {theme === 'dark' ? 'light' : 'dark'} theme
        </span>
        {compactHeader ? null : themeToggle}
      </header>

      <main className={route === '' ? 'home-main' : undefined} id="main-content" tabIndex={-1}>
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
            <>
              <section className="hero" aria-labelledby="home-title">
                <div className="hero-copy">
                  <p className="eyebrow">DNS, without the knots</p>
                  <h1 id="home-title">Untangle DNS.</h1>
                  <p className="lede">
                    Start with a name. See what it publishes, whether it’s signed, and what a
                    change would do.
                  </p>
                  <div className="hero-actions">
                    <a className="primary-button" href={href('lookup/')}>
                      Trace a DNS name
                    </a>
                    <a className="quiet-link" href={href('about/')}>
                      Tour the workbench
                    </a>
                  </div>
                </div>
                <figure className="skein-board" aria-labelledby="sample-records-title">
                  <figcaption className="specimen-heading" id="sample-records-title">
                    <span>Example records</span> <code>example.org.</code>
                  </figcaption>
                  <img
                    className="strand-field"
                    src={href('skein.svg')}
                    alt=""
                    width="420"
                    height="178"
                  />
                  <dl className="record-stack">
                    <div>
                      <dt>A</dt>
                      <dd>
                        <code>192.0.2.42</code>
                      </dd>
                    </div>
                    <div>
                      <dt>MX</dt>
                      <dd>
                        <code>10 mail.example.org.</code>
                      </dd>
                    </div>
                    <div>
                      <dt>TXT</dt>
                      <dd>
                        <code>v=spf1 mx -all</code>
                      </dd>
                    </div>
                  </dl>
                </figure>
              </section>
              <section className="home-tools" aria-labelledby="home-tools-title">
                <h2 id="home-tools-title">Pick up a thread</h2>
                <div className="tool-groups">
                  {toolGroups.map((group) => (
                    <section
                      className="tool-group"
                      aria-labelledby={`home-${group.id}-title`}
                      key={group.id}
                    >
                      <h3 id={`home-${group.id}-title`}>{group.heading}</h3>
                      <ul className="tool-links">
                        {group.featured.map((tool) => (
                          <li key={tool.path}>
                            <a
                              className={`tool-ticket ticket-${tool.colour}`}
                              href={href(tool.path)}
                            >
                              <span className="ticket-copy">
                                <strong>{tool.label}</strong>{' '}
                                <span className="tool-description">{tool.description}</span>
                              </span>
                              <span className="tool-arrow" aria-hidden="true">
                                →
                              </span>
                            </a>
                          </li>
                        ))}
                      </ul>
                      <ul className="secondary-tools">
                        {group.links
                          .filter(
                            (link) =>
                              link.path !== 'lookup/' &&
                              !group.featured.some((tool) => tool.path === link.path),
                          )
                          .map((link) => (
                            <li key={link.path}>
                              <a href={href(link.path)}>{link.label}</a>
                            </li>
                          ))}
                      </ul>
                    </section>
                  ))}
                </div>
              </section>
            </>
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
