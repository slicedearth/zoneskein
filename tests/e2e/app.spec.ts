import { ROOT_DNSKEY_CAPTURE } from '../../src/test/root-dnskey-capture';
import { decode, encode, type Answer } from '@dnsquery/dns-packet';
import { expect, test, type Page, type Route } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
import { RFC_9934_ECH_CONFIG } from '../../src/test/ech-fixture';

async function allowCors(route: Route): Promise<boolean> {
  if (route.request().method() !== 'OPTIONS') return false;
  await route.fulfill({
    headers: {
      'Access-Control-Allow-Headers': 'content-type',
      'Access-Control-Allow-Methods': 'GET, POST',
      'Access-Control-Allow-Origin': '*',
    },
    status: 204,
  });
  return true;
}

async function mockDns(page: Page, difference = false, recordCount = 1): Promise<string[]> {
  const questions: string[] = [];
  await page.route('**/dns-query*', async (route) => {
    if (await allowCors(route)) return;
    const request = route.request();
    const body = request.postDataBuffer();
    const encoded = new URL(request.url()).searchParams.get('dns');
    const bytes =
      body ??
      (encoded === null
        ? null
        : Buffer.from(encoded.replaceAll('-', '+').replaceAll('_', '/'), 'base64'));
    if (bytes === null) throw new Error('Expected a DNS wire request.');
    const query = decode(new Uint8Array(bytes));
    const opt = query.additionals?.find((answer) => answer.type === 'OPT') as
      | (Answer & {
          readonly options?: readonly {
            readonly code?: number | string;
            readonly data?: Uint8Array;
            readonly type?: string;
          }[];
        })
      | undefined;
    const padding = opt?.options?.find(
      (option) => option.code === 12 || option.type === 'PADDING',
    );
    if (
      bytes.length % 128 !== 0 ||
      !(padding?.data instanceof Uint8Array) ||
      !padding.data.every((byte) => byte === 0)
    )
      throw new Error('Expected RFC 8467 all-zero query padding.');
    const question = query.questions?.[0];
    if (question === undefined) throw new Error('Expected one DNS question.');
    questions.push(`${question.name.replace(/\.$/u, '')} ${question.type}`);
    const answers =
      question.type === 'A'
        ? Array.from({ length: recordCount }, (_, index) => ({
            class: 'IN' as const,
            data:
              difference && new URL(request.url()).hostname === 'dns.quad9.net'
                ? '192.0.2.26'
                : `192.0.2.${String(25 + index)}`,
            name: question.name,
            ttl: 300,
            type: 'A' as const,
          }))
        : [];
    const response = encode({
      answers,
      flags: 0x8180,
      id: query.id,
      questions: [question],
      type: 'response',
    });
    await route.fulfill({
      body: Buffer.from(response),
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Content-Type': 'application/dns-message',
      },
      status: 200,
    });
  });
  return questions;
}

const STATIC_ROUTES = [
  '/',
  '/lookup/',
  '/map/',
  '/delegation/',
  '/dnssec/',
  '/protocol/',
  '/spf/',
  '/mail/',
  '/zone-lint/',
  '/zone-exchange/',
  '/studio/',
  '/diff/',
  '/workspace/',
  '/dmarc/',
  '/dkim/',
  '/caa/',
  '/snapshots/',
  '/about/',
  '/licence/',
  '/privacy/',
  '/security/',
  '/source/',
  '/source-checksum/',
  '/terms/',
  '/third-party-notices/',
  '/trademarks/',
] as const;

for (const path of STATIC_ROUTES) {
  test(`${path} loads directly`, async ({ page }) => {
    await page.goto(path);
    await expect(page.locator('main h1')).toBeVisible();
  });
}

test('the shell remains keyboard usable', async ({ page }) => {
  await page.goto('/');
  const theme = page.getByRole('button', {
    name: /Theme: (?:Light|Dark)/u,
  });
  const initialText = await theme.innerText();
  await theme.focus();
  await page.keyboard.press('Enter');
  await expect(theme).not.toHaveText(initialText);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1),
  ).toBe(true);
});

test('lookup decodes a mocked DNS wire answer', async ({ page }) => {
  await mockDns(page);
  await page.goto('/lookup/');
  for (const type of ['AAAA', 'MX', 'TXT']) {
    await page.getByRole('checkbox', { name: type, exact: true }).uncheck();
  }
  await page.getByLabel('DNS name').fill('example.com');
  await page.getByRole('button', { name: 'Inspect records' }).click();

  await expect(page.getByText('Lookup complete.')).toBeVisible();
  await expect(page.getByText('192.0.2.25', { exact: true })).toBeVisible();
  await page.getByText('Response details', { exact: true }).click();
  await page.getByText('Protocol details', { exact: true }).click();
  await expect(page.getByText('56 bytes')).toBeVisible();
});

test('compares actual values in place without opening protocol details', async ({ page }) => {
  await mockDns(page, true);
  await page.goto('/lookup/');
  await page.getByLabel('DNS name').fill('compare.example');
  await page.getByLabel('Compare Cloudflare, Google and Quad9').check();
  await page.getByRole('button', { name: 'Inspect records' }).click();
  const answers = page.getByRole('table', { name: 'DNS answers by record type' });
  await expect(answers.getByRole('row').filter({ hasText: '192.0.2.26' })).toContainText(
    'Quad9',
  );
  await expect(answers.getByRole('row').filter({ hasText: '192.0.2.25' })).toContainText(
    'Google',
  );
  await expect(answers.getByText('No MX records returned')).toBeVisible();
  await expect(page.getByText('NOERROR', { exact: true })).not.toBeVisible();
  await expect(page.getByRole('heading', { name: /Lookup results for/ })).toBeFocused();
});
test('evidence map renders an explorable graph from bounded DNS observations', async ({
  page,
}) => {
  await mockDns(page);
  await page.goto('/map/');
  await page.getByLabel('DNS name').fill('example.com');
  await page.getByRole('button', { name: 'Build evidence map' }).click();

  await expect(page.getByText(/nodes and .* relationships mapped/u)).toBeVisible();
  const graph = page.locator('svg.evidence-graph');
  await expect(graph).toBeVisible();
  const addressNode = graph.getByRole('button', { name: /record: A .*192\.0\.2\.25/u });
  await addressNode.focus();
  await page.keyboard.press('Enter');
  await expect(addressNode).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('heading', { name: /A .*192\.0\.2\.25/u })).toBeVisible();
  await page.getByRole('button', { name: 'Reset view' }).click();
  await page.getByText(/Accessible evidence tables/u).click();
  await expect(page.getByRole('region', { name: 'Evidence graph data' })).toBeVisible();
});

test('lays out a larger graph in a worker while retaining the evidence table', async ({
  page,
}) => {
  await mockDns(page, false, 32);
  await page.goto('/map/');
  await page.getByLabel('DNS name').fill('large.example');
  const worker = page.waitForEvent('worker', {
    predicate: (w) => w.url().includes('layout-worker'),
  });
  await page.getByRole('button', { name: 'Build evidence map' }).click();
  await worker;
  const graph = page.locator('svg.evidence-graph');
  await expect(graph.getByRole('button', { name: /record: A .*192\.0\.2\.56/ })).toBeVisible();
  await page.getByText(/Accessible evidence tables/).click();
  await expect(page.getByRole('region', { name: 'Evidence graph data' })).toBeVisible();
});
test('protocol lab decodes an ECH configuration entirely locally', async ({ page }) => {
  await page.goto('/protocol/');
  await page.getByRole('button', { name: 'ECH decoder' }).click();
  await page.getByLabel('ECHConfigList values').fill(RFC_9934_ECH_CONFIG);
  await page.getByRole('button', { name: 'Decode ECH' }).click();

  await expect(page.getByRole('heading', { name: 'ECH configurations' })).toBeVisible();
  await expect(page.getByText('example.com', { exact: true })).toBeVisible();
  await expect(page.getByText('231', { exact: true })).toBeVisible();
  await expect(page.getByText('KDF 1 / AEAD 1', { exact: true })).toBeVisible();
});

test('protocol lab accepts its default numeric type through the wire resolver', async ({
  page,
}) => {
  await mockDns(page);
  await page.goto('/protocol/');
  await expect(page.getByLabel('Mnemonic or numeric RR type')).toHaveValue('66');
  await page.getByLabel('DNS name').fill('example.com');
  await page.getByRole('button', { name: 'Query data type' }).click();
  await expect(page.getByRole('heading', { name: 'example.com', exact: true })).toBeVisible();
  const response = page.getByRole('region', { name: 'example.com', exact: true });
  await expect(response.locator('.status-badge')).toContainText('No TYPE66 records returned');
  await response.getByText('Protocol details', { exact: true }).click();
  await expect(response.getByText('NOERROR', { exact: true })).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('mail imports a gzip report through a local worker without network disclosure', async ({
  page,
}) => {
  const externalRequests: string[] = [];
  const failures: string[] = [];
  page.on('pageerror', (error) => failures.push(error.message));
  await page.route(/^https:\/\//u, async (route) => {
    externalRequests.push(route.request().url());
    await route.abort();
  });
  await page.goto('/mail/');
  const workerStarted = page.waitForEvent('worker');
  await page.locator('#mail-report-files').setInputFiles({
    name: 'local-report.json.gz',
    mimeType: 'application/gzip',
    buffer: gzipSync(
      Buffer.from(
        JSON.stringify({
          'organization-name': 'Local fixture receiver',
          'report-id': 'worker-fixture',
          policies: [
            {
              policy: { 'policy-domain': 'example.com', 'policy-type': 'sts' },
              summary: {
                'total-successful-session-count': 11,
                'total-failure-session-count': 2,
              },
            },
          ],
        }),
      ),
    ),
  });
  expect((await workerStarted).url()).toContain('/assets/report-archive-worker-');
  await expect(
    page.getByRole('heading', { name: 'Delivery evidence', exact: true }),
  ).toBeVisible();
  await expect(page.getByText('Local fixture receiver', { exact: true })).toBeVisible();
  expect(externalRequests).toEqual([]);
  expect(failures).toEqual([]);
});

test('mail lab checks transport policy entirely locally', async ({ page }) => {
  await page.goto('/mail/');
  await page.getByRole('button', { name: 'Transport policy' }).click();
  await page
    .getByLabel('MTA-STS policy')
    .fill('version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800');
  await page.getByLabel('Published MX hosts').fill('mail.example.com');
  await page.getByLabel('TLS-RPT TXT value').fill('v=TLSRPTv1; rua=mailto:reports@example.com');
  await page.getByRole('button', { name: 'Check transport policy' }).click();

  await expect(page.getByRole('heading', { name: 'Mail transport policy' })).toBeVisible();
  const tlsPanel = page.locator('article.result-panel').filter({
    has: page.getByRole('heading', { name: 'TLS-RPT' }),
  });
  await expect(tlsPanel.locator('.status-badge')).toContainText('syntax valid');
  await expect(page.locator('.diagnostic-list .status-badge')).toContainText('covered');
});

test('delegation lab models a DNSSEC lifecycle without a network request', async ({ page }) => {
  await page.goto('/delegation/');
  await page.getByRole('button', { name: 'DNSSEC lifecycle' }).click();
  await page
    .getByLabel('DNSSEC and delegation records')
    .fill('$ORIGIN example.com.\n@ 3600 IN DNSKEY 257 3 13 AQIDBAUGBwg=');
  await page.getByRole('button', { name: 'Model lifecycle' }).click();

  await expect(page.getByRole('heading', { name: 'DNSSEC lifecycle' })).toBeVisible();
  await expect(page.getByText('KSK', { exact: true })).toBeVisible();
  await page.getByText('Derived SHA-256 and SHA-384 DS candidates').click();
  await expect(page.getByRole('region', { name: 'Derived DS candidates' })).toBeVisible();
});

test('zone exchange safely previews a local service template', async ({ page }) => {
  await page.goto('/zone-exchange/');
  await page.getByRole('button', { name: 'Service template' }).click();
  await page.getByRole('button', { name: 'Load safe example' }).click();
  await page.getByRole('button', { name: 'Preview records' }).click();

  await expect(page.getByRole('heading', { name: 'Instantiated record plan' })).toBeVisible();
  await expect(page.getByText('service.example / website', { exact: true })).toBeVisible();
  await expect(page.locator('pre.record-value')).toContainText('192.0.2.10');
});

test('a DNS run can be cancelled while the request is pending', async ({ page }) => {
  let release: (() => void) | undefined;
  await page.route('**/dns-query*', async (route) => {
    if (await allowCors(route)) return;
    await new Promise<void>((resolve) => {
      release = resolve;
    });
    await route.abort('aborted').catch(() => undefined);
  });
  await page.goto('/lookup/');
  for (const type of ['AAAA', 'MX', 'TXT']) {
    await page.getByRole('checkbox', { name: type, exact: true }).uncheck();
  }
  await page.getByLabel('DNS name').fill('example.com');
  await page.getByRole('button', { name: 'Inspect records' }).click();
  await page.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByText('The run was cancelled.')).toBeVisible();
  release?.();
});

test('zone linting runs entirely locally', async ({ page }) => {
  await page.goto('/zone-lint/');
  await page.getByLabel('Origin when $ORIGIN is absent').fill('example.com');
  await page
    .getByLabel('Zone snippet')
    .fill('@ 300 IN CNAME target.example.net.\n@ 300 IN A 192.0.2.1');
  await page.getByRole('button', { name: 'Lint zone input' }).click();

  await expect(page.getByText(/Parsed 2 records and produced/)).toBeVisible();
  await expect(page.getByText('cname-conflict')).toBeVisible();
});

test('record studio builds and lints a modern service record locally', async ({ page }) => {
  await page.goto('/studio/');
  await page.getByLabel('Owner name').fill('service.example.com.');
  await page.getByLabel('Record type').selectOption('HTTPS');
  await page.getByLabel('Target name').fill('.');
  await page.getByLabel('Service parameters').fill('mandatory=alpn,port\nalpn=h2,h3\nport=443');

  await expect(page.getByText('Ready to add').first()).toBeVisible();
  await expect(page.getByText(/IN HTTPS 1 \. mandatory=/u)).toBeVisible();
  await page.getByRole('button', { name: 'Add valid record' }).click();
  const workingSet = page.getByRole('region', { name: 'Working set' });
  await workingSet.getByRole('button', { name: 'Lint working set' }).click();
  await expect(workingSet.getByText('No diagnostics')).toBeVisible();
});

test('change comparison builds a risk-aware staged rollout', async ({ page }) => {
  await page.goto('/diff/');
  await page
    .getByLabel('Current or earlier snapshot')
    .fill('@ 3600 IN MX 10 old-mail.example.net.');
  await page
    .getByLabel('Proposed or later snapshot')
    .fill('@ 300 IN MX 10 new-mail.example.net.');
  await page.getByLabel('Origin for relative names').fill('example.com');
  await page.getByRole('button', { name: 'Compare snapshots' }).click();

  const planPanel = page.locator('article.change-plan-summary');
  await expect(
    planPanel.getByRole('heading', { name: 'Preflight and rollout plan' }),
  ).toBeVisible();
  await expect(planPanel.locator('.status-badge')).toContainText('high risk');
  await expect(page.getByText('3600 seconds', { exact: true })).toBeVisible();
  await page.getByText('Rollout and rollback guidance', { exact: true }).click();
  await expect(
    page.getByRole('heading', { name: 'Publish in dependency order' }),
  ).toBeVisible();
});

test('offline examples require explicit replacement and keep uncertainty visible', async ({
  page,
}) => {
  await page.goto('/workspace/');
  await page.getByText('Try a synthetic offline example', { exact: true }).click();
  expect(
    await page
      .getByLabel('Example scenario')
      .evaluate((element) => element.getBoundingClientRect().height),
  ).toBeGreaterThanOrEqual(44);
  await page.getByLabel('Example scenario').selectOption('incomplete');
  await page.getByRole('button', { name: 'Prepare offline example' }).click();
  await expect(page.getByRole('heading', { name: 'Import ready for review' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Untitled change workspace' })).toBeVisible();
  await page.getByRole('button', { name: 'Replace active workspace' }).click();
  await expect(
    page.getByRole('heading', { name: 'Synthetic: Incomplete resolver evidence' }),
  ).toBeVisible();
  await expect(
    page.getByRole('heading', { name: 'Synthetic: Incomplete resolver evidence' }),
  ).toBeFocused();
  await expect(
    page.locator('.status-badge').filter({ hasText: 'Overall risk unknown' }),
  ).toBeVisible();
  await page.getByLabel('Workspace title').fill('Pending local edit');
  await expect(page.getByRole('button', { name: 'Export JSON', exact: true })).toBeDisabled();
  await expect(page.getByText(/Unapplied edits\. Apply them/u)).toBeVisible();
  await page.getByRole('button', { name: 'Apply edits' }).click();
  await expect(page.getByRole('button', { name: 'Export JSON', exact: true })).toBeEnabled();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export validation report' }).click();
  const reportDownload = await download;
  expect(reportDownload.suggestedFilename()).toBe(
    'zoneskein-pending-local-edit.validation.json',
  );
  const reportPath = await reportDownload.path();
  const report: unknown = JSON.parse(await readFile(reportPath, 'utf8'));
  expect(report).toMatchObject({
    format: 'zoneskein-workspace-validation-report-v1',
    workspaceSchema: 'zoneskein-project-v1',
    build: {
      revision: expect.stringMatching(/^[a-f0-9]{40}$/u),
      sourceSha256: expect.stringMatching(/^[a-f0-9]{64}$/u),
    },
    validation: {
      schema: 'validated',
      integrity: 'fresh-internal-consistency-digest',
      authenticity: 'not-established',
      analysisSource: 'supplied-or-prior-analysis-not-recomputed',
    },
  });
});

test('change workspace keeps unavailable records unknown and edits locally', async ({
  page,
}) => {
  await page.goto('/workspace/');

  await expect(page.getByText(/absence is not treated as an empty zone/iu)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Reanalyse' })).toBeDisabled();
  await page.getByLabel('Workspace title').fill('Mail migration');
  await page
    .getByRole('group', { name: 'Current zone state' })
    .getByLabel('Availability')
    .selectOption('complete');
  await page
    .getByLabel('Current BIND-style zone text')
    .fill('@ 3600 IN MX 10 old-mail.example.net.');
  await page
    .getByRole('group', { name: 'Intended zone state' })
    .getByLabel('Availability')
    .selectOption('complete');
  await page
    .getByLabel('Intended BIND-style zone text')
    .fill('@ 300 IN MX 10 new-mail.example.net.');
  await page.getByLabel('Current origin (optional)').fill('example.com');
  await page.getByLabel('Intended origin (optional)').fill('example.com');
  await page.getByRole('button', { name: 'Apply edits' }).click();
  await page.getByRole('button', { name: 'Reanalyse' }).click();

  await expect(page.getByRole('heading', { name: 'Mail migration' })).toBeVisible();
  await expect(page.getByText('Analysed changes')).toBeVisible();
  await expect(page.getByText('3600 seconds', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Staged rollout' })).toBeVisible();
});

test('local snapshots require opt-in and a separate save', async ({ page }) => {
  await page.goto('/snapshots/');
  await expect(page.getByRole('button', { name: 'Save locally' })).toBeDisabled();
  await page.getByRole('button', { name: 'Enable local snapshots' }).click();
  await page.getByLabel('Title').fill('Local test report');
  await page.getByLabel('Report content').fill('example evidence');
  await page.getByRole('button', { name: 'Save locally' }).click();

  await expect(page.getByText('Snapshot saved in this browser.')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Local test report' })).toBeVisible();
  await page.getByRole('button', { name: 'Disable and erase all' }).click();

  await expect(
    page.getByText('Local snapshots and the opt-in preference were erased.'),
  ).toBeVisible();
  await expect(page.getByRole('button', { name: 'Enable local snapshots' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Local test report' })).toHaveCount(0);
});

test('replays a known signed root capture without a DNS request', async ({ page }) => {
  const requests: string[] = [];
  page.on('request', (r) => {
    if (/dns-query|api\/doh/u.test(r.url())) requests.push(r.url());
  });
  await page.goto('/snapshots/');
  await page.getByText('Replay DNSSEC evidence offline', { exact: true }).click();
  await page.getByLabel('DNSSEC evidence JSON').setInputFiles({
    name: 'root.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ ...ROOT_DNSKEY_CAPTURE, state: 'bogus' })),
  });
  await expect(page.getByRole('heading', { name: '. · secure' })).toBeVisible();
  expect(requests).toEqual([]);
});

test('checks a changed RRset only after the explicit live action', async ({ page }) => {
  const requests: string[] = [];
  page.on('request', (r) => {
    if (r.url().includes('/dns-query')) requests.push(r.url());
  });
  await mockDns(page);
  await page.goto('/diff/');
  await page
    .getByLabel('Current or earlier snapshot')
    .fill('www.example.org. 300 IN A 192.0.2.1');
  await page
    .getByLabel('Proposed or later snapshot')
    .fill('www.example.org. 300 IN A 192.0.2.25');
  await page.getByRole('button', { name: 'Compare snapshots' }).click();
  await page.getByText('Verify this change', { exact: true }).click();
  await page.getByLabel('Check with').selectOption('google');
  expect(requests).toEqual([]);
  await page.getByRole('button', { name: 'Check published records' }).click();
  await expect(page.getByLabel('Published observations')).toContainText('Intended state seen');
  await expect(page.getByLabel('Published observations')).toContainText('192.0.2.25');
});
test('checks a wildcard DNS challenge without transmitting its expected TXT value', async ({
  page,
}) => {
  const urls: string[] = [];
  await mockDns(page);
  page.on('request', (r) => {
    if (r.url().includes('/dns-query')) urls.push(r.url());
  });
  await page.goto('/caa/');
  await page.getByRole('button', { name: 'ACME DNS-01' }).click();
  await page.getByLabel('Certificate domain').fill('*.example.org');
  const value = 'a'.repeat(43);
  await page.getByLabel('Expected TXT value (optional)').fill(value);
  await page.getByRole('button', { name: 'Check DNS challenge' }).click();
  await expect(page.getByRole('heading', { name: 'No challenge TXT returned' })).toBeVisible();
  expect(urls.length).toBeGreaterThan(0);
  for (const entry of urls) {
    const url = new URL(entry);
    expect(url.href).not.toContain(value);
    const bytes = url.searchParams.get('dns');
    if (bytes) expect(Buffer.from(bytes, 'base64url').includes(Buffer.from(value))).toBe(false);
  }
});
test('compares pasted parent and child observations without contacting a nameserver', async ({
  page,
}) => {
  const remote: string[] = [];
  page.on('request', (r) => {
    if (new URL(r.url()).hostname !== '127.0.0.1') remote.push(r.url());
  });
  await page.goto('/delegation/');
  await page.getByRole('button', { name: 'Compare nameservers' }).click();
  await page.getByLabel('Delegated zone').fill('example.org');
  await page
    .getByLabel('Parent referral and glue')
    .fill('@ 300 IN NS ns\nns 300 IN A 192.0.2.1');
  await page.getByLabel('Server or viewpoint').fill('ns.example.org');
  await page
    .getByLabel('Child NS, SOA and address records')
    .fill(';; flags: aa;\n@ 60 IN NS ns\nns 60 IN A 192.0.2.2');
  await page.getByRole('button', { name: 'Compare observations' }).click();
  await expect(page.getByRole('heading', { name: 'Delegation comparison' })).toBeVisible();
  await expect(page.getByText(/Glue for/)).toContainText('Differ');
  expect(remote).toEqual([]);
});

test('the home page opens Lookup without contacting a resolver', async ({ page }) => {
  const dns: string[] = [];
  await page.route(/\/(?:dns-query|api\/doh\/quad9)(?:\?|$)/u, async (route) => {
    dns.push(route.request().url());
    await route.abort();
  });
  await page.goto('/');
  await expect(page.getByRole('link', { name: 'ZoneSkein home' })).toBeVisible();
  await expect(page.locator('.brand img')).toHaveAttribute('src', '/logo.svg');
  await expect(page.locator('link[rel="icon"][type="image/x-icon"]')).toHaveAttribute(
    'href',
    '/favicon.ico',
  );
  await page.getByRole('link', { name: 'Trace a DNS name' }).click();
  await expect(page).toHaveURL(/\/lookup\/$/u);
  await expect(page.getByLabel('DNS name', { exact: true })).toHaveValue('');
  expect(dns).toEqual([]);
});

test('follows the system palette until a visitor chooses a theme', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/');
  const screen = page.locator('html');
  await expect(screen).toHaveAttribute('data-theme', 'light');
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect(screen).toHaveAttribute('data-theme', 'dark');
  await page.getByRole('button', { name: 'Theme: Dark' }).click();
  await expect(screen).toHaveAttribute('data-theme', 'light');
  await page.emulateMedia({ colorScheme: 'light' });
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect(screen).toHaveAttribute('data-theme', 'light');
});

test('a handset can open a tool from the compact menu', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  const menu = page.getByRole('button', { name: 'Menu' });
  await menu.click();
  const nav = page.getByRole('navigation', { name: 'Primary navigation' });
  await nav.getByText('Inspect', { exact: true }).click();
  await nav.getByRole('link', { name: 'DNSSEC', exact: true }).click();
  await expect(page).toHaveURL(/\/dnssec\/$/u);
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  await expect(nav).toBeHidden();
});

test('common names can be switched and cleared without rewriting typed subdomains', async ({
  page,
}) => {
  const questions = await mockDns(page);
  await page.goto('/lookup/');
  const name = page.getByLabel('DNS name', { exact: true });
  const shortcuts = page.getByText('Common names', { exact: true });
  await name.fill('mail.example.com.au');
  await expect(shortcuts).toHaveCount(0);
  await expect(name).toHaveValue('mail.example.com.au');

  await name.fill('example.com.au');
  await shortcuts.click();
  await page.getByRole('button', { name: 'www', exact: true }).click();
  await expect(name).toHaveValue('www.example.com.au');
  const mail = page.getByRole('button', { name: 'mail', exact: true });
  await mail.click();
  await expect(name).toHaveValue('mail.example.com.au');
  await expect(mail).toHaveAttribute('aria-pressed', 'true');
  const clearShortcut = page.getByRole('button', { name: 'Clear shortcut', exact: true });
  await clearShortcut.click();
  await expect(name).toHaveValue('example.com.au');
  await expect(mail).toHaveAttribute('aria-pressed', 'false');

  await page.getByRole('button', { name: 'DMARC', exact: true }).click();
  await expect(name).toHaveValue('_dmarc.example.com.au');
  await expect(name).toBeFocused();
  await expect(clearShortcut).toBeVisible();
  expect(questions).toEqual([]);

  await page.getByRole('button', { name: 'Inspect records', exact: true }).click();
  await expect(
    page.getByRole('heading', { name: 'Lookup results for _dmarc.example.com.au' }),
  ).toBeVisible();
  expect(questions).toEqual(['_dmarc.example.com.au TXT']);

  await page.getByRole('button', { name: 'Edit query', exact: true }).click();
  await clearShortcut.click();
  await expect(name).toHaveValue('example.com.au');
  await expect(shortcuts).toBeVisible();
  expect(questions).toEqual(['_dmarc.example.com.au TXT']);
});
