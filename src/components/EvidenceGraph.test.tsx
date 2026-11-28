import { render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { EvidenceGraph } from './EvidenceGraph';
import { EVIDENCE_BUNDLE_SCHEMA, type EvidenceBundle } from '../core/evidence/types';
afterEach(() => vi.unstubAllGlobals());
it('provides the evidence even when the layout worker cannot start', async () => {
  vi.stubGlobal('Worker', undefined);
  const nodes: EvidenceBundle['nodes'] = Array.from({ length: 32 }, (_, i) => ({
    kind: 'record',
    id: 'r' + String(i),
    label: 'Record ' + String(i),
    detail: 'Observed',
    status: 'observed',
  }));
  render(
    <EvidenceGraph
      bundle={{
        schema: EVIDENCE_BUNDLE_SCHEMA,
        capturedAt: '2026-11-28',
        subject: 'example.org',
        incompleteReasons: [],
        nodes,
        links: [],
        status: 'complete',
      }}
    />,
  );
  expect(await screen.findByText(/Map unavailable/)).toBeVisible();
  expect(screen.getByRole('region', { name: 'Evidence graph data' })).toBeVisible();
  expect(screen.getByText('Record 31')).toBeVisible();
});
