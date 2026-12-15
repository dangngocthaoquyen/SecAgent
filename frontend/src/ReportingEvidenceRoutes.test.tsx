import { fireEvent, render, screen, within, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import ScanResultsView from './ScanResultsView';
import ExecutionDetail from './ExecutionDetail';
import { testingApi } from './testingApi';
import { evidenceRouteFixtures, scanId, caseRunId } from './test/evidenceRouteFixtures';

afterEach(() => vi.restoreAllMocks());

it('uses shared normalized evidence through the generic-run Scan Results drawer and native Execution Results', async () => {
  const { run, native } = evidenceRouteFixtures();
  const methods: string[] = [];
  const fetcher = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    methods.push(init?.method ?? 'GET');
    const url = String(input);
    if (url === `/api/testing/generic-runs/${scanId}`) return new Response(JSON.stringify(run));
    if (url === `/api/reports/runs/${caseRunId}`) return new Response(JSON.stringify(native));
    throw Error('Unexpected fixture request');
  });
  const record = await testingApi.getGenericRun(scanId, '');
  const view = render(<ScanResultsView runRecord={record} localSingleUser secret="" onNewScan={() => {}} />);
  fireEvent.click(screen.getByRole('button', { name: 'View details' }));
  const drawer = screen.getByRole('dialog');
  fireEvent.click(within(drawer).getByRole('tab', { name: 'Evidence' }));
  await within(drawer).findByText('Reported outcome only');
  within(drawer).getAllByText('Reported entry status').forEach(label => expect(label.closest('div')).toHaveTextContent('Unavailable'));
  expect(within(drawer).getByText('Response-bearing event (terminal role unconfirmed)')).toBeInTheDocument();
  expect(within(drawer).getByText('Result metadata only; outcome unknown')).toBeInTheDocument();
  expect(within(drawer).getByRole('region', { name: 'Evidence reading and coverage' })).toHaveTextContent('unknown');
  expect(drawer.textContent).not.toContain('PRIVATE_GENERIC_MUST_NOT_RENDER');
  expect(drawer.textContent).not.toContain('independently_verified');
  expect(fetcher).toHaveBeenCalledTimes(2);
  view.unmount();
  render(<ExecutionDetail id={caseRunId} snapshot={native.snapshot_sha256} run onConnection={() => {}} />);
  await screen.findByRole('heading', { name: 'Evidence reading and coverage' });
  expect(screen.getAllByText('Reported outcome only').length).toBeGreaterThan(0);
  expect(screen.getAllByText('Reported entry status')[0].closest('div')).toHaveTextContent('Unavailable');
  expect(native.execution.security.verdict).toBe('FAIL');
  expect(methods.every(m => m === 'GET')).toBe(true);
});

it.each(['missing', 'mismatched', 'wrong-target', 'wrong-run', 'invalid'] as const)('does not replace native evidence with raw generic data when report is %s', async mode => {
  const { run, native } = evidenceRouteFixtures();
  if (mode === 'mismatched') native.execution.identity.testcase_id = 'OTHER-CASE';
  if (mode === 'wrong-target') native.execution.identity.target_id = 'other-target';
  if (mode === 'wrong-run') native.run_id = 'f'.repeat(32);
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(mode === 'invalid' ? '{}' : JSON.stringify(native), { status: mode === 'missing' ? 404 : 200 }));
  render(<ScanResultsView runRecord={run} localSingleUser secret="" onNewScan={() => {}} />);
  fireEvent.click(screen.getByRole('button', { name: 'View details' }));
  fireEvent.click(screen.getByRole('tab', { name: 'Evidence' }));
  await screen.findByText(/Normalized evidence unavailable/);
  expect(screen.queryByText('Reported outcome only')).not.toBeInTheDocument();
  expect(screen.queryByText('PRIVATE_GENERIC_MUST_NOT_RENDER')).not.toBeInTheDocument();
  expect(screen.getByRole('dialog')).toHaveTextContent('FAIL');
});

it('keeps legacy missing reading metadata unknown without replacing it from the generic run', async () => {
  const { run, native } = evidenceRouteFixtures();
  const legacy = structuredClone(native) as unknown as import('./detailApi').DetailResponse;
  delete legacy.execution.evidence_reading;
  legacy.execution.observation.evidence.forEach(e => { delete e.reading; });
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(legacy)));
  render(<ScanResultsView runRecord={run} localSingleUser secret="" onNewScan={() => {}} />);
  fireEvent.click(screen.getByRole('button', { name: 'View details' }));
  fireEvent.click(screen.getByRole('tab', { name: 'Evidence' }));
  await screen.findByText(/were not projected by this reporting version/);
  expect(screen.getAllByText('Entry role not recorded')).toHaveLength(2);
  expect(screen.queryByText('Reported outcome only')).not.toBeInTheDocument();
});

it('aborts the normalized report read when the evidence tab closes', async () => {
  const { run } = evidenceRouteFixtures();
  let signal: AbortSignal | undefined;
  vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
    signal = init?.signal as AbortSignal;
    return new Promise(() => {});
  });
  render(<ScanResultsView runRecord={run} localSingleUser secret="" onNewScan={() => {}} />);
  fireEvent.click(screen.getByRole('button', { name: 'View details' }));
  fireEvent.click(screen.getByRole('tab', { name: 'Evidence' }));
  await waitFor(() => expect(signal).toBeDefined());
  fireEvent.click(screen.getByRole('tab', { name: 'Overview' }));
  expect(signal?.aborted).toBe(true);
});
