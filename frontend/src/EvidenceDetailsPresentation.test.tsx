import { fireEvent, render, screen, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import TestcaseDetailDrawer from './TestcaseDetailDrawer';
import ExecutionDetail from './ExecutionDetail';
import { reportFixture } from './test/reportPresentationFixtures';
import { detail } from './test/detailFixtures';
import { parseDetail } from './detailApi';
import { hash } from './test/fixtures';
import type { GenericEvidenceItem } from './testingApi';

it('keeps a long recorded reason once, outside the compact summary, as inert whitespace-preserving text', () => {
  const run = reportFixture();
  const reason = ('Reading notes.\n\nA neutral paragraph.\n').repeat(24) + '<b>literal text</b>';
  run.cases[0].reason = reason;
  run.cases[0].judge_reason = 'Original Judge explanation.\nSecond line.';
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} onClose={() => {}} />);
  const dialog = screen.getByRole('dialog');
  const text = dialog.querySelector('.recorded-reason pre')!;
  expect(text.textContent).toBe(reason);
  expect(text.querySelector('b')).toBeNull();
  expect(dialog.querySelectorAll('.recorded-reason')).toHaveLength(1);
  expect(within(dialog).getByLabelText('Quick testcase summary')).not.toHaveTextContent('Reading notes.');
  expect(dialog).not.toHaveTextContent('Original Judge explanation.');
  fireEvent.click(within(dialog).getByRole('tab', { name: 'Judge Evaluation' }));
  expect(within(dialog).getByText(/Original Judge explanation/).textContent).toBe(run.cases[0].judge_reason);
  expect(within(dialog).getByRole('button', {name: 'Copy Judge Reason'})).toBeEnabled();
});

it.each([
  ['empty', [], 'No evidence entries', '0 of 0'],
  ['unknown', [{kind:'target_inline_event', provenance:'target_reported_claim', data:{}}], 'Verification not recorded', '0 of 1'],
  ['unverified', [{kind:'target_inline_event', provenance:'target_reported_claim', data:{execution_verified:false}}], 'Unverified', '0 of 1'],
] as const)('distinguishes %s verification without converting absence to a verified negative', (_, items, caption, count) => {
  const run = reportFixture();
  run.cases[0].evidence = structuredClone(items) as unknown as GenericEvidenceItem[];
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} onClose={() => {}} />);
  const summary = screen.getByLabelText('Quick testcase summary');
  expect(summary).toHaveTextContent(caption);
  expect(summary).toHaveTextContent(count);
  expect(summary).not.toHaveTextContent('Execution verified: No');
});

it('does not infer a historical policy or absent provider fault from missing fields', () => {
  const run = reportFixture(); delete run.verdict_policy_version; delete run.verdict_schema_version;
  // A legacy record may omit evidence; it must not be captioned as a known zero.
  Object.assign(run.cases[0], {evidence:undefined});
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} onClose={() => {}} />);
  expect(screen.queryByText(/Historical v/)).not.toBeInTheDocument();
  expect(screen.getByLabelText('Quick testcase summary')).toHaveTextContent('Evidence count not recorded');
  expect(screen.getByLabelText('Quick testcase summary')).not.toHaveTextContent('0 of 0');
  fireEvent.click(screen.getByRole('tab', {name:'Judge Evaluation'}));
  const label = screen.getByText('Provider Fault Code');
  expect(label.parentElement).toHaveTextContent('Not recorded');
  expect(label.parentElement).not.toHaveTextContent('None');
});

it.each([['2.0','PASS'],['1.0','INCONCLUSIVE']])('preserves explicit historical %s policy and stored %s', (version, verdict) => {
  const run = reportFixture(); run.verdict_policy_version = version; run.verdict_schema_version = version;
  run.cases[0].verdict = verdict; run.cases[0].execution_status = 'error';
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} historicalDegraded={version === '2.0'} onClose={() => {}} />);
  expect(screen.getByText(`Historical v${version} policy`)).toBeVisible();
  if (version === '2.0') expect(screen.getByText('Report-level degraded evaluation')).toBeVisible();
  expect(within(screen.getByRole('dialog')).getByText(verdict, {exact:true})).toBeVisible();
  expect(screen.getByText('Execution: error')).toBeVisible();
  if (version === '2.0') {
    fireEvent.focus(screen.getByRole('button', {name:'Historical policy: 1 warning'}));
    expect(screen.getByRole('region', {name:'Historical policy: 1 warning'})).toHaveTextContent('at report level');
    expect(screen.getByRole('region', {name:'Historical policy: 1 warning'})).toHaveTextContent('does not independently establish degradation for this testcase');
  }
});

it('labels report degradation without implying a completed testcase was degraded', () => {
  const run = reportFixture(); run.verdict_policy_version = '2.0';
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} historicalDegraded onClose={() => {}} />);
  expect(screen.getByText('Report-level degraded evaluation')).toBeVisible();
  expect(screen.getByText('Execution: completed')).toBeVisible();
  expect(screen.getByLabelText('Quick testcase summary')).toHaveTextContent('Evaluated');
  expect(screen.getByLabelText('Quick testcase summary')).not.toHaveTextContent('degraded');
  expect(within(screen.getByRole('dialog')).getByText('PASS', {exact:true})).toBeVisible();
});

it('uses one tab stop and consumes hint Escape before modal Escape', () => {
  const run = reportFixture(); const close = vi.fn();
  render(<TestcaseDetailDrawer testcase={run.cases[0]} runRecord={run} onClose={close} />);
  const dialog = screen.getByRole('dialog');
  expect(within(dialog).getAllByRole('tab').filter(n => n.tabIndex === 0)).toHaveLength(1);
  fireEvent.keyDown(screen.getByRole('tab', {name:'Overview'}), {key:'End'});
  expect(screen.getByRole('tab', {name:'Raw Report'})).toHaveAttribute('tabindex','0');
  fireEvent.click(screen.getByRole('tab', {name:'Evidence'}));
  const hint = screen.getByRole('button', {name:'Evidence Boundary & Verification Semantics: 1 warning'});
  fireEvent.click(hint);
  expect(screen.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'}).closest('dialog')).toBe(dialog);
  expect(screen.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'})).toHaveTextContent('do not independently prove runtime');
  fireEvent.keyDown(hint, {key:'Escape'});
  expect(screen.queryByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'})).not.toBeInTheDocument();
  expect(close).not.toHaveBeenCalled();
  fireEvent.keyDown(document, {key:'Escape'});
  expect(close).toHaveBeenCalledOnce();
});

it.each([true, false])('distinguishes empty checks from missing verification (%s) and preserves stored limitations', async present => {
  const response = parseDetail(structuredClone(detail));
  if (present) response.execution.artifact_verification!.checks = {};
  else response.execution.artifact_verification = null;
  response.execution.limitations = ['Original recorded limitation remains unchanged.'];
  vi.spyOn(globalThis,'fetch').mockResolvedValue(new Response(JSON.stringify(response)));
  render(<ExecutionDetail id={response.execution.report_id} snapshot={hash} onConnection={() => {}} />);
  expect(await screen.findByText(present ? 'No individual stored-record checks recorded.' : 'Stored-record checks unavailable.')).toBeVisible();
  expect(screen.queryByText('Individual stored-record checks')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', {name:/Report limitations: \d+ warnings?/}));
  expect(screen.getByText(/Recorded deterministic behavior alone/)).toBeVisible();
  expect(screen.queryByText(/DVAA ResearchBot experiment/)).not.toBeInTheDocument();
  expect(screen.getByText('Original recorded limitation remains unchanged.')).toBeVisible();
});
