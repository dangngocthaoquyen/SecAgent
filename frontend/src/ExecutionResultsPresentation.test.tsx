import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import ScanResultsView from './ScanResultsView';
import SavedRuns from './SavedRuns';
import { reportFixture } from './test/reportPresentationFixtures';
import type { GenericEvaluationSummary } from './testingApi';

function historicalV2(count?: number, reasons: Record<string, number> = {}) {
  const record = reportFixture();
  record.verdict_schema_version = '2.0';
  record.verdict_policy_version = '2.0';
  record.cases = [];
  record.verdict_counts = { PASS: 14, FAIL: 4, ERROR: 0 };
  const summary: GenericEvaluationSummary = {
    schema_version: '2.0', policy_version: '2.0', total_cases: 18,
    evaluated_cases: 18, pass_count: 14, fail_count: 4, not_evaluated_count: 0,
    evaluation_coverage: 1, evaluation_coverage_percent: 100,
    not_evaluated_reasons: {}, evaluation_status_counts: {},
    technical_failure_reasons: reasons,
    ...(count === undefined ? {} : { technical_failure_count: count }),
  };
  record.evaluation_summary = summary;
  return record;
}

describe('Execution Results read-only presentation', () => {
  it.each([
    [2, 'Reason breakdown unavailable', '2'],
    [0, 'No technical failures', '0'],
    [undefined, 'Technical failure count unavailable', 'Unavailable'],
  ])('distinguishes historical technical count %s from missing metadata', (count, caption, value) => {
    render(<ScanResultsView runRecord={historicalV2(count as number | undefined)} localSingleUser secret="" onNewScan={vi.fn()} />);
    const metric = screen.getByText('TECHNICAL FAILURES').closest('article')!;
    expect(within(metric).getByText(value as string)).toBeVisible();
    expect(metric).toHaveTextContent(caption as string);
    expect(metric).not.toHaveTextContent('0 technical errors');
    expect(metric).toHaveTextContent('Historical v2.0 policy');
    expect(screen.getByRole('img', { name: 'Verdict bar: 14 PASS, 4 FAIL, 0 NOT_EVALUATED' })).toBeVisible();
  });

  it('preserves available reason counts and historical policy warning', () => {
    render(<ScanResultsView runRecord={historicalV2(2, { EXECUTION_ERROR: 2 })} localSingleUser secret="" onNewScan={vi.fn()} />);
    const metric = screen.getByText('TECHNICAL FAILURES').closest('article')!;
    expect(metric).toHaveTextContent('2');
    expect(metric).not.toHaveTextContent('Reason breakdown unavailable');
    const warning = screen.getByTestId('degraded-evaluation-alert');
    expect(warning).toBeVisible();
    expect(warning).toHaveTextContent('Report-level degraded evaluation');
    fireEvent.click(within(warning).getByRole('button', {name:'Historical evaluation details: 1 warning'}));
    expect(screen.getByRole('region', {name:'Historical evaluation details: 1 warning'})).toHaveTextContent('degraded PASS verdicts overlapped with technical failures');
  });

  it('labels both denominators, retains full metadata and preserves filter state when metadata opens', () => {
    const record = reportFixture();
    render(<ScanResultsView historicalReport runRecord={record} localSingleUser secret="" onNewScan={vi.fn()} />);
    expect(screen.getByRole('region', { name: 'Execution Report' })).toBeVisible();
    expect(screen.queryByText(/STEP 3 OF 3/)).not.toBeInTheDocument();
    expect(screen.getByText(/75.0% of evaluated/)).toBeVisible();
    expect(screen.getByText(/67% of finalized/)).toBeVisible();
    expect(screen.getByText('Context changed')).toBeVisible();
    expect(screen.getByText('Evidence limitations')).toBeVisible();
    fireEvent.change(screen.getByLabelText('Filter by Verdict'), { target: { value: 'ERROR' } });
    fireEvent.click(screen.getByText('Report metadata'));
    expect(screen.getByText(record.generic_run_id)).toBeVisible();
    expect(screen.getByText('a'.repeat(64))).toBeVisible();
    expect(screen.getByLabelText('Filter by Verdict')).toHaveValue('ERROR');
    const distribution = screen.getByRole('region', {name:'Verdict distribution and execution coverage'});
    // Denominator semantics and recorded totals are distinct explanations, not duplicate icons.
    expect(distribution.querySelector('.dist-head')!.querySelectorAll('.info-hint-trigger')).toHaveLength(1);
    expect(within(distribution).getByText('Distribution totals', {exact:true})).toBeVisible();
    fireEvent.focus(screen.getByRole('button', { name: 'About Verdict denominators' }));
    expect(screen.getByRole('tooltip')).toHaveTextContent('different denominators');
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
    fireEvent.focus(screen.getByRole('button', {name:'About Distribution totals'}));
    expect(screen.getByRole('tooltip')).toHaveTextContent('Finalized: 18');
    expect(screen.getByRole('tooltip')).toHaveTextContent('Evaluated: 16 / 18');
    expect(screen.getByRole('tooltip')).toHaveTextContent('PASS: 12');
    expect(screen.getByRole('tooltip')).toHaveTextContent('FAIL: 4');
    expect(screen.getByRole('tooltip')).toHaveTextContent('ERROR: 2');
  });

  it('keeps native count on demand, long IDs accessible and all history actions', async () => {
    const record = reportFixture();
    render(<SavedRuns sessionCache={{ operatorSecret: '', genericRuns: [{ ...record, status: 'completed', selected_cases: 18, ready_count: 18, executed_cases: 18, skipped_count: 0, progress_percent: 100 }], genericRunsDirty: false,
      genericAuthRequired: false, nativePageKey: '', nativePageData: null, execPageKey: '', execPageData: null, selectedTab: 'runs' }} />);
    expect(await screen.findByRole('heading', { name: 'Execution Results', level: 1 })).toBeVisible();
    expect(screen.getByText('On demand')).toBeVisible();
    expect(screen.getByRole('region', { name: 'Scan runs table' })).toHaveAttribute('tabindex', '0');
    fireEvent.focus(screen.getByRole('button', { name: `About Scan ID ${record.generic_run_id.slice(0, 12)}` }));
    expect(screen.getByRole('tooltip')).toHaveTextContent(record.generic_run_id);
    expect(screen.getByRole('button', { name: 'View Cases' })).toBeEnabled();
    expect(screen.getByRole('link', { name: /Open Run Results/ })).toHaveAttribute('href', `#scan/${record.generic_run_id}`);
    expect(screen.getByRole('link', { name: 'Export Summary JSON' })).toBeVisible();
  });
});
