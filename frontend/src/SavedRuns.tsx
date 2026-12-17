import { useCallback, useEffect, useMemo, useRef, useState, type Dispatch, type ReactNode, type SetStateAction } from 'react';
import { api, emptySavedRunFilters, safeLabel, type Page, type SavedRunFilters, type SavedRunsPage } from './api';
import { Badge } from './components';
import InfoHint from './InfoHint';
import StatusIcon from './StatusIcon';
import DownloadReport from './DownloadReport';
import {
  classifyJudgeFault,
  computeVerdictCounts,
  deriveRunAsiSummary,
  formatCaseAsiCategory,
  formatDateTime,
  formatEvaluationReasonCode,
  formatEvaluationStatus,
  formatEvidenceLevel,
  formatRunStatus,
  normalizeVerdict,
  runStatusBadgeClass,
  safePercent,
  verdictBadgeClass,
} from './scanFormatters';
import { groupLogicalScans, resolveRootRunId, type LogicalScanGroup } from './scanLineage';
import {
  getEphemeralOperatorSecret,
  setEphemeralOperatorSecret,
  testingApi,
  type GenericRunRecord,
  type GenericRunSummary,
} from './testingApi';

export type HistoryTab = 'runs' | 'native' | 'dataset';

export type SavedRunsSessionCache = {
  operatorSecret: string;
  genericRuns: GenericRunSummary[] | null;
  genericRunsDirty: boolean;
  genericAuthRequired: boolean;
  nativePageKey: string;
  nativePageData: SavedRunsPage | null;
  selectedTab: HistoryTab | null;
  execPageKey: string;
  execPageData: Page | null;
};

export interface SavedRunsProps {
  secret?: string;
  includeSelectedDataset?: boolean;
  selectedDatasetCount?: number | null;
  selectedDatasetTotal?: number;
  selectedDatasetAvailable?: boolean;
  renderSelectedDataset?: () => ReactNode;
  sessionCache?: SavedRunsSessionCache | null;
  onSessionCacheChange?: Dispatch<SetStateAction<SavedRunsSessionCache | null>>;
  onActiveTabChange?: (tab: HistoryTab) => void;
  onRefreshAll?: () => void;
}

const initialNativeQueryKey = JSON.stringify({ filters: emptySavedRunFilters, page: 1 });

function isOperatorAuthError(message: string): boolean {
  return message.includes('operator_authentication_required') || message.includes('HTTP 403');
}

export default function SavedRuns({
  secret: propSecret,
  includeSelectedDataset = false,
  selectedDatasetCount = null,
  selectedDatasetTotal = 0,
  selectedDatasetAvailable = false,
  renderSelectedDataset,
  sessionCache = null,
  onSessionCacheChange,
  onActiveTabChange,
  onRefreshAll,
}: SavedRunsProps = {}) {
  const [draft, setDraft] = useState<SavedRunFilters>({ ...emptySavedRunFilters });
  const [filters, setFilters] = useState<SavedRunFilters>({ ...emptySavedRunFilters });
  const [page, setPage] = useState(1);
  const [retry, setRetry] = useState(0);

  const [operatorSecret, setOperatorSecret] = useState<string>(() => propSecret ?? getEphemeralOperatorSecret());
  const [secretInput, setSecretInput] = useState<string>('');
  const canReuseGenericCache = Boolean(
    sessionCache &&
      sessionCache.operatorSecret === operatorSecret &&
      sessionCache.genericRuns !== null &&
      !sessionCache.genericRunsDirty,
  );
  const canReuseInitialNativeCache = Boolean(
    sessionCache?.nativePageData && sessionCache.nativePageKey === initialNativeQueryKey,
  );
  const [data, setData] = useState<SavedRunsPage | null>(() =>
    canReuseInitialNativeCache && sessionCache?.nativePageData ? sessionCache.nativePageData : null,
  );
  const [nativeLoading, setNativeLoading] = useState(false);
  const [error, setError] = useState('');

  const [genericAuthRequired, setGenericAuthRequired] = useState(() =>
    Boolean(sessionCache?.operatorSecret === operatorSecret && sessionCache.genericAuthRequired),
  );
  const [genericAuthError, setGenericAuthError] = useState('');
  const [genericError, setGenericError] = useState('');
  const [genericRuns, setGenericRuns] = useState<GenericRunSummary[]>(() =>
    canReuseGenericCache && sessionCache?.genericRuns ? sessionCache.genericRuns : [],
  );
  const [genericLoaded, setGenericLoaded] = useState(() => canReuseGenericCache);
  const [genericLoading, setGenericLoading] = useState(() => !canReuseGenericCache);

  const [expandedRunId, setExpandedRunId] = useState<string>('');
  const [expandedRunDetail, setExpandedRunDetail] = useState<GenericRunRecord | null>(null);
  const [expandedRunError, setExpandedRunError] = useState<string>('');
  const [loadingRunDetail, setLoadingRunDetail] = useState(false);
  const [nativeScope, setNativeScope] = useState<'all' | 'ungrouped'>('all');
  const [selectedTab, setSelectedTab] = useState<HistoryTab | null>(() => sessionCache?.selectedTab ?? null);

  const detailRequestSeqRef = useRef(0);
  const genericRequestSeqRef = useRef(0);
  const nativeRequestSeqRef = useRef(0);
  const sessionCacheRef = useRef(sessionCache);
  sessionCacheRef.current = sessionCache;
  const handledGenericRetryRef = useRef(retry);
  const handledNativeRetryRef = useRef(retry);
  const genericDirtyFlag = sessionCache?.genericRunsDirty === true;

  const clearGenericRunsState = useCallback(
    (authRequired: boolean, authError = '', nextSecret = operatorSecret) => {
      setGenericRuns([]);
      setGenericLoaded(false);
      setGenericAuthRequired(authRequired);
      setGenericAuthError(authError);
      setExpandedRunId('');
      setExpandedRunDetail(null);
      setExpandedRunError('');
      onSessionCacheChange?.(prev => ({
        operatorSecret: nextSecret,
        genericRuns: null,
        genericRunsDirty: !authRequired,
        genericAuthRequired: authRequired,
        nativePageKey: prev?.nativePageKey ?? '',
        nativePageData: prev?.nativePageData ?? null,
        selectedTab: prev?.selectedTab ?? selectedTab,
        execPageKey: prev?.execPageKey ?? '',
        execPageData: prev?.execPageData ?? null,
      }));
    },
    [onSessionCacheChange, operatorSecret, selectedTab],
  );

  const prevPropSecretRef = useRef(propSecret);
  useEffect(() => {
    if (propSecret !== prevPropSecretRef.current) {
      prevPropSecretRef.current = propSecret;
      if (propSecret !== undefined && propSecret !== operatorSecret) {
        setOperatorSecret(propSecret);
        setEphemeralOperatorSecret(propSecret);
        setGenericError('');
        clearGenericRunsState(false, '', propSecret);
      }
    }
  }, [propSecret, operatorSecret, clearGenericRunsState]);

  useEffect(() => {
    const cached = sessionCacheRef.current;
    if (
      handledGenericRetryRef.current === retry &&
      cached &&
      cached.operatorSecret === operatorSecret &&
      cached.genericRuns !== null &&
      !cached.genericRunsDirty
    ) {
      setGenericAuthRequired(cached.genericAuthRequired);
      setGenericAuthError('');
      setGenericError('');
      setGenericRuns(cached.genericRuns);
      setGenericLoaded(true);
      setGenericLoading(false);
      return;
    }
    handledGenericRetryRef.current = retry;

    const controller = new AbortController();
    const reqSeq = ++genericRequestSeqRef.current;
    setGenericError('');
    setGenericLoading(true);
    testingApi
      .listGenericRuns(operatorSecret, '', controller.signal)
      .then(runs => {
        if (controller.signal.aborted || genericRequestSeqRef.current !== reqSeq) return;
        if (Array.isArray(runs)) {
          setGenericAuthRequired(false);
          setGenericAuthError('');
          setGenericRuns(runs);
          setGenericLoaded(true);
          onSessionCacheChange?.(prev => ({
            operatorSecret,
            genericRuns: runs,
            genericRunsDirty: false,
            genericAuthRequired: false,
            nativePageKey: prev?.nativePageKey ?? '',
            nativePageData: prev?.nativePageData ?? null,
            selectedTab: prev?.selectedTab ?? selectedTab,
            execPageKey: prev?.execPageKey ?? '',
            execPageData: prev?.execPageData ?? null,
          }));
        }
      })
      .catch(e => {
        if (controller.signal.aborted || genericRequestSeqRef.current !== reqSeq) return;
        const msg = e instanceof Error ? e.message : '';
        if (isOperatorAuthError(msg)) {
          setGenericError('');
          clearGenericRunsState(true, operatorSecret ? 'Operator authentication rejected.' : '');
        } else if (msg) {
          clearGenericRunsState(false);
          setGenericError(msg);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted && genericRequestSeqRef.current === reqSeq) {
          setGenericLoading(false);
        }
      });
    return () => controller.abort();
  }, [retry, operatorSecret, genericDirtyFlag, onSessionCacheChange, selectedTab]);

  const logicalScans = useMemo(() => groupLogicalScans(genericRuns), [genericRuns]);

  const caseRunToGenericRunMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const gr of genericRuns) {
      const logicalId = resolveRootRunId(gr);
      for (const cid of gr.case_run_ids ?? []) {
        if (cid) map.set(cid, logicalId);
      }
    }
    return map;
  }, [genericRuns]);

  const filteredLogicalScans = useMemo(() => {
    return logicalScans.filter(lg => {
      if (filters.target_id && lg.target_id !== filters.target_id) return false;
      if (filters.asi_category) {
        const asiSummary = deriveRunAsiSummary(lg);
        if (filters.asi_category === 'unknown') {
          if (!asiSummary.hasUnknown && asiSummary.codes.length > 0) return false;
        } else if (!asiSummary.codes.includes(filters.asi_category)) {
          return false;
        }
      }
      if (filters.testcase_id) {
        if (!Array.isArray(lg.testcase_ids) || !lg.testcase_ids.includes(filters.testcase_id)) {
          return false;
        }
      }
      if (filters.verdict) {
        if (filters.verdict === 'ERROR') {
          const errCount =
            Number(lg.evaluation_summary?.error_count ?? lg.verdict_counts?.ERROR ?? 0) ||
            Number(lg.evaluation_summary?.technical_failure_count ?? 0);
          if (errCount <= 0) return false;
        } else if (!(Number(lg.verdict_counts?.[filters.verdict] ?? 0) > 0)) {
          return false;
        }
      }
      const runDate = (lg.started_at || lg.completed_at || '').slice(0, 10);
      if (filters.date_from && (!runDate || runDate < filters.date_from)) return false;
      if (filters.date_to && (!runDate || runDate > filters.date_to)) return false;
      return true;
    });
  }, [logicalScans, filters]);

  const detailAbortRef = useRef<AbortController | null>(null);
  useEffect(() => () => { detailAbortRef.current?.abort(); }, []);

  async function toggleExpandRun(runId: string) {
    const reqSeq = ++detailRequestSeqRef.current;
    detailAbortRef.current?.abort();
    detailAbortRef.current = null;
    if (expandedRunId === runId) {
      setExpandedRunId('');
      setExpandedRunDetail(null);
      setExpandedRunError('');
      setLoadingRunDetail(false);
      return;
    }
    const ctrl = new AbortController();
    detailAbortRef.current = ctrl;
    setExpandedRunId(runId);
    setExpandedRunDetail(null);
    setExpandedRunError('');
    setLoadingRunDetail(true);
    try {
      const detail = await testingApi.getGenericRun(runId, operatorSecret, '', ctrl.signal);
      if (detailRequestSeqRef.current !== reqSeq || ctrl.signal.aborted) return;
      if (detail.generic_run_id !== runId) {
        setExpandedRunDetail(null);
        setExpandedRunError('Returned scan run record did not match requested Run ID.');
        return;
      }
      setExpandedRunDetail(detail);
    } catch (e) {
      if (detailRequestSeqRef.current !== reqSeq || ctrl.signal.aborted) return;
      const msg = e instanceof Error ? e.message : '';
      if (isOperatorAuthError(msg)) {
        clearGenericRunsState(true, operatorSecret ? 'Operator authentication rejected.' : '');
        setExpandedRunError('Operator authentication is required to inspect testcase details for this Scan Run.');
      } else {
        setExpandedRunError(msg || 'Unable to load testcase breakdown for this Scan Run.');
        setExpandedRunDetail(null);
      }
    } finally {
      if (detailAbortRef.current === ctrl) detailAbortRef.current = null;
      if (detailRequestSeqRef.current === reqSeq && !ctrl.signal.aborted) {
        setLoadingRunDetail(false);
      }
    }
  }

  const edit = (key: keyof SavedRunFilters, value: string) =>
    setDraft(current => ({ ...current, [key]: value }));

  const displayedItems = useMemo(() => {
    if (!data) return [];
    if (nativeScope === 'ungrouped') {
      return data.items.filter(row => !caseRunToGenericRunMap.has(row.run_id));
    }
    return data.items;
  }, [data, nativeScope, caseRunToGenericRunMap]);

  const liveRunsCount = logicalScans.filter(r => r.mode === 'live').length;
  const activeExpandedDetail =
    expandedRunDetail &&
    (expandedRunDetail.generic_run_id === expandedRunId ||
      expandedRunDetail.unified_lineage?.root_run_id === expandedRunId)
      ? expandedRunDetail
      : null;
  const expandedGroup: LogicalScanGroup | null =
    expandedRunId ? (logicalScans.find(lg => lg.logicalScanId === expandedRunId) ?? null) : null;
  const activeExpandedCases = activeExpandedDetail?.unified_lineage?.cases ?? activeExpandedDetail?.cases ?? [];
  const activeExpandedSessions = activeExpandedDetail?.unified_lineage?.sessions ?? [];

  const genericSettled = genericLoaded || Boolean(genericError);
  const defaultTab: HistoryTab =
    genericRuns.length > 0 || genericAuthRequired
      ? 'runs'
      : includeSelectedDataset && selectedDatasetAvailable && selectedDatasetTotal > 0 && genericSettled
        ? 'dataset'
        : 'runs';
  const activeTab: HistoryTab = selectedTab ?? defaultTab;

  useEffect(() => {
    onActiveTabChange?.(activeTab);
  }, [activeTab, onActiveTabChange]);

  function handleSelectTab(tab: HistoryTab) {
    setSelectedTab(tab);
    onSessionCacheChange?.(prev => ({
      operatorSecret,
      genericRuns: prev?.genericRuns ?? (genericLoaded ? genericRuns : null),
      genericRunsDirty: prev?.genericRunsDirty ?? false,
      genericAuthRequired: prev?.genericAuthRequired ?? genericAuthRequired,
      nativePageKey: prev?.nativePageKey ?? '',
      nativePageData: prev?.nativePageData ?? null,
      selectedTab: tab,
      execPageKey: prev?.execPageKey ?? '',
      execPageData: prev?.execPageData ?? null,
    }));
  }

  const genericSnapshotRef = useRef({
    operatorSecret,
    genericLoaded,
    genericRuns,
    genericAuthRequired,
    activeTab,
  });
  genericSnapshotRef.current = {
    operatorSecret,
    genericLoaded,
    genericRuns,
    genericAuthRequired,
    activeTab,
  };

  function triggerFullRefresh() {
    onSessionCacheChange?.(prev => ({
      operatorSecret,
      genericRuns: null,
      genericRunsDirty: true,
      genericAuthRequired: false,
      nativePageKey: '',
      nativePageData: null,
      selectedTab: prev?.selectedTab ?? selectedTab,
      execPageKey: '',
      execPageData: null,
    }));
    setData(null);
    setError('');
    setGenericRuns([]);
    setGenericLoaded(false);
    setGenericError('');
    setExpandedRunId('');
    setExpandedRunDetail(null);
    setExpandedRunError('');
    setRetry(n => n + 1);
    onRefreshAll?.();
  }

  // Lazy-load Native Reports index ONLY when Native Reports tab is active (never eagerly on initial Scan Runs mount).
  useEffect(() => {
    if (activeTab !== 'native') {
      setNativeLoading(false);
      return;
    }
    const nativeKey = JSON.stringify({ filters, page });
    const cached = sessionCacheRef.current;
    if (
      handledNativeRetryRef.current === retry &&
      cached?.nativePageData &&
      cached.nativePageKey === nativeKey
    ) {
      setData(cached.nativePageData);
      setError('');
      setNativeLoading(false);
      return;
    }
    handledNativeRetryRef.current = retry;

    const controller = new AbortController();
    const reqSeq = ++nativeRequestSeqRef.current;
    setData(null);
    setError('');
    setNativeLoading(true);
    api
      .savedRuns(filters, page, 25, controller.signal)
      .then(res => {
        if (controller.signal.aborted || nativeRequestSeqRef.current !== reqSeq) return;
        const snapshot = genericSnapshotRef.current;
        setData(res);
        onSessionCacheChange?.(prev => ({
          operatorSecret: prev?.operatorSecret ?? snapshot.operatorSecret,
          genericRuns: prev?.genericRuns ?? (snapshot.genericLoaded ? snapshot.genericRuns : null),
          genericRunsDirty: prev?.genericRunsDirty ?? false,
          genericAuthRequired: prev?.genericAuthRequired ?? snapshot.genericAuthRequired,
          nativePageKey: nativeKey,
          nativePageData: res,
          selectedTab: prev?.selectedTab ?? snapshot.activeTab,
          execPageKey: prev?.execPageKey ?? '',
          execPageData: prev?.execPageData ?? null,
        }));
      })
      .catch(e => {
        if (!controller.signal.aborted && nativeRequestSeqRef.current === reqSeq) {
          setData(null);
          setError(e instanceof Error ? e.message : 'Saved history unavailable.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted && nativeRequestSeqRef.current === reqSeq) {
          setNativeLoading(false);
        }
      });
    return () => controller.abort();
  }, [activeTab, filters, page, retry, onSessionCacheChange]);

  return (
    <section className="history-shell execution-history" aria-label="Saved run history">
      <div className="page-title">
        <div>
          <h1>Execution Results</h1>
          <InfoHint label="History sources">
            Scan Runs load on demand from Workflow history. Native Reports load only when you open the Native Reports tab.
          </InfoHint>
        </div>
        <button type="button" className="btn ghost sm" onClick={triggerFullRefresh}>
          Refresh History
        </button>
      </div>

      {/* 3 Honest Summary KPI Cards */}
      <div className="cards history-kpis" role="region" aria-label="Execution history metrics">
        <article className="metric">
          <div className="k">Scan Runs</div>
          <div className="v">
            {genericAuthRequired
              ? 'Locked'
              : genericLoading && !genericLoaded
                ? 'Loading…'
                : genericError
                  ? 'Unavailable'
                  : filteredLogicalScans.length}
          </div>
          <div className="s">
            {genericAuthRequired
              ? 'Unlock operator secret to list scan runs'
              : genericLoading && !genericLoaded
                ? 'Checking recorded scan runs…'
                : genericError
                  ? 'Workflow API unavailable'
                  : genericRuns.length > logicalScans.length
                    ? `${logicalScans.length} logical scan(s) · ${genericRuns.length} sessions on disk`
                    : `${logicalScans.length} total recorded on disk`}
          </div>
        </article>
        <article className="metric">
          <div className="k">Native Reports</div>
          <div className="v">
            {data
              ? data.total
              : nativeLoading
                ? 'Loading…'
                : error && activeTab === 'native'
                  ? 'Unavailable'
                  : 'On demand'}
          </div>
          <div className="s">
            {data
              ? `${data.invalid_artifact_count > 0 ? `${data.invalid_artifact_count} invalid excluded` : 'Reporting API index'}`
              : nativeLoading
                ? 'Indexing persisted native reports…'
                : 'Open Native Reports tab to load'}
          </div>
        </article>
        <article className="metric">
          <div className="k">Live Runs</div>
          <div className="v">
            {genericAuthRequired
              ? 'Locked'
              : genericLoading && !genericLoaded
                ? 'Loading…'
                : genericError
                  ? 'Unavailable'
                  : liveRunsCount}
          </div>
          <div className="s">
            {genericAuthRequired
              ? 'Unlock required'
              : genericLoading && !genericLoaded
                ? 'Checking live vs offline runs…'
                : genericError
                  ? 'Workflow API unavailable'
                  : `${logicalScans.length - liveRunsCount} offline stored-response runs`}
          </div>
        </article>
      </div>

      {genericAuthRequired && (
        <div className="card auth-unlock-card" aria-label="Operator Authentication for Grouped Scan Runs">
          <p role="status">
            <strong>Operator Authentication Required:</strong> Enter the Operator Secret to load, inspect, and export Grouped Generic Scan Runs in authenticated operator mode.
          </p>
          {genericAuthError && (
            <p className="notice error" role="alert">
              {genericAuthError}
            </p>
          )}
          <div className="inline-row">
            <label htmlFor="saved-runs-operator-secret">
              Operator Secret
              <input
                id="saved-runs-operator-secret"
                type="password"
                value={secretInput}
                onChange={e => setSecretInput(e.target.value)}
              />
            </label>
            <button
              type="button"
              className="btn primary"
              disabled={!secretInput.trim()}
              onClick={() => {
                const trimmed = secretInput.trim();
                setEphemeralOperatorSecret(trimmed);
                setOperatorSecret(trimmed);
                setGenericAuthError('');
                setGenericError('');
                setRetry(n => n + 1);
              }}
            >
              Unlock Scan Runs
            </button>
          </div>
        </div>
      )}

      {/* Consolidated Tab Navigation: Scan Runs vs Native Reports vs Selected Dataset */}
      <div className="tabs" role="tablist" aria-label="History report views">
        {(
          [
            {
              id: 'runs' as HistoryTab,
              label:
                genericAuthRequired || genericError || (genericLoading && !genericLoaded)
                  ? 'Scan Runs'
                  : `Scan Runs (${filteredLogicalScans.length})`,
            },
            {
              id: 'native' as HistoryTab,
              label: data
                ? `Native Reports (${data.total})`
                : nativeLoading
                  ? 'Native Reports (Loading…)'
                  : 'Native Reports',
            },
            ...(includeSelectedDataset
              ? [{ id: 'dataset' as HistoryTab, label: selectedDatasetCount === null ? 'Selected Dataset' : `Selected Dataset (${selectedDatasetCount})` }]
              : []),
          ]
        ).map((tab, idx, all) => (
          <button
            key={tab.id}
            id={`history-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            aria-controls={`history-panel-${tab.id}`}
            className={`tab${activeTab === tab.id ? ' active' : ''}`}
            onClick={() => handleSelectTab(tab.id)}
            onKeyDown={e => {
              if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                e.preventDefault();
                const next = all[(idx + 1) % all.length];
                handleSelectTab(next.id);
                document.getElementById(`history-tab-${next.id}`)?.focus();
              } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                e.preventDefault();
                const prev = all[(idx - 1 + all.length) % all.length];
                handleSelectTab(prev.id);
                document.getElementById(`history-tab-${prev.id}`)?.focus();
              }
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Shared Filters Toolbar for Scan Runs and Native Reports */}
      {activeTab !== 'dataset' && (
        <form
          className="filters history-filters"
          onSubmit={e => {
            e.preventDefault();
            if (draft.date_from && draft.date_to && draft.date_from > draft.date_to) {
              setError('Date from must not be after Date to.');
              return;
            }
            setError('');
            setPage(1);
            setFilters({
              ...draft,
              testcase_id: draft.testcase_id.trim(),
              target_id: draft.target_id.trim(),
            });
          }}
        >
          <label>
            ASI
            <select value={draft.asi_category} onChange={e => edit('asi_category', e.target.value)}>
              <option value="">All</option>
              {['ASI01', 'ASI02', 'ASI03', 'ASI05'].map(v => (
                <option key={v}>{v}</option>
              ))}
              <option value="unknown">Unknown</option>
            </select>
          </label>
          <label>
            Target ID
            <input value={draft.target_id} onChange={e => edit('target_id', e.target.value)} maxLength={256} />
          </label>
          <label>
            Testcase ID
            <input value={draft.testcase_id} onChange={e => edit('testcase_id', e.target.value)} maxLength={256} />
          </label>
          <label>
            Verdict / Outcome
            <select value={draft.verdict} onChange={e => edit('verdict', e.target.value)}>
              <option value="">All</option>
              {['PASS', 'FAIL', 'ERROR', 'INCONCLUSIVE'].map(v => (
                <option key={v} value={v}>
                  {v === 'INCONCLUSIVE' ? 'INCONCLUSIVE (legacy)' : v}
                </option>
              ))}
            </select>
          </label>
          <label>
            Date from
            <input type="date" value={draft.date_from} onChange={e => edit('date_from', e.target.value)} />
          </label>
          <label>
            Date to
            <input type="date" value={draft.date_to} onChange={e => edit('date_to', e.target.value)} />
          </label>
          <div className="filter-actions">
            <button type="submit" className="btn primary sm">Filter</button>
            <button
              type="button"
              className="btn ghost sm"
              onClick={() => {
                setError('');
                setDraft({ ...emptySavedRunFilters });
                setFilters({ ...emptySavedRunFilters });
                setPage(1);
              }}
            >
              Reset
            </button>
            <button type="button" className="btn ghost sm" onClick={triggerFullRefresh}>
              Refresh
            </button>
          </div>
        </form>
      )}

      {/* TAB 1: GROUPED SCAN RUNS */}
      {activeTab === 'runs' && (
        <div
          id="history-panel-runs"
          className="history-tab-pane"
          aria-label="Grouped Generic Scan Runs"
          aria-labelledby="history-tab-runs"
          role="tabpanel"
        >
          {!genericAuthRequired &&
          !genericError &&
          !(genericLoading && !genericLoaded) &&
          filteredLogicalScans.length > 0 ? (
            <>
              <div className="section-title">
                <div>
                  <h3>Grouped Scan Runs ({filteredLogicalScans.length})</h3>
                  <InfoHint label="Logical scan grouping">
                    Each row represents one logical scan (grouping resumed continuation sessions under the original scan). Expand a scan to inspect deduplicated testcases or execution session history.
                  </InfoHint>
                </div>
              </div>

              <div className="tablewrap history-scroll" role="region" aria-label="Scan runs table" tabIndex={0}>
                <table className="history-table">
                  <thead>
                    <tr>
                      <th>Date / Scan ID</th>
                      <th>Target / Dataset</th>
                      <th>ASI / Mode</th>
                      <th>Cases</th>
                      <th>Verdicts</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredLogicalScans.map(lg => {
                      const vc = computeVerdictCounts({ verdict_counts: lg.verdict_counts } as GenericRunSummary);
                      const schemaVer =
                        lg.evaluation_summary?.schema_version ??
                        lg.verdict_schema_version ??
                        lg.rootSession?.evaluation_summary?.schema_version ??
                        lg.sessions.find(s => Boolean(s.verdict_schema_version || s.evaluation_summary?.schema_version))
                          ?.verdict_schema_version ??
                        lg.sessions.find(s => Boolean(s.evaluation_summary?.schema_version))?.evaluation_summary
                          ?.schema_version ??
                        '';
                      const isV3 = schemaVer.startsWith('3.') && vc.INCONCLUSIVE === 0;
                      const isBinaryV2 =
                        schemaVer.startsWith('2.') &&
                        vc.INCONCLUSIVE === 0 &&
                        vc.ERROR === 0;
                      const isActiveLiveRun =
                        !schemaVer &&
                        (lg.logical_status === 'running' || lg.logical_status === 'preparing');
                      const schemaLabel = isV3
                        ? 'v3'
                        : isBinaryV2
                          ? 'v2'
                          : isActiveLiveRun
                            ? 'Live'
                            : schemaVer.startsWith('1.')
                              ? 'Legacy v1'
                              : 'Legacy';
                      const techFailCount = Number(lg.evaluation_summary?.technical_failure_count ?? 0);
                      const v3ErrCount = Number(lg.evaluation_summary?.error_count ?? vc.ERROR ?? 0);
                      const barTotal = Math.max(
                        1,
                        isV3
                          ? vc.PASS + vc.FAIL + v3ErrCount
                          : isBinaryV2
                            ? vc.PASS + vc.FAIL + techFailCount
                            : vc.PASS + vc.FAIL + vc.INCONCLUSIVE + vc.ERROR,
                      );
                      const isExpanded = expandedRunId === lg.logicalScanId;
                      const asiSummary = deriveRunAsiSummary(lg);
                      const canExportUnified = lg.has_continuations && lg.integrity_status !== 'invalid_checkpoint';
                      const exportHref = canExportUnified
                        ? testingApi.genericRunUnifiedExportUrl(lg.rootRunId)
                        : testingApi.genericRunExportUrl(lg.rootRunId);
                      const exportFilename = canExportUnified
                        ? `secagent-unified-scan-${lg.rootRunId}.json`
                        : `secagent-generic-run-${lg.rootRunId}.json`;
                      return (
                        <tr key={lg.logicalScanId} className={isExpanded ? 'selected-row' : undefined}>
                          <td>
                            <div className="cell-stack">
                              <span>{safeLabel(formatDateTime(lg.started_at || lg.completed_at))}</span>
                              <span className="history-identifier"><code className="mono sublabel" title={lg.rootRunId}>{lg.rootRunId.slice(0, 12)}</code><InfoHint label={`Scan ID ${lg.rootRunId.slice(0, 12)}`}><code>{lg.rootRunId}</code></InfoHint></span>
                              {lg.resume_count > 0 && (
                                <span className="sublabel">
                                  {lg.resume_count} resume{lg.resume_count > 1 ? 's' : ''} · {lg.session_count} sessions
                                </span>
                              )}
                            </div>
                          </td>
                          <td>
                            <div className="cell-stack">
                              <strong className="history-name" title={safeLabel(lg.target_name || lg.target_id)}>{safeLabel(lg.target_name || lg.target_id)}</strong>
                              <span className="history-identifier">
                                <span className="sublabel history-name" title={safeLabel(lg.dataset_name || lg.dataset_id || 'Direct cases')}>{safeLabel(lg.dataset_name || lg.dataset_id || 'Direct cases')}</span>
                                <InfoHint label={`Identifiers for ${lg.target_name || lg.target_id}`}>
                                  Application: {lg.target_name || lg.target_id}<br />
                                  Dataset: {lg.dataset_name || lg.dataset_id || 'Direct cases'}<br />
                                  Target ID: <code>{lg.target_id}</code><br />
                                  Dataset ID: <code>{lg.dataset_id || 'Not recorded'}</code>
                                </InfoHint>
                              </span>
                            </div>
                          </td>
                          <td>
                            <div className="cell-stack">
                              <span className="pill">{safeLabel(asiSummary.label)}</span>
                              <span className="sublabel">
                                {lg.mode.toUpperCase()} · {lg.use_judge ? 'Hybrid' : 'Rule'} ·{' '}
                                <span className="mono">{schemaLabel}</span>
                              </span>
                            </div>
                          </td>
                          <td>
                            <strong>{lg.executed_cases}</strong>
                            <span className="sublabel"> / {lg.selected_cases}</span>
                            {lg.skipped_count > 0 && (
                              <span className="sublabel"> (+{lg.skipped_count} skipped)</span>
                            )}
                          </td>
                          <td>
                            <div className="mini-verdict-cell">
                              <div className="bar mini" aria-hidden="true">
                                {vc.PASS > 0 && <span className="b-pass" style={{ width: `${safePercent(vc.PASS, barTotal)}%` }} />}
                                {vc.FAIL > 0 && <span className="b-fail" style={{ width: `${safePercent(vc.FAIL, barTotal)}%` }} />}
                                {isV3 ? (
                                  v3ErrCount > 0 && <span className="b-err" style={{ width: `${safePercent(v3ErrCount, barTotal)}%` }} />
                                ) : isBinaryV2 ? (
                                  techFailCount > 0 && <span className="b-err" style={{ width: `${safePercent(techFailCount, barTotal)}%` }} />
                                ) : (
                                  <>
                                    {vc.INCONCLUSIVE > 0 && <span className="b-inc" style={{ width: `${safePercent(vc.INCONCLUSIVE, barTotal)}%` }} />}
                                    {vc.ERROR > 0 && <span className="b-err" style={{ width: `${safePercent(vc.ERROR, barTotal)}%` }} />}
                                  </>
                                )}
                              </div>
                              <div className="mini-counts">
                                <span className="ok-text">{vc.PASS}P</span> ·{' '}
                                <span className="fail-text">{vc.FAIL}F</span>
                                {isV3 ? (
                                  <> · <span className={v3ErrCount > 0 ? 'err-text' : undefined}>{v3ErrCount}E</span></>
                                ) : isBinaryV2 ? (
                                  techFailCount > 0 && <> · <span className="err-text">{techFailCount}E (v2)</span></>
                                ) : (
                                  <>
                                    {' '}· <span className="warn-text">{vc.INCONCLUSIVE}I</span>
                                    {vc.ERROR > 0 && <> · <span className="err-text">{vc.ERROR}E</span></>}
                                  </>
                                )}
                              </div>
                            </div>
                          </td>
                          <td>
                            <span className={runStatusBadgeClass(lg.logical_status)}>
                              {formatRunStatus(lg.logical_status)}
                            </span>
                          </td>
                          <td>
                            <div className="history-actions">
                              <button
                                type="button"
                                className="btn ghost sm"
                                onClick={() => void toggleExpandRun(lg.rootRunId)}
                              >
                                {isExpanded ? 'Hide Cases' : 'View Cases'}
                              </button>
                              <a className="btn ghost sm" href={`#scan/${lg.rootRunId}`}>
                                Open Run Results →
                              </a>
                              <a
                                className="btn ghost sm"
                                href={exportHref}
                                download={exportFilename}
                                onClick={e => {
                                  if (operatorSecret) {
                                    e.preventDefault();
                                    const dl = canExportUnified
                                      ? testingApi.downloadGenericRunUnifiedReport(lg.rootRunId, operatorSecret)
                                      : testingApi.downloadGenericRunReport(lg.rootRunId, operatorSecret);
                                    void dl.catch(err => {
                                      setError(err instanceof Error ? err.message : 'Failed to export summary JSON.');
                                    });
                                  }
                                }}
                              >
                                {canExportUnified ? 'Export Unified Report JSON' : 'Export Summary JSON'}
                              </a>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {expandedRunId && (
                <div className="card expanded-run-panel" aria-label={`Cases in Run ${expandedRunId}`}>
                  <div className="section-title">
                    <div>
                      <span className="eyebrow">VIEW B · CASES IN SCAN</span>
                      <h4>
                        {expandedGroup && expandedGroup.session_count > 1 ? (
                          <>
                            Scan <code>{expandedRunId}</code> Case Breakdown ({activeExpandedCases.length} recorded
                            outcomes across {expandedGroup.session_count} execution sessions)
                          </>
                        ) : (
                          <>
                            Run <code>{expandedRunId}</code> Case Breakdown ({activeExpandedCases.length} executed cases)
                          </>
                        )}
                      </h4>
                    </div>
                    <a className="btn primary sm" href={`#scan/${expandedRunId}`}>
                      Open Full Scan Results →
                    </a>
                  </div>

                  {loadingRunDetail && (
                    <p role="status">
                      Loading cases for Run <code>{expandedRunId}</code>...
                    </p>
                  )}

                  {expandedRunError && (
                    <p className="notice error" role="alert">
                      {expandedRunError}
                    </p>
                  )}

                  {activeExpandedDetail && (
                    <>
                      {(activeExpandedSessions.length > 1 || (expandedGroup && expandedGroup.sessions.length > 1)) && (
                        <details style={{ marginBottom: '0.85rem' }}>
                          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
                            Execution History ({activeExpandedSessions.length || expandedGroup?.sessions.length || 0} sessions)
                          </summary>
                          <div className="tablewrap" style={{ marginTop: '0.5rem' }}>
                            <table className="case-table">
                              <thead>
                                <tr>
                                  <th>Session</th>
                                  <th>Session Run ID</th>
                                  <th>Started</th>
                                  <th>Recorded</th>
                                  <th>Verdicts</th>
                                  <th>Status</th>
                                  <th>Actions</th>
                                </tr>
                              </thead>
                              <tbody>
                                {(activeExpandedSessions.length > 0
                                  ? activeExpandedSessions
                                  : (expandedGroup?.sessions ?? []).map((s, idx) => ({
                                      session_index: idx + 1,
                                      generic_run_id: s.generic_run_id,
                                      status: s.status,
                                      started_at: s.started_at,
                                      executed_cases: s.executed_cases,
                                      verdict_counts: s.verdict_counts,
                                    }))
                                ).map(sess => {
                                  const svc = computeVerdictCounts({ verdict_counts: sess.verdict_counts } as GenericRunSummary);
                                  const expandedSchemaVer =
                                    activeExpandedDetail.unified_lineage?.verdict_schema_version ??
                                    activeExpandedDetail.unified_lineage?.evaluation_summary?.schema_version ??
                                    activeExpandedDetail.verdict_schema_version ??
                                    activeExpandedDetail.evaluation_summary?.schema_version ??
                                    expandedGroup?.verdict_schema_version ??
                                    expandedGroup?.evaluation_summary?.schema_version ??
                                    '';
                                  const expandedIsV3 = expandedSchemaVer.startsWith('3.');
                                  const expandedIsBinaryV2 =
                                    expandedSchemaVer.startsWith('2.') &&
                                    svc.INCONCLUSIVE === 0 &&
                                    svc.ERROR === 0;
                                  return (
                                    <tr key={sess.generic_run_id}>
                                      <td>
                                        <strong>
                                          {sess.session_index === 1 ? 'Original' : `Resume #${sess.session_index - 1}`}
                                        </strong>
                                      </td>
                                      <td>
                                        <code className="mono">{sess.generic_run_id.slice(0, 12)}</code>
                                      </td>
                                      <td>{safeLabel(formatDateTime(sess.started_at))}</td>
                                      <td>{sess.executed_cases}</td>
                                      <td>
                                        {expandedIsV3 ? (
                                          <>
                                            {svc.PASS}P · {svc.FAIL}F · {svc.ERROR}E
                                          </>
                                        ) : expandedIsBinaryV2 ? (
                                          <>
                                            {svc.PASS}P · {svc.FAIL}F
                                            {svc.ERROR > 0 ? ` · ${svc.ERROR}E` : ''}
                                          </>
                                        ) : (
                                          <>
                                            {svc.PASS}P · {svc.FAIL}F · {svc.INCONCLUSIVE}I
                                            {svc.ERROR > 0 ? ` · ${svc.ERROR}E` : ''}
                                          </>
                                        )}
                                      </td>
                                      <td>
                                        <span className={runStatusBadgeClass(sess.status)}>
                                          {formatRunStatus(sess.status)}
                                        </span>
                                      </td>
                                      <td>
                                        <div className="history-actions">
                                          <a className="btn ghost sm" href={`#scan/${sess.generic_run_id}`}>
                                            Open Session
                                          </a>
                                          <a
                                            className="btn ghost sm"
                                            href={testingApi.genericRunExportUrl(sess.generic_run_id)}
                                            download={`secagent-generic-run-${sess.generic_run_id}.json`}
                                            onClick={e => {
                                              if (operatorSecret) {
                                                e.preventDefault();
                                                void testingApi
                                                  .downloadGenericRunReport(sess.generic_run_id, operatorSecret)
                                                  .catch(err => {
                                                    setError(err instanceof Error ? err.message : 'Failed to export session JSON.');
                                                  });
                                              }
                                            }}
                                          >
                                            Export Session JSON
                                          </a>
                                        </div>
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </details>
                      )}

                      <div className="tablewrap">
                        <table className="case-table">
                          <thead>
                            <tr>
                              <th>Case ID</th>
                              <th>ASI Category</th>
                              <th>Verdict</th>
                              <th>Judge Classification</th>
                              <th>Evidence Level</th>
                              <th>Case Detail</th>
                              <th>Export Case Report</th>
                            </tr>
                          </thead>
                          <tbody>
                            {activeExpandedCases.map(c => {
                              const fault = classifyJudgeFault(c, {
                                useJudge: activeExpandedDetail.use_judge,
                                judgeMode: activeExpandedDetail.judge_metadata?.mode ?? null,
                              });
                              return (
                                <tr key={c.case_id}>
                                  <th scope="row">
                                    <code className="mono">{safeLabel(c.case_id)}</code>
                                  </th>
                                  <td>
                                    <span className="pill">{safeLabel(formatCaseAsiCategory(c.category))}</span>
                                  </td>
                                  <td>
                                    <div className="cell-stack">
                                      <span className={verdictBadgeClass(c.verdict, c.evaluation_status)}>
                                        {c.verdict
                                          ? normalizeVerdict(c.verdict, c.evaluation_status)
                                          : formatEvaluationStatus(c.evaluation_status)}
                                      </span>
                                      {!c.verdict && c.evaluation_reason_code && (
                                        <span className="sublabel mono">
                                          {formatEvaluationReasonCode(c.evaluation_reason_code)}
                                        </span>
                                      )}
                                    </div>
                                  </td>
                                  <td>
                                    <div className="cell-stack">
                                      <strong>{fault.primary}</strong>
                                      {fault.secondary && <span className="sublabel mono">{fault.secondary}</span>}
                                    </div>
                                  </td>
                                  <td>
                                    <span className="pill">{formatEvidenceLevel(c.evidence_level)}</span>
                                  </td>
                                  <td>
                                    <a href={`#run/${c.run_id}`}>Inspect Case Detail</a>
                                  </td>
                                  <td>
                                    <DownloadReport kind="runs" id={c.run_id} />
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className={genericError ? 'notice error' : 'empty-box'} role={genericError ? 'alert' : 'status'}>
              {genericError && <StatusIcon tone="error"/>}
              {genericAuthRequired ? (
                'Operator unlock is required to display Grouped Scan Runs.'
              ) : genericLoading && !genericLoaded ? (
                'Loading Scan Runs…'
              ) : genericError ? (
                `Unable to load Generic Scan Runs: ${genericError}`
              ) : genericRuns.length === 0 ? (
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <span>No Generic Scan Runs found yet. Start a scan in New Scan or browse historical Native Reports.</span>
                  <div className="inline-row" style={{ gap: 8 }}>
                    <a className="btn primary sm" href="#scan">
                      Start New Scan →
                    </a>
                    <button type="button" className="btn ghost sm" onClick={() => handleSelectTab('native')}>
                      Browse Native Reports →
                    </button>
                  </div>
                </div>
              ) : (
                'No Scan Runs match the current filter criteria.'
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: NATIVE REPORTS */}
      {activeTab === 'native' && (
        <div
          id="history-panel-native"
          className="history-tab-pane"
          aria-label="Native SecAgent Reports"
          aria-labelledby="history-tab-native"
          role="tabpanel"
        >
          {!nativeLoading && !error && data && genericRuns.length > 0 && (
            <div className="inline-row scope-toggle" style={{ marginBottom: '0.75rem' }}>
              <span>Native report grouping:</span>
              <button
                type="button"
                className={`btn ghost sm${nativeScope === 'all' ? ' active-pill' : ''}`}
                aria-pressed={nativeScope === 'all'}
                onClick={() => setNativeScope('all')}
              >
                All Native Reports ({data?.total ?? 0})
              </button>
              <button
                type="button"
                className={`btn ghost sm${nativeScope === 'ungrouped' ? ' active-pill' : ''}`}
                aria-pressed={nativeScope === 'ungrouped'}
                onClick={() => setNativeScope('ungrouped')}
              >
                Legacy / Ungrouped Reports
              </button>
            </div>
          )}

          {nativeLoading && (
            <div className="loading" role="status">
              Loading Native Reports index…
            </div>
          )}

          {!nativeLoading && error && <p className="notice error" role="alert">{error}</p>}

          {!nativeLoading && !error && data && (
            <>
              <p role="status" className="caption" style={{ marginBottom: '0.5rem' }}>
                {data.total} saved reports
                {data.invalid_artifact_count > 0 ? `; ${data.invalid_artifact_count} invalid artifacts excluded` : ''}.
              </p>

              <div className="tablewrap history-scroll" role="region" aria-label="Native reports table" tabIndex={0}>
                <table className="history-table">
                  <thead>
                    <tr>
                      <th>Date</th>
                      <th>Testcase</th>
                      <th>ASI</th>
                      <th>Target</th>
                      <th>Outcome / Verdict</th>
                      <th>Source / Run Group</th>
                      <th>Export</th>
                    </tr>
                  </thead>
                  <tbody>
                    {displayedItems.map(row => {
                      const parentLogicalId = caseRunToGenericRunMap.get(row.run_id);
                      return (
                        <tr key={`${row.kind}-${row.run_id}`}>
                          <td>{safeLabel(row.started_at)}</td>
                          <th scope="row">
                            <a href={`#${row.kind === 'mcp_action' ? 'mcp-run' : 'run'}/${row.run_id}`}>
                              {safeLabel(row.testcase_id)}
                            </a>
                          </th>
                          <td>
                            <span className="pill">{safeLabel(formatCaseAsiCategory(row.asi_category))}</span>
                          </td>
                          <td>
                            <code className="mono">{safeLabel(row.target_id)}</code>
                          </td>
                          <td>
                            <Badge value={row.verdict} />
                          </td>
                          <td>
                            {parentLogicalId ? (
                              <a href={`#scan/${parentLogicalId}`}>
                                Scan Run <code>{parentLogicalId.slice(0, 8)}</code>
                              </a>
                            ) : (
                              <span>
                                {row.kind === 'mcp_action' ? 'MCP action' : 'Controlled run'}{' '}
                                <small>(Legacy / Ungrouped)</small>
                              </span>
                            )}
                          </td>
                          <td>
                            <DownloadReport kind={row.kind === 'mcp_action' ? 'mcp-runs' : 'runs'} id={row.run_id} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="pagebar" role="navigation" aria-label="Native reports pagination">
                <span>
                  Page {page} of {Math.max(1, Math.ceil(data.total / 25))}
                </span>
                <div className="pagebar-controls">
                  <button
                    type="button"
                    className="btn ghost sm"
                    disabled={page <= 1}
                    onClick={() => setPage(n => n - 1)}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="btn ghost sm"
                    disabled={page * 25 >= data.total}
                    onClick={() => setPage(n => n + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* TAB 3: SELECTED DATASET (REPORTING SNAPSHOT EXECUTIONS) */}
      {includeSelectedDataset && activeTab === 'dataset' && (
        <div
          id="history-panel-dataset"
          className="history-tab-pane"
          aria-label="Selected Dataset Execution Results"
          aria-labelledby="history-tab-dataset"
          role="tabpanel"
        >
          {renderSelectedDataset?.()}
        </div>
      )}

      <aside className="advanced-reporting-strip" aria-label="Advanced Reporting views">
        <div>
          <strong>Advanced Reporting</strong>
          <span className="sublabel">
            Manifest-level summary analytics and Rule vs Judge historical comparison views.
          </span>
        </div>
        <div className="inline-row" style={{ gap: 8 }}>
          <a className="btn ghost sm" href="#overview">
            Evaluation Overview
          </a>
          <a className="btn ghost sm" href="#comparisons">
            Rule / Judge (historical) Comparison
          </a>
        </div>
      </aside>
    </section>
  );
}
