import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Summary } from "./api";
import { Notice } from "./components";
import InfoHint from './InfoHint';
import Overview from "./Overview";
import Executions from "./Executions";
import type { SavedRunsSessionCache } from "./SavedRuns";
import ExecutionDetail from "./ExecutionDetail";
import McpRunDetail from './McpRunDetail';
import Comparisons from "./Comparisons";
import TargetConfiguration from './TargetConfiguration';
import DatasetLibrary from './DatasetLibrary';
import SecurityScanWizard from './SecurityScanWizard';
import type { NewScanDraftState } from './generatorApi';
function route() {
  const hash = location.hash.slice(1);
  return hash === 'scan' || hash.startsWith('scan/') || hash === 'targets' || hash === 'datasets' || hash === 'generator' || hash === "executions" ||
    hash === "overview" ||
    hash === "comparisons" ||
    hash.startsWith("execution/") || hash.startsWith("run/") || hash.startsWith("mcp-run/")
    ? hash
    : "scan";
}
export default function App() {
  const [view, setView] = useState(route());
  const [selectedTargetId,setSelectedTargetId]=useState('');
  const [newScanDraft, setNewScanDraft] = useState<NewScanDraftState | null>(null);
  const [reportPresentation, setReportPresentation] = useState<{runId: string; historical: boolean} | null>(null);
  const generatorAlias = view === 'generator';
  const scanView = view === 'scan' || view.startsWith('scan/') || generatorAlias;
  const scanWorkflowId = view.startsWith('scan/wf/') ? view.slice('scan/wf/'.length) : undefined;
  const scanRunId = view.startsWith('scan/') && !view.startsWith('scan/wf/') ? view.slice('scan/'.length) : undefined;
  // Use the wizard's resolved presentation context, never the URL alone.
  const historicalReportView = Boolean(scanRunId && reportPresentation?.runId === scanRunId && reportPresentation.historical);
  const targetsView = view === 'targets';
  const datasetsView = view === 'datasets';
  const [summary, setSummary] = useState<Summary | null>(null),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(true),
    [connected, setConnected] = useState(false),
    [revision, setRevision] = useState(0);
  const [historyCache, setHistoryCache] = useState<SavedRunsSessionCache | null>(null);
  const summaryRef = useRef<Summary | null>(null);
  summaryRef.current = summary;
  const loadedSummaryRevisionRef = useRef<number | null>(null);

  useEffect(() => {
    const listener = () => {
      if (location.hash !== "#main") setView(route());
    };
    window.addEventListener("hashchange", listener);
    return () => window.removeEventListener("hashchange", listener);
  }, []);
  useEffect(() => {
    if (scanView || targetsView || datasetsView) return;
    if (summaryRef.current !== null && loadedSummaryRevisionRef.current === revision) {
      setLoading(false);
      setConnected(true);
      setError("");
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setSummary(null);
    setError("");
    setConnected(false);
    Promise.all([
      api.health(controller.signal),
      api.overview(controller.signal),
    ])
      .then(([health, data]) => {
        if (controller.signal.aborted) return;
        if (
          health.dataset.snapshot_sha256 !== data.snapshot_sha256 ||
          health.dataset.execution_records !==
            data.counts.recorded_execution_reports ||
          health.dataset.archived_assessments !== data.archived_assessments
        )
          throw new Error(
            "Reporting snapshot is inconsistent. Retry after the reporting service has finished restarting.",
          );
        loadedSummaryRevisionRef.current = revision;
        setSummary(data);
        setConnected(true);
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(e.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [revision, scanView, targetsView, datasetsView]);
  const connection = useCallback((ok: boolean) => setConnected(ok), []);
  const markHistoryDirty = useCallback(() => {
    setHistoryCache(curr => (curr ? { ...curr, genericRunsDirty: true } : curr));
  }, []);
  function navigate(next: string) {
    location.hash = next;
    setView(next);
  }
  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className="sidebar">
        <a
          href="#scan"
          className="brand"
          onClick={() => navigate("scan")}
        >
          <span className="brand-mark" aria-hidden="true">
            S
          </span>
          <span>
          SecAgent<small>Research console</small>
          </span>
        </a>
        <div className="nav-label">Security testing</div>
        <nav aria-label="Security testing navigation">
          <a href="#targets" aria-current={targetsView?'page':undefined} onClick={()=>navigate('targets')}>
            <span className="nav-icon" aria-hidden="true">◎</span> Targets
          </a>
          <a href="#scan" aria-current={scanView&&!historicalReportView?'page':undefined} onClick={()=>navigate('scan')}>
            <span className="nav-icon" aria-hidden="true">▶</span> New Scan
          </a>
          <a href="#datasets" aria-current={datasetsView?'page':undefined} onClick={()=>navigate('datasets')}>
            <span className="nav-icon" aria-hidden="true">▤</span> Datasets
          </a>
        </nav>
        <div className="nav-label">Results</div>
        <nav aria-label="Main navigation">
          <a
            href="#executions"
            aria-current={
              historicalReportView || view === "executions" || view === "overview" || view === "comparisons" || view.startsWith("execution/") || view.startsWith("run/") || view.startsWith("mcp-run/")
                ? "page"
                : undefined
            }
            onClick={() => navigate("executions")}
          >
            <span className="nav-icon" aria-hidden="true">☷</span> Execution Results
          </a>
        </nav>
        <div className="sidebar-foot">
          <span className="dot" /> Local research workspace
          <small>
            Read-only reporting
            <br />
            OWASP Agentic Security · 2026
          </small>
        </div>
      </aside>
      <div className="workspace">
        <header>
          <div className="workspace-label">Security research workspace</div>
          <div className="header-actions">
            <span
              className={`connection ${connected && !scanView && !targetsView && !datasetsView ? "online" : ""}`}
              role="status"
            >
              <span className="dot" />
              {scanView||targetsView||datasetsView ? 'Target workflow service' : loading
                ? "Connecting to API"
                : connected
                  ? "Reporting API connected"
                  : "Reporting API unavailable"}
            </span>
            <span className="readonly">{scanView||targetsView||datasetsView?'Operator controlled':'Read-only'}</span>
          </div>
        </header>
        <main id="main" tabIndex={-1}>
          {scanView ? <SecurityScanWizard initialRunId={scanRunId} initialWorkflowId={scanWorkflowId} initialTargetId={selectedTargetId} initialSource={generatorAlias ? 'ai_generate' : undefined} draft={newScanDraft} onDraftChange={setNewScanDraft} onSelectTarget={setSelectedTargetId} onScanActivity={markHistoryDirty} onReportPresentationChange={setReportPresentation}/> : targetsView ? <TargetConfiguration initialTargetId={selectedTargetId} onSelectDataset={setSelectedTargetId}/> : datasetsView ? <DatasetLibrary initialTargetId={selectedTargetId}/> : <>
          <div className="dataset-line">
            <span>
              Selected reporting dataset{" "}
              {summary && <code title={summary.snapshot_sha256}>· {summary.snapshot_sha256.slice(0, 10)}</code>}
              {view === 'executions' && <InfoHint label="Reporting snapshot">Manifest reports are loaded when Reporting starts; click Reload API snapshot to refresh.</InfoHint>}
            </span>
            <button
              className="text-button"
              onClick={() => {
                setHistoryCache(null);
                setRevision((n) => n + 1);
              }}
              disabled={loading}
            >
              Reload API snapshot
            </button>
          </div>
          {view !== 'executions' && <p className="snapshot-help">
            Manifest reports are loaded when Reporting starts; click Reload API snapshot to refresh.
          </p>}
          {(view === "executions" || view.startsWith("execution/")) && (
            <div hidden={view !== "executions"}>
              <Executions
                summary={summary}
                snapshotLoading={loading}
                snapshotError={error}
                onRetrySnapshot={() => {
                  setHistoryCache(null);
                  setRevision((n) => n + 1);
                }}
                onConnection={connection}
                historyCache={historyCache}
                onHistoryCacheChange={setHistoryCache}
              />
            </div>
          )}
          {view !== "executions" && (
            loading ? (
              <div className="loading" role="status">
                <div className="skeleton" />
                Loading selected reporting dataset…
              </div>
            ) : error ? (
              <Notice error={error} retry={() => setRevision((n) => n + 1)} />
            ) : (
              summary && (
                <>
                  {view === "overview" && (
                    <Overview
                      summary={summary}
                      openResults={() => navigate("executions")}
                      startNewScan={() => navigate("scan")}
                      manageTargets={() => navigate("targets")}
                    />
                  )}
                  {(view.startsWith("execution/") || view.startsWith("run/")) && (
                    <ExecutionDetail
                      id={view.slice(view.startsWith("run/") ? "run/".length : "execution/".length)}
                      snapshot={summary.snapshot_sha256}
                      onConnection={connection}
                      run={view.startsWith("run/")}
                    />
                  )}
                  {view.startsWith('mcp-run/')&&<McpRunDetail id={view.slice('mcp-run/'.length)}/>}
                  {view === "comparisons" && (
                    <Comparisons
                      snapshot={summary.snapshot_sha256}
                      onConnection={connection}
                    />
                  )}
                </>
              )
            )
          )}
          </>}
        </main>
        <footer>
          SecAgent · Evaluation & Reporting{" "}
          <span>
            Historical records. Explicit evidence. Bounded operator authorization.
          </span>
        </footer>
      </div>
    </div>
  );
}
