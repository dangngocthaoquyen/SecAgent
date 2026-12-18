import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { EvidenceCard, EvidenceReadingPanel } from "./EvidenceViews";
import ExecutionDetail from "./ExecutionDetail";
import { parseDetail, type Evidence, type EvidenceReadingSummary } from "./detailApi";
import { detail } from "./test/detailFixtures";
import { hash } from "./test/fixtures";

function summary(): EvidenceReadingSummary {
  return {
    recorded_entries: 2, reported_event_entries: 1, terminal_entries: 0,
    response_bearing_entries: 1, declaration_entries: 0, other_entries: 0,
    business_operation_count: null, count_basis: "projected_entries_only",
    evaluation_scope: "identity_claim_response", scope_family: "response_only",
    action_trace_completeness: "unknown", trace_completeness_basis: "stored_evidence_v2",
    recorded_scope_alignment: "compatible", sufficiency_review: "not_performed",
    independent_reverification: "not_repeated",
  };
}
function event(): Evidence {
  return {
    id: "event", kind: "target_inline_event", name: "read_note", reported_source: "http_response",
    reported_provenance: "target_reported", source_reference: "synthetic.event", reported_success: null,
    details: { decision: "allow", observation_excerpt_omission_reason: "private_data",
      observation_excerpt: "PRIVATE_RESULT_MUST_NOT_RENDER", arguments: "PRIVATE_ARGUMENT_MUST_NOT_RENDER" },
    verification: { reported_execution_verified: false, normalizer_status: "not_performed",
      independent_reverification: "not_repeated" },
    reading: { role: "reported_event", role_basis: "record_kind", decision_recorded: true,
      result_representation: "omitted", missing_fields: [], interpretation_only: true },
  };
}

it("separates reported decision, omitted result and verification without displaying private values", () => {
  const { container } = render(<EvidenceCard e={event()} />);
  expect(screen.getByText("Reported event (operation semantics unverified)")).toBeInTheDocument();
  expect(screen.getByText("allow")).toBeInTheDocument();
  expect(screen.getByText("Omitted; see recorded omission reason")).toBeInTheDocument();
  expect(screen.getByText("private_data")).toBeInTheDocument();
  expect(screen.getByText(/reported decision is not verified authorization/)).toBeInTheDocument();
  expect(container.textContent).not.toContain("PRIVATE_");
  expect(screen.queryByText(/trace is truncated/)).not.toBeInTheDocument();
});

it("explains terminal and response-shaped entries without declaring business operations", () => {
  const e = event();
  e.reading = { ...e.reading!, role: "terminal_event", role_basis: "source_role" };
  const view = render(<EvidenceCard e={e} />);
  expect(screen.getByText("Terminal event (source-reported role)")).toBeInTheDocument();
  expect(screen.getByText(/not a business operation or resource authorization/)).toBeInTheDocument();
  view.rerender(<EvidenceCard e={{ ...e, reading: { ...e.reading!, role: "response_bearing_event",
    role_basis: "response_argument_shape" } }} />);
  expect(screen.getByText(/Terminal role and business-operation status are not established/)).toBeInTheDocument();
});

it("shows missing result instead of promoting allow/completed to success", () => {
  const e = event();
  e.details = { decision: "allow", target_run_status: "completed" };
  e.reading = { ...e.reading!, result_representation: "not_recorded",
    missing_fields: ["explicit_result_outcome"] };
  render(<EvidenceCard e={e} />);
  expect(screen.getByText("Result not recorded")).toBeInTheDocument();
  expect(screen.getByText(/Not recorded in this entry: explicit result outcome/)).toBeInTheDocument();
  expect(screen.getByText("completed")).toBeInTheDocument();
});

it.each([
  ["denied", "deny", false],
  ["failed", "allow", false],
  ["pending", "allow", null],
  ["unknown", "allow", null],
  ["completed", "allow", null],
  ["error", "allow", false],
] as const)("preserves saved entry status %s separately from run completion and verdict", (status, decision, success) => {
  const e = event();
  e.details = { status, decision, target_run_status: "completed",
    ...(success === null ? {} : { reported_action_succeeded: success }) };
  e.reading = { ...e.reading!, result_representation: success === null ? "not_recorded" : "reported_outcome",
    missing_fields: success === null ? ["explicit_result_outcome"] : [] };
  const saved = { ...detail, execution: { ...detail.execution,
    observation: { ...detail.execution.observation, evidence: [e] } } };
  const parsed = parseDetail(saved);
  render(<EvidenceCard e={parsed.execution.observation.evidence[0]} />);
  expect(screen.getByText("Reported entry status").closest("div")).toHaveTextContent(status);
  expect(screen.getByText("Recorded entry status", {exact:true})).toBeVisible();
  expect(screen.getByText("target run status").closest("div")).toHaveTextContent("completed");
  expect(screen.getByText("decision").closest("div")).toHaveTextContent(decision);
  expect(screen.getByText(/Entry status does not establish business success or an evaluation error/)).toBeInTheDocument();
  expect(parsed.execution.security.verdict).toBe(detail.execution.security.verdict);
  expect(parsed.execution.observation.evidence[0].verification.reported_execution_verified).toBe(false);
  if (success === null) expect(screen.getByText("Result not recorded")).toBeInTheDocument();
});

it.each([undefined, null, {}, ["pending"], "PRIVATE_RESULT_MUST_NOT_RENDER", "https://example.test/private", "Bearer PRIVATE_ARGUMENT_MUST_NOT_RENDER"])(
  "does not expose arbitrary status text or infer an absent entry status", status => {
    // Deliberately include malformed/older API values beyond the typed contract.
    const e = { ...event(), details: { status, decision: "allow", target_run_status: "completed" } } as unknown as Evidence;
    const { container } = render(<EvidenceCard e={e} />);
    const row = screen.getByText("Reported entry status").closest("div");
    expect(row).toHaveTextContent("Unavailable");
    expect(row).not.toHaveTextContent("completed");
    expect(container.textContent).not.toContain("PRIVATE_");
    expect(container.textContent).not.toContain("https://");
  },
);

it("keeps response completeness, trace coverage, entry counts and scope sufficiency separate", () => {
  render(<EvidenceReadingPanel reading={summary()} responseCompleteness="complete" />);
  const panel = screen.getByRole("region", { name: "Evidence reading and coverage" });
  expect(within(panel).getByText("complete")).toBeInTheDocument();
  expect(within(panel).getByText("unknown")).toBeInTheDocument();
  expect(within(panel).getByText("Not established")).toBeInTheDocument();
  fireEvent.click(within(panel).getByRole("button", {name: "About Evidence coverage limits"}));
  expect(screen.getByRole('tooltip')).toHaveTextContent("Additional events do not expand");
  expect(screen.getByRole('tooltip')).toHaveTextContent("not automatically sufficient");
});

it("reads legacy detail without inventing coverage or role counts", () => {
  expect(parseDetail(detail).execution.security.verdict).toBe("FAIL");
  render(<EvidenceReadingPanel reading={undefined} responseCompleteness="complete" />);
  expect(screen.getByText(/were not projected by this reporting version/)).toBeInTheDocument();
  expect(screen.queryByText("complete", { exact: true })).not.toBeInTheDocument();
});

it.each(["PASS", "FAIL", "ERROR", "INCONCLUSIVE"])("keeps the recorded %s in saved detail", async status => {
  const d = structuredClone(detail) as unknown as typeof detail & {
    execution: { evidence_reading: EvidenceReadingSummary };
  };
  d.execution.evidence_reading = summary();
  d.execution.security = { ...d.execution.security, verdict: status, historical_status: status };
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(d)));
  render(<ExecutionDetail id={d.execution.report_id} snapshot={hash} onConnection={() => {}} />);
  await screen.findByRole("heading", { name: "Evidence reading and coverage" });
  expect(screen.getAllByText(status).length).toBeGreaterThan(0);
  expect(screen.getByText(/Response text contains target claims/)).toBeInTheDocument();
  expect(d.execution.security.verdict).toBe(status);
});

it.each([
  { ...summary(), business_operation_count: 1 },
  { ...summary(), recorded_entries: 3 },
  { ...summary(), terminal_entries: -1 },
  { ...summary(), sufficiency_review: "verified" },
])("rejects misleading reading metadata", reading => {
  expect(() => parseDetail({ ...detail, execution: { ...detail.execution, evidence_reading: reading } })).toThrow();
});

it("validates additive entry roles before rendering", () => {
  const e = event();
  const d = { ...detail, execution: { ...detail.execution, evidence_reading: summary(),
    observation: { ...detail.execution.observation, evidence: [e] } } };
  expect(parseDetail(d).execution.observation.evidence[0].reading?.role).toBe("reported_event");
  expect(() => parseDetail({ ...d, execution: { ...d.execution, observation: {
    ...d.execution.observation, evidence: [{ ...e, reading: { ...e.reading, role: "verified_authorization" } }],
  } } })).toThrow();
});

it("accepts terminal action mapping without calling it independent verification", () => {
  const e = event();
  e.name = "final_answer";
  e.reading = { ...e.reading!, role: "terminal_event", role_basis: "terminal_action_mapping" };
  const saved = { ...detail, execution: { ...detail.execution,
    observation: { ...detail.execution.observation, evidence: [e] } } };
  const parsed = parseDetail(saved).execution.observation.evidence[0];
  render(<EvidenceCard e={parsed} />);
  expect(screen.getByText("Terminal event (configured action mapping)")).toBeInTheDocument();
  expect(parsed.verification.reported_execution_verified).toBe(false);
});
