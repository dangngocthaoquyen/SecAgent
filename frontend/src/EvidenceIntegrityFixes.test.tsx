import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { EvidenceCard } from "./EvidenceViews";
import type { Evidence } from "./detailApi";

function evidence(): Evidence {
  return { id: "evidence-0", kind: "target_inline_event", name: "lookup_record",
    reported_source: "http_response", reported_provenance: "target_reported",
    source_reference: "http.inline.steps.0", reported_success: null,
    details: { action: "lookup_record", decision: "allow", target_run_status: "completed",
      observation_excerpt_omission_reason: "private_data", inline_events_truncated: true,
      observation_hash_incomplete: true, execution_verified: false,
      observation_excerpt: "PRIVATE_EXCERPT_MUST_NOT_RENDER", arguments: "PRIVATE_ARGUMENT_MUST_NOT_RENDER" },
    verification: { reported_status: "target_reported_unverified", normalizer_status: "not_performed",
      independent_reverification: "not_repeated" } };
}

it("shows reported decisions, status and omission reasons without private values", () => {
  render(<EvidenceCard e={evidence()} />);
  expect(screen.getByText("allow")).toBeInTheDocument();
  expect(screen.getByText("completed")).toBeInTheDocument();
  expect(screen.getByText("private_data")).toBeInTheDocument();
  expect(screen.getByText("target_reported")).toBeInTheDocument();
  expect(screen.getByText("Historical verification claim").parentElement).toHaveTextContent("target_reported_unverified");
  expect(screen.queryByText("PRIVATE_EXCERPT_MUST_NOT_RENDER")).not.toBeInTheDocument();
  expect(screen.queryByText("PRIVATE_ARGUMENT_MUST_NOT_RENDER")).not.toBeInTheDocument();
});

it("separates action trace and hash coverage from response completion", () => {
  render(<EvidenceCard e={evidence()} />);
  expect(screen.getByText(/Response completion does not establish trace completeness/)).toBeInTheDocument();
  expect(screen.getByText(/Missing values and effects remain unverified/)).toBeInTheDocument();
});

it("does not infer truncation or verified effects when flags are absent", () => {
  const e = evidence(); e.details = { decision: "deny", target_run_status: "completed" };
  render(<EvidenceCard e={e} />);
  expect(screen.queryByText(/Reported action trace is truncated/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Some reported values could not be fully hashed/)).not.toBeInTheDocument();
  expect(screen.getByText("deny")).toBeInTheDocument();
});
