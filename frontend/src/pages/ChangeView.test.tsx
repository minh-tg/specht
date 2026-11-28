import { formatClockTime, formatDateTime } from "@/lib/format";
import { createTestQueryClient, jsonResponse } from "@/test/utils";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, configure, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ChangeView } from "./ChangeView";

const FULL_SHA = "abcdef1234567890abcdef1234567890abcdef12";
const NEWER_SHA = "2222222222222222222222222222222222222222";

let projectStatus: number;
let permissions: Record<string, boolean> | undefined;
let reports: unknown[];
let reportsStatus: number;
let reportsPending: boolean;
let signalReports: unknown[];
let branchReports: unknown[];
let branchReportsStatus: number;
let branchReportsPending: boolean;
let changeGate: Record<string, unknown> | null;
let changeGateStatus: number;
let changeGateRequestId: string | null;
let projectGate: Record<string, unknown>;
let findings: Record<string, unknown>;
let findingFetches: string[];
let waivers: unknown[];
let waiverPosts: Array<Record<string, unknown>>;
let meId: string;
let withdrawCalls: string[];
let withdrawFailure: { status: number; code: string; } | null;
/** When set, finding requests wait here until a test releases them. */
let holdFindings: boolean;
let heldFindings: Array<() => void>;
let findingsInFlight: number;
/** Finding ids the server answers 429 for, this many more times, with this Retry-After if any. */
let rateLimited: Map<string, { left: number; retryAfter?: string; }>;
let maxFindingsInFlight: number;

function report(overrides: Record<string, unknown> = {}) {
  return {
    id: "r1",
    project_id: "p1",
    tool_name: "trivy",
    tool_version: null,
    scan_type: "filesystem",
    scan_target: null,
    status: "completed",
    total_findings: 2,
    branch: "main",
    commit_sha: FULL_SHA,
    created_at: "2025-01-01T00:00:00Z",
    completed_at: null,
    ...overrides,
  };
}

function finding(id: string, severity = "high") {
  return {
    id,
    project_id: "p1",
    finding_kind: "sca",
    fingerprint: id,
    current_title: `Finding ${id}`,
    current_severity: severity,
    current_score: null,
    state: "open",
    triage_status: "untriaged",
    analysis_state: "unanalyzed",
    gate_effect: "block",
    first_seen_at: "2025-01-01T00:00:00Z",
    last_seen_at: "2025-01-01T00:00:00Z",
    created_at: "2025-01-01T00:00:00Z",
    updated_at: "2025-01-01T00:00:00Z",
    location: { file: `src/${id}.ts`, start_line: 1 },
    remediation: { summary: `Fix ${id}` },
  };
}

/** A dependency finding whose suggestion is a real upgrade. */
function upgradeFinding(
  id: string,
  options: {
    packageName?: string;
    fixed?: string;
    ecosystem?: string;
    severity?: string;
    fallback?: boolean;
    installed?: string;
  } = {},
) {
  const { packageName = "lodash", fixed = "4.17.21", ecosystem = "npm", severity = "high" } =
    options;
  return {
    ...finding(id, severity),
    remediation: undefined,
    suggestion: {
      action: "upgrade",
      target: packageName,
      confidence: "high",
      fallback: options.fallback ?? false,
      package: packageName,
      ecosystem,
      installed_version: options.installed ?? "4.17.15",
      fixed_version: fixed,
    },
  };
}

function gate(overrides: Record<string, unknown>) {
  return {
    threshold_breached: true,
    blocking_count: 1,
    blocked_by: [],
    policy: { severity_floor: "high", severity_source: "default" },
    ...overrides,
  };
}

function pendingWaiver(findingId: string) {
  return {
    id: "w1",
    project_id: "p1",
    name: "Waiver request",
    description: "",
    enabled: true,
    status: "pending",
    scope_all: false,
    reason: "not reachable",
    decision_note: "",
    targets: [{ id: "t1", finding_id: findingId }],
    created_at: "",
    updated_at: "",
  };
}

beforeEach(() => {
  sessionStorage.clear();
  projectStatus = 200;
  permissions = { request_waiver: true };
  reports = [report()];
  reportsStatus = 200;
  reportsPending = false;
  signalReports = [];
  branchReports = [];
  branchReportsStatus = 200;
  branchReportsPending = false;
  changeGate = gate({ blocked_by: ["f1", "f2"] });
  changeGateStatus = 200;
  changeGateRequestId = null;
  projectGate = { threshold_breached: false, blocking_count: 0, blocked_by: [] };
  findings = { f1: finding("f1", "critical"), f2: finding("f2") };
  findingFetches = [];
  waivers = [];
  waiverPosts = [];
  meId = "u-ada";
  withdrawCalls = [];
  withdrawFailure = null;
  holdFindings = false;
  heldFindings = [];
  findingsInFlight = 0;
  maxFindingsInFlight = 0;
  rateLimited = new Map();

  globalThis.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/v1/projects/acme") {
      if (projectStatus >= 400) {
        return Promise.resolve(
          jsonResponse({ error: { code: "not_found", message: "project missing" } }, projectStatus),
        );
      }
      return Promise.resolve(
        jsonResponse({
          id: "p1",
          slug: "acme",
          name: "Acme API",
          description: null,
          created_at: "",
          updated_at: "",
          role: "member",
          permissions,
        }),
      );
    }
    if (url.startsWith("/api/v1/reports/")) {
      const id = decodeURIComponent(url.slice("/api/v1/reports/".length));
      const found = reports.find((r) => (r as { id: string; }).id === id);
      return Promise.resolve(
        found ? jsonResponse(found) : jsonResponse({ error: { code: "not_found" } }, 404),
      );
    }
    if (url.startsWith("/api/v1/projects/acme/reports?branch=")) {
      if (branchReportsPending) return new Promise<Response>(() => {});
      if (branchReportsStatus >= 400) {
        return Promise.resolve(
          jsonResponse(
            { error: { code: "boom", message: "branch reports failed" } },
            branchReportsStatus,
          ),
        );
      }
      return Promise.resolve(jsonResponse(branchReports));
    }
    if (
      url.startsWith("/api/v1/projects/acme/reports?") && !url.includes("commit=")
      && !url.endsWith("?limit=500")
    ) {
      return Promise.resolve(jsonResponse(signalReports));
    }
    if (
      url === "/api/v1/projects/acme/reports" || url === "/api/v1/projects/acme/reports?limit=500"
      || url.includes("/api/v1/projects/acme/reports?commit=")
    ) {
      if (reportsPending) return new Promise<Response>(() => {});
      if (reportsStatus >= 400) {
        return Promise.resolve(
          jsonResponse({ error: { code: "forbidden", message: "reports failed" } }, reportsStatus),
        );
      }
      return Promise.resolve(jsonResponse(reports));
    }
    if (url === "/api/v1/me") {
      return Promise.resolve(jsonResponse({ id: meId, email: "ada@example.com", role: "member" }));
    }
    const withdraw = /^\/api\/v1\/projects\/acme\/waivers\/([^/]+)\/withdraw$/.exec(url);
    if (withdraw && init?.method === "POST") {
      withdrawCalls.push(withdraw[1]);
      if (withdrawFailure) {
        const failure = jsonResponse(
          { error: { code: withdrawFailure.code, message: "refused" } },
          withdrawFailure.status,
        );
        failure.headers.set("X-Request-Id", "req-w1");
        return Promise.resolve(failure);
      }
      waivers = (waivers as Array<Record<string, unknown>>).map((w) =>
        w.id === withdraw[1] ? { ...w, status: "withdrawn" } : w
      );
      return Promise.resolve(jsonResponse({}));
    }
    if (url === "/api/v1/projects/acme/waivers/requests" && init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as { target_ids: string[]; };
      waiverPosts.push(body);
      const created = {
        ...pendingWaiver(body.target_ids[0]),
        targets: body.target_ids.map((id, index) => ({ id: `t${index}`, finding_id: id })),
      };
      waivers = [...(waivers as unknown[]), created];
      return Promise.resolve(jsonResponse(created, 201));
    }
    if (url.startsWith("/api/v1/projects/acme/waivers")) {
      return Promise.resolve(jsonResponse(waivers));
    }
    if (url.startsWith("/api/v1/projects/acme/gate?introduced_only=")) {
      if (changeGateStatus >= 400) {
        const failure = jsonResponse(
          { error: { code: "boom", message: "gate failed" } },
          changeGateStatus,
        );
        if (changeGateRequestId) failure.headers.set("X-Request-Id", changeGateRequestId);
        return Promise.resolve(failure);
      }
      return Promise.resolve(jsonResponse(changeGate ?? {}));
    }
    if (url.startsWith("/api/v1/projects/acme/gate")) {
      return Promise.resolve(jsonResponse(projectGate));
    }
    const match = /^\/api\/v1\/findings\/(.+)$/.exec(url);
    if (match) {
      const id = decodeURIComponent(match[1]);
      findingFetches.push(id);
      const respond = () => {
        const limit = rateLimited.get(id);
        if (limit && limit.left > 0) {
          limit.left -= 1;
          const refused = jsonResponse(
            { error: { code: "rate_limited", message: "rate limit exceeded, retry later" } },
            429,
          );
          if (limit.retryAfter) refused.headers.set("Retry-After", limit.retryAfter);
          return refused;
        }
        const data = findings[id];
        if (data === undefined) {
          return jsonResponse({ error: { code: "not_found", message: "finding missing" } }, 404);
        }
        return jsonResponse(data);
      };
      if (!holdFindings) return Promise.resolve(respond());
      findingsInFlight += 1;
      maxFindingsInFlight = Math.max(maxFindingsInFlight, findingsInFlight);
      return new Promise<Response>((resolve) => {
        heldFindings.push(() => {
          findingsInFlight -= 1;
          resolve(respond());
        });
      });
    }
    return Promise.resolve(jsonResponse({}));
  });
});

afterEach(() => {
  vi.useRealTimers();
});

function Where() {
  return <p data-testid="where">{useLocation().pathname}</p>;
}

function renderPage(entry = `/acme/changes/${FULL_SHA}`) {
  const qc = createTestQueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[entry]}>
        <Routes>
          <Route
            path="/:slug/changes/:commit"
            element={
              <>
                <ChangeView />
                <Where />
              </>
            }
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/**
 * The name of a ledger entry's summary button. It is the row's visible text: the number, the
 * severity, the title and the fix, so a speech user can say any of what they see.
 */
function entryName(title: string) {
  return new RegExp(`^\\d{2} \\S+ ${title}( |$)`);
}

function entryButton(title: string) {
  return screen.getByRole("button", { name: entryName(title) });
}

/** Waits until both findings have loaded into the ledger. */
async function loadedLedger() {
  await screen.findByRole("button", { name: entryName("Finding f1") });
  await screen.findByRole("button", { name: entryName("Finding f2") });
  return screen.getByRole("list", { name: "Blocking findings" });
}

/** The "· checked just now" part of a watching strip, which is split across elements. */
function checkedLine() {
  return screen.queryByText((_, node) =>
    node?.tagName === "SPAN" && /^· checked just now$/.test(node.textContent ?? "")
  );
}

/** The entry that is open, where the detail and its controls can be reached. */
function openEntry() {
  const entry = document.querySelector("li[data-open='true']");
  if (!entry) throw new Error("no ledger entry is open");
  return within(entry as HTMLElement);
}

describe("ChangeView", () => {
  it("explains the project-wide gate and preserves a tightened severity floor", async () => {
    changeGate = gate({ threshold_breached: false, blocked_by: [] });
    projectGate = gate({
      blocked_by: ["f1"],
      policy: { severity_floor: "medium", severity_source: "override" },
    });
    renderPage(`/acme/changes/${FULL_SHA}?report=r1&scope=project&severity=medium`);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this project.",
    );
    expect(globalThis.fetch).toHaveBeenCalledWith(
      "/api/v1/projects/acme/gate?severity=medium",
      expect.anything(),
    );
    expect(screen.queryByText("Nothing in it stops the merge. Only a scan can change that.")).not
      .toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Findings blocking this project" }))
      .toBeInTheDocument();
  });

  it("asks for the project gate of the report's branch, as the CI run judged it", async () => {
    reports = [report({ branch: "feat/login" })];
    projectGate = gate({ blocked_by: ["f1"] });
    renderPage(`/acme/changes/${FULL_SHA}?report=r1&scope=project`);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this project.",
    );
    expect(globalThis.fetch).toHaveBeenCalledWith(
      "/api/v1/projects/acme/gate?branch=feat%2Flogin",
      expect.anything(),
    );
  });

  it("says the project gate is as of now beside a report that is not the newest on its branch", async () => {
    projectGate = gate({ blocked_by: ["f1"] });
    signalReports = [
      report({ id: "r2", commit_sha: NEWER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    renderPage(`/acme/changes/${FULL_SHA}?report=r1&scope=project`);
    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        /^1 finding blocks this project as of now, \S.*\.$/,
      )
    );
    expect(
      screen.getByText(
        "A newer report exists on main, so this is the project gate now, not the state at abcdef1.",
      ),
    ).toBeInTheDocument();
  });

  it("keeps today's wording for the newest report on its branch", async () => {
    projectGate = gate({ blocked_by: ["f1"] });
    signalReports = [report()];
    renderPage(`/acme/changes/${FULL_SHA}?report=r1&scope=project`);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this project.",
    );
    await waitFor(() => expect(signalCalls()).toBe(1));
    // Let the answer that names the newest report settle before checking the wording.
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this project.",
    );
    expect(document.body).not.toHaveTextContent(/as of now|A newer report exists/);
  });

  it("says the existing debt is as of now beside an older report", async () => {
    changeGate = gate({ threshold_breached: false, blocked_by: [] });
    projectGate = gate({ blocked_by: ["f9"] });
    signalReports = [
      report({ id: "r2", commit_sha: NEWER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    const { container } = renderPage(`/acme/changes/${FULL_SHA}?report=r1`);
    await waitFor(() =>
      expect(container.querySelector("summary")).toHaveTextContent(
        /^1 existing finding is open in Acme API as of now, \S.*\. It is not counted for this change\.$/,
      )
    );
    // The change-scoped verdict is not the project gate, so its heading keeps its wording.
    expect(screen.getByRole("heading", { level: 1 })).not.toHaveTextContent(/as of now/);
  });

  it("judges the whole commit whichever scanner's link was followed", async () => {
    reports = [
      report({ id: "trivy", tool_name: "trivy", ci_run_url: "https://ci.example/run/1" }),
      report({
        id: "leaks",
        tool_name: "gitleaks",
        ci_run_url: "https://ci.example/run/2",
        created_at: "2025-01-01T00:05:00Z",
      }),
    ];
    changeGate = gate({ blocked_by: ["f1", "f2"], blocking_count: 2 });
    renderPage(`/acme/changes/${FULL_SHA}?report=trivy`);

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "2 findings block this change.",
    );
    expect(globalThis.fetch).toHaveBeenCalledWith(
      `/api/v1/projects/acme/gate?introduced_only=true&commit=${FULL_SHA}`,
      expect.anything(),
    );
    const gateCalls = vi.mocked(globalThis.fetch).mock.calls.map(([url]) => String(url));
    expect(gateCalls.some((url) => url.includes("report_id="))).toBe(false);
    expect(screen.getByText(/^Scanned by gitleaks and trivy,/)).toBeInTheDocument();
    // The header links to the run of the step the reader came from.
    expect(screen.getByRole("link", { name: "CI run" })).toHaveAttribute(
      "href",
      "https://ci.example/run/1",
    );
  });

  it("does not call a commit done while another scanner is still scanning it", async () => {
    reports = [
      report({ id: "trivy", tool_name: "trivy" }),
      report({
        id: "semgrep",
        tool_name: "semgrep",
        status: "processing",
        created_at: "2025-01-01T00:05:00Z",
      }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );
    expect(screen.getByText("Still scanning abcdef1: semgrep. More findings may block it."))
      .toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
  });

  it("waits for a scanner that reported on the previous commit but not on this one", async () => {
    branchReports = [
      report(),
      report({
        id: "p1",
        tool_name: "trivy",
        commit_sha: NEWER_SHA,
        created_at: "2024-12-31T00:00:00Z",
      }),
      report({
        id: "p2",
        tool_name: "semgrep",
        commit_sha: NEWER_SHA,
        created_at: "2024-12-31T00:01:00Z",
      }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(
      await screen.findByText(
        "No report for abcdef1 yet from semgrep, which scanned the previous commit. More findings may block it.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
  });

  it("does not call a passing commit complete before the branch's reports load", async () => {
    branchReportsPending = true;
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(await screen.findByText("Loading the verdict for abcdef1…")).toBeInTheDocument();
    await waitFor(() =>
      expect(globalThis.fetch).toHaveBeenCalledWith(
        `/api/v1/projects/acme/gate?introduced_only=true&commit=${FULL_SHA}`,
        expect.anything(),
      )
    );
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(screen.getByText("Loading the verdict for abcdef1…")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
    expect(screen.queryByText("PASSING")).not.toBeInTheDocument();
  });

  it("says it could not check for other scanners when the branch's reports fail to load", async () => {
    branchReportsStatus = 500;
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(
      await screen.findByText(
        "Specht could not check which scanners of the previous commit still have to report on abcdef1. More findings may block it.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
  });

  it("says a failed scanner's findings are not counted", async () => {
    reports = [
      report({ id: "trivy", tool_name: "trivy" }),
      report({ id: "leaks", tool_name: "gitleaks", status: "failed" }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(
      await screen.findByText(
        "The gitleaks scan of abcdef1 failed, so its findings are not counted. Re-run that job.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );
  });

  it("links to the newer commit when the page shows an older one", async () => {
    signalReports = [
      report({ id: "r2", commit_sha: NEWER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    renderPage();

    const link = await screen.findByRole("link", { name: "See change 2222222" });
    expect(link).toHaveAttribute("href", "/acme/changes/2222222?report=r2&scope=introduced");
    expect(screen.getByTestId("where")).toHaveTextContent(FULL_SHA);
  });

  it("queries the commit on the server instead of walking project history", async () => {
    renderPage();
    await screen.findByRole("heading", { level: 1 });
    expect(globalThis.fetch).toHaveBeenCalledWith(
      `/api/v1/projects/acme/reports?commit=${FULL_SHA}&commit_prefix=true&limit=100`,
      expect.anything(),
    );
  });

  it("shows nothing for the first 300 ms of loading, then a skeleton that names the commit", async () => {
    vi.useFakeTimers();
    reportsPending = true;
    const { container } = renderPage();

    expect(screen.queryByLabelText("Change verdict")).not.toBeInTheDocument();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(299);
    });
    expect(screen.queryByLabelText("Change verdict")).not.toBeInTheDocument();
    expect(screen.queryByText(/Loading the verdict/)).not.toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(container.querySelectorAll(".animate-pulse").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByLabelText("Change verdict")).toHaveAttribute("aria-busy", "true");
    expect(screen.getByRole("status")).toHaveTextContent("Loading the verdict for abcdef1…");
  });

  it("never shows the skeleton when the verdict arrives within 300 ms", async () => {
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.queryByText(/Loading the verdict/)).not.toBeInTheDocument();
  });

  it("renders the change header with branch, scan time and scanner", async () => {
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "2 findings block this change.",
    );
    expect(await screen.findByRole("link", { name: "Acme API" })).toHaveAttribute(
      "href",
      "/acme/findings",
    );
    expect(screen.getByTitle(formatDateTime("2025-01-01T00:00:00Z"))).toBeInTheDocument();
    expect(screen.getByText("abcdef1")).toBeInTheDocument();
    expect(screen.getByText("main")).toBeInTheDocument();
    expect(screen.getByText(/^Scanned by trivy,/)).toBeInTheDocument();
  });

  it("offers a neutral no-report page with the reports and upload links", async () => {
    reports = [];
    permissions = { request_waiver: true, upload_reports: true };
    renderPage();

    expect(await screen.findByText("No scan found for commit abcdef1")).toBeInTheDocument();
    expect(
      screen.getByText("The pipeline may still be running, or this commit was never scanned."),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Reports" })).toHaveAttribute("href", "/acme/reports");
    expect(await screen.findByRole("link", { name: "Upload a report" })).toHaveAttribute(
      "href",
      "/acme/reports/upload",
    );
  });

  it("leaves the upload link out for someone who may not upload", async () => {
    reports = [];
    permissions = { request_waiver: true, upload_reports: false };
    renderPage();

    expect(await screen.findByText("No scan found for commit abcdef1")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Reports" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Upload a report" })).not.toBeInTheDocument();
  });

  it("does not claim a verdict while a scan is processing, and says the page will update", async () => {
    reports = [report({ status: "processing" })];
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "The scan of abcdef1 is still being processed.",
    );
    expect(
      screen.getByText(
        "There is no verdict until it finishes. This page shows it as soon as it does; you do not need to reload.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("SCANNING")).toBeInTheDocument();
    expect(screen.getByText("Watching")).toBeInTheDocument();
    expect(checkedLine()).toBeInTheDocument();
    expect(screen.queryByText("PASSING")).not.toBeInTheDocument();
    expect(screen.queryByText("BLOCKED")).not.toBeInTheDocument();
    expect(screen.queryByText("What is in the way")).not.toBeInTheDocument();
  });

  it("shows the verdict by itself once the scan it was waiting for finishes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    reports = [report({ status: "processing" })];
    renderPage();
    await screen.findByText("SCANNING");

    reports = [report({ status: "completed" })];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_100);
    });

    expect(await screen.findByText("BLOCKED")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "2 findings block this change.",
    );
  });

  it("keeps the processing page when one check fails, and says so", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    reports = [report({ status: "processing" })];
    renderPage();
    await screen.findByText("SCANNING");

    reportsStatus = 500;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_100);
    });

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("still being processed");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(await screen.findByText(/last check failed, trying again/)).toBeInTheDocument();
  });

  it("says a failed scan did not complete, with the reason when the scanner gave one", async () => {
    reports = [
      report({
        status: "failed",
        error_message: "scanner exited with status 2: unsupported lockfile version",
      }),
    ];
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "This scan did not complete.",
    );
    expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
    expect(
      screen.getByText("scanner exited with status 2: unsupported lockfile version"),
    ).toBeInTheDocument();
    expect(screen.queryByText("PASSING")).not.toBeInTheDocument();
  });

  it("shows the blockers a change introduces as a ledger, the first one open", async () => {
    renderPage();

    expect(await screen.findByText("BLOCKED")).toBeInTheDocument();
    const ledger = await loadedLedger();
    expect(within(ledger).getAllByRole("listitem")).toHaveLength(2);
    expect(entryButton("Finding f1")).toHaveAttribute("aria-expanded", "true");
    expect(entryButton("Finding f2")).toHaveAttribute("aria-expanded", "false");
    // The open entry says where, why and what to do.
    const entry = openEntry();
    expect(entry.getByText("src/f1.ts:1")).toBeInTheDocument();
    expect(entry.getByText(/Severity CRITICAL is at or above the project floor \(HIGH\)/))
      .toBeInTheDocument();
    expect(entry.getAllByText("Fix f1").length).toBeGreaterThan(0);
    // The link names the change's commit, so the finding page judges it with the same gate.
    expect(entry.getByRole("link", { name: "Open the full finding" })).toHaveAttribute(
      "href",
      `/acme/findings/f1?from=change&commit=${FULL_SHA}`,
    );
  });

  it("opens another entry from its summary", async () => {
    renderPage();
    await loadedLedger();
    const user = userEvent.setup();

    await user.click(entryButton("Finding f2"));

    expect(entryButton("Finding f2")).toHaveAttribute("aria-expanded", "true");
    expect(document.querySelectorAll("li[data-open='true']")).toHaveLength(2);
  });

  it("tracks the reader's progress without changing the verdict", async () => {
    renderPage();
    await loadedLedger();
    const user = userEvent.setup();
    expect(screen.getByText("0 of 2 handled")).toBeInTheDocument();

    await user.click(screen.getByRole("checkbox", { name: "I've done this: Finding f1" }));

    expect(screen.getByText("1 of 2 handled")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "1 of 2 handled" })).toBeInTheDocument();
    // Only a scan changes the verdict.
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("2 findings block");
    expect(screen.queryByText("Waiting for the next scan")).not.toBeInTheDocument();
  });

  it("keeps what the reader ticked when the page reloads", async () => {
    const page = renderPage();
    await loadedLedger();
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: "I've done this: Finding f1" }));
    page.unmount();

    renderPage();
    await loadedLedger();

    expect(screen.getByText("1 of 2 handled")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "I've done this: Finding f1" })).toBeChecked();
  });

  it("keeps the margin checklist and the ledger in step", async () => {
    renderPage();
    await loadedLedger();
    const user = userEvent.setup();

    await user.click(screen.getByRole("checkbox", { name: "Finding f2" }));

    expect(screen.getByRole("checkbox", { name: "I've done this: Finding f2" })).toBeChecked();
    expect(screen.getByText("1 of 2 handled")).toBeInTheDocument();
  });

  it("reads PASSING and keeps the debt section available", async () => {
    changeGate = gate({ threshold_breached: false, blocking_count: 0, blocked_by: [] });
    projectGate = { threshold_breached: true, blocking_count: 1, blocked_by: ["pre1"] };
    findings = { ...findings, pre1: finding("pre1") };
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing new in this commit blocks this change.",
    );
    expect(
      screen.getByText(
        "No new finding at High or above is left blocking this change in the scan of abcdef1. Nothing to do here.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("PASSING")).toBeInTheDocument();
    expect(screen.queryByText("What is in the way")).not.toBeInTheDocument();
    expect(
      await screen.findByText(
        "1 existing finding is open in Acme API. It is not counted for this change.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/other finding/)).not.toBeInTheDocument();
  });

  it("never says CI is green", async () => {
    changeGate = gate({ threshold_breached: false, blocking_count: 0, blocked_by: [] });
    renderPage();

    await screen.findByText("PASSING");
    expect(document.body).not.toHaveTextContent(/\bgreen\b/i);
  });

  it("alerts with a back link when the gate request fails", async () => {
    changeGateStatus = 500;
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent("gate failed");
    expect(screen.getByRole("link", { name: "Back to project" })).toHaveAttribute(
      "href",
      "/acme/findings",
    );
  });

  it("says the CI verdict stands, and shows the request ID with a copy button", async () => {
    changeGateStatus = 500;
    changeGateRequestId = "7f3a9c2e-41d8-4b1e-9c55-2d0e8b1fa0c2";
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    renderPage();

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Specht could not load this change.");
    expect(alert).toHaveTextContent(
      "The verdict on your pull request is still the one CI reported. Nothing here changes it.",
    );
    expect(alert).toHaveTextContent("If it keeps failing, give your admin this request ID:");
    expect(screen.getByText("7f3a9c2e-41d8-4b1e-9c55-2d0e8b1fa0c2")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Copy request ID" }));
    expect(writeText).toHaveBeenCalledWith("7f3a9c2e-41d8-4b1e-9c55-2d0e8b1fa0c2");
  });

  it("leaves the request ID out when the response carried none", async () => {
    changeGateStatus = 500;
    renderPage();

    await screen.findByRole("alert");
    expect(screen.queryByText(/request ID/)).not.toBeInTheDocument();
  });

  it("retries the requests behind the error and renders the change once they succeed", async () => {
    changeGateStatus = 500;
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent("gate failed");
    changeGateStatus = 200;
    await userEvent.setup().click(screen.getByRole("button", { name: "Try again" }));

    expect(await loadedLedger()).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("alerts when the reports request fails", async () => {
    reportsStatus = 403;
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent("reports failed");
  });

  it("shows the project-not-found treatment for a 404 project", async () => {
    projectStatus = 404;
    renderPage();

    expect(await screen.findByRole("heading", { name: "Project not found" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to projects" })).toHaveAttribute("href", "/");
  });

  it("draws twenty entries behind Show all, and still fetches every blocker", async () => {
    const ids = Array.from({ length: 25 }, (_, index) => `f${index}`);
    changeGate = gate({ blocked_by: ids });
    findings = Object.fromEntries(ids.map((id) => [id, finding(id)]));
    renderPage();

    const ledger = await screen.findByRole("list", { name: "Blocking findings" });
    await waitFor(() => expect(within(ledger).getAllByRole("listitem")).toHaveLength(20), {
      timeout: 10_000,
    });
    // Grouping needs every suggestion, so the hidden entries are fetched too.
    await waitFor(() => expect(findingFetches).toHaveLength(25), { timeout: 10_000 });

    await userEvent.setup().click(screen.getByRole("button", { name: "Show all 25" }));
    await waitFor(() => expect(within(ledger).getAllByRole("listitem")).toHaveLength(25), {
      timeout: 10_000,
    });
    expect(findingFetches).toHaveLength(25);
  }, 30_000);

  it("folds only findings the change did not introduce into the debt section", async () => {
    changeGate = gate({ blocked_by: ["f1", "f2"] });
    projectGate = {
      threshold_breached: true,
      blocking_count: 3,
      blocked_by: ["f1", "f2", "pre1"],
    };
    findings = { f1: finding("f1"), f2: finding("f2"), pre1: finding("pre1") };
    renderPage();

    const summary = await screen.findByText(
      "1 other finding blocks this project (not introduced by this change)",
    );
    // The introduced findings were fetched; the debt row was not, until opened.
    expect(findingFetches.sort()).toEqual(["f1", "f2"]);

    await userEvent.setup().click(summary);
    await waitFor(() => expect(screen.getByText("Finding pre1")).toBeInTheDocument());
    const details = summary.closest("details");
    if (!details) throw new Error("debt summary is not inside a details element");
    expect(within(details).queryByText("Finding f1")).not.toBeInTheDocument();
    // Debt blocks the project, not this change, so its link keeps the project's gate.
    const debtLink = within(details).getAllByRole("link").find((link) =>
      link.getAttribute("href")?.startsWith("/acme/findings/pre1")
    );
    expect(debtLink).toHaveAttribute("href", "/acme/findings/pre1?from=change");
  });

  it("resolves a commit prefix and honours the report override", async () => {
    const otherReport = report({
      id: "r2",
      commit_sha: "1111111111111111111111111111111111111111",
      branch: "release",
    });
    reports = [report({ id: "r1", commit_sha: FULL_SHA, branch: "main" }), otherReport];
    renderPage(`/acme/changes/1111111?report=r2`);

    expect(await screen.findByText("release")).toBeInTheDocument();
  });
});

describe("ChangeView waivers", () => {
  it("offers a waiver request to a member and sends it for the finding", async () => {
    renderPage();
    await loadedLedger();
    const user = userEvent.setup();

    await user.click(openEntry().getByRole("button", { name: "Request waiver" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/The verdict does not change until they approve it/))
      .toBeInTheDocument();
    const send = within(dialog).getByRole("button", { name: "Send request" });
    expect(send).toBeDisabled();

    await user.type(
      within(dialog).getByLabelText("Why is this safe to ship?"),
      "Not reachable from the API.",
    );
    await user.click(send);

    await waitFor(() => expect(waiverPosts).toHaveLength(1));
    expect(waiverPosts[0]).toMatchObject({
      target_ids: ["f1"],
      reason: "Not reachable from the API.",
    });
    expect(typeof waiverPosts[0].expires_at).toBe("string");
    // The request is waiting: the entry says so and the verdict is unchanged.
    expect(await screen.findByText("Waiver requested. Waiting for a manager.")).toBeInTheDocument();
    expect(screen.getByText("Waiver requested")).toBeInTheDocument();
    expect(openEntry().queryByRole("button", { name: "Request waiver" })).not.toBeInTheDocument();
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("shows a request that is already waiting, on load", async () => {
    waivers = [pendingWaiver("f1")];
    renderPage();

    expect(await screen.findByText("Waiver requested. Waiting for a manager.")).toBeInTheDocument();
    expect(screen.getByText("Waiver requested")).toBeInTheDocument();
  });

  it("shows the server's refusal inside the dialog and keeps it open", async () => {
    const original = globalThis.fetch;
    globalThis.fetch = vi.fn().mockImplementation(
      (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith("/waivers/requests") && init?.method === "POST") {
          return Promise.resolve(
            jsonResponse({
              error: {
                code: "waiver_request_exists",
                message: "a pending request already covers this",
              },
            }, 409),
          );
        }
        return (original as typeof fetch)(input, init);
      },
    );
    renderPage();
    await loadedLedger();
    const user = userEvent.setup();

    await user.click(openEntry().getByRole("button", { name: "Request waiver" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Why is this safe to ship?"), "Because.");
    await user.click(within(dialog).getByRole("button", { name: "Send request" }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "A request for one of these findings is already waiting for a manager.",
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("keeps the request button, disabled with a reason, for someone who may not request waivers", async () => {
    permissions = { request_waiver: false };
    renderPage();

    await loadedLedger();
    const entry = openEntry();
    expect(entry.getByRole("button", { name: "Request waiver" })).toBeDisabled();
    expect(entry.getByText("You are not a member of this project.")).toBeInTheDocument();
  });

  it("enables the request button for a member, and shows the pending state instead once sent", async () => {
    permissions = { request_waiver: true };
    renderPage();

    await loadedLedger();
    expect(openEntry().getByRole("button", { name: "Request waiver" })).toBeEnabled();
    expect(openEntry().queryByText("You are not a member of this project."))
      .not.toBeInTheDocument();
  });

  it("shows the pending state, not a disabled button, when a request is already waiting", async () => {
    permissions = { request_waiver: true };
    waivers = [pendingWaiver("f1")];
    renderPage();

    await loadedLedger();
    const entry = openEntry();
    expect(await entry.findByText("Waiver requested. Waiting for a manager.")).toBeInTheDocument();
    expect(entry.queryByRole("button", { name: "Request waiver" })).not.toBeInTheDocument();
  });
});

function waiverRow(extra: Record<string, unknown> = {}) {
  return {
    ...pendingWaiver("f1"),
    requested_by: "u-tomas",
    requested_by_name: "Tomas",
    requested_at: "2026-10-30T10:00:00Z",
    created_at: "2026-10-30T10:00:00Z",
    updated_at: "2026-10-30T10:00:00Z",
    expires_at: "2099-01-01T00:00:00Z",
    ...extra,
  };
}

function waiverBlock() {
  return within(openEntry().getByRole("group", { name: "Waiver for Finding f1" }));
}

describe("ChangeView waiver path", () => {
  it.each([
    [
      "rejected",
      {
        status: "rejected",
        decided_by: "u-kim",
        decided_by_name: "A. Kim",
        decision_note: "Too broad.",
      },
      "Waiver rejected by A. Kim.",
      "Waiver rejected",
    ],
    [
      "expired before a decision",
      {
        status: "rejected",
        decision_reason: "expired",
        decision_note: "expired before a decision",
      },
      "The request expired before anyone decided.",
      "Expired before a decision",
    ],
    ["withdrawn", { status: "withdrawn" }, "Request withdrawn.", "Request withdrawn"],
    ["revoked", { status: "approved", enabled: false }, "Waiver revoked.", "Waiver revoked"],
    [
      "approved but expired",
      { status: "approved", enabled: false, expires_at: "2020-01-01T00:00:00Z" },
      "Waiver expired on",
      "Waiver expired",
    ],
  ])("shows a %s waiver and offers to ask again", async (_name, extra, headline, chip) => {
    waivers = [waiverRow(extra)];
    renderPage();
    await loadedLedger();

    // Escape every RegExp metacharacter, backslash included, so a headline matches as literal text.
    const literal = headline.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    expect(await waiverBlock().findByText(new RegExp(literal))).toBeInTheDocument();
    expect(screen.getAllByText(chip).length).toBeGreaterThan(0);
    expect(openEntry().getByRole("button", { name: "Request again" })).toBeEnabled();
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("shows an approved waiver without a request button", async () => {
    waivers = [waiverRow({ status: "approved", decided_by: "u-kim", decided_by_name: "A. Kim" })];
    renderPage();
    await loadedLedger();

    expect(await waiverBlock().findByText("Waiver approved by A. Kim.")).toBeInTheDocument();
    expect(openEntry().queryByRole("button", { name: /Request/ })).not.toBeInTheDocument();
  });

  it("shows who asked and who can act on someone else's pending request", async () => {
    waivers = [waiverRow()];
    renderPage();
    await loadedLedger();

    const block = waiverBlock();
    expect(await block.findByText("Waiver requested. Waiting for a manager.")).toBeInTheDocument();
    expect(block.getByText(/Tomas asked/)).toBeInTheDocument();
    expect(block.getByText(/Only Tomas can withdraw it/)).toBeInTheDocument();
    expect(block.queryByRole("button", { name: /Withdraw/ })).not.toBeInTheDocument();
  });

  it("says a manager cannot approve their own request", async () => {
    meId = "u-tomas";
    permissions = { request_waiver: true, approve_waivers: true };
    waivers = [waiverRow()];
    renderPage();
    await loadedLedger();

    expect(await waiverBlock().findByText(/You cannot approve your own request/))
      .toBeInTheDocument();
  });

  it("keeps the request again button disabled, with the reason, for someone who cannot request", async () => {
    permissions = { request_waiver: false };
    waivers = [waiverRow({ status: "rejected" })];
    renderPage();
    await loadedLedger();

    const entry = openEntry();
    expect(await entry.findByRole("button", { name: "Request again" })).toBeDisabled();
    expect(entry.getByText("You are not a member of this project.")).toBeInTheDocument();
  });

  it("treats a null waiver list as no waivers", async () => {
    waivers = null as unknown as unknown[];
    renderPage();
    await loadedLedger();

    expect(openEntry().getByRole("button", { name: "Request waiver" })).toBeEnabled();
  });

  it("treats a waiver with a null target list as covering nothing", async () => {
    waivers = [waiverRow({ targets: null })];
    renderPage();
    await loadedLedger();

    expect(openEntry().getByRole("button", { name: "Request waiver" })).toBeEnabled();
  });

  describe("withdrawing", () => {
    beforeEach(() => {
      meId = "u-tomas";
      waivers = [waiverRow()];
    });

    it("asks first, withdraws, and puts focus on the waiver block", async () => {
      renderPage();
      await loadedLedger();
      const user = userEvent.setup();

      await user.click(
        await waiverBlock().findByRole("button", { name: "Withdraw request: Finding f1" }),
      );
      const dialog = await screen.findByRole("alertdialog");
      expect(within(dialog).getByText("Withdraw this request?")).toBeInTheDocument();
      expect(withdrawCalls).toEqual([]);
      await user.click(within(dialog).getByRole("button", { name: "Withdraw request" }));

      await waitFor(() => expect(withdrawCalls).toEqual(["w1"]));
      expect(await waiverBlock().findByText("Request withdrawn by you.")).toBeInTheDocument();
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
      await waitFor(() =>
        expect(screen.getByRole("group", { name: "Waiver for Finding f1" })).toHaveFocus()
      );
      expect(openEntry().getByRole("button", { name: "Request again" })).toBeEnabled();
    });

    it("leaves the request alone when the person keeps it", async () => {
      renderPage();
      await loadedLedger();
      const user = userEvent.setup();

      await user.click(
        await waiverBlock().findByRole("button", { name: "Withdraw request: Finding f1" }),
      );
      await user.click(await screen.findByRole("button", { name: "Keep request" }));

      expect(withdrawCalls).toEqual([]);
      expect(await waiverBlock().findByText("Waiver requested. Waiting for a manager."))
        .toBeInTheDocument();
    });

    it("stays open on a failure, shows the request id and lets the person retry", async () => {
      withdrawFailure = { status: 500, code: "internal_error" };
      renderPage();
      await loadedLedger();
      const user = userEvent.setup();

      await user.click(
        await waiverBlock().findByRole("button", { name: "Withdraw request: Finding f1" }),
      );
      const dialog = await screen.findByRole("alertdialog");
      await user.click(within(dialog).getByRole("button", { name: "Withdraw request" }));

      expect(await within(dialog).findByRole("alert")).toHaveTextContent(
        "Could not withdraw the request.",
      );
      expect(within(dialog).getByText("req-w1")).toBeInTheDocument();

      withdrawFailure = null;
      await user.click(within(dialog).getByRole("button", { name: "Try again" }));
      await waitFor(() => expect(withdrawCalls).toEqual(["w1", "w1"]));
      expect(await waiverBlock().findByText("Request withdrawn by you.")).toBeInTheDocument();
    });

    it("says someone decided first, and shows the current state", async () => {
      withdrawFailure = { status: 409, code: "waiver_not_pending" };
      renderPage();
      await loadedLedger();
      const user = userEvent.setup();

      await user.click(
        await waiverBlock().findByRole("button", { name: "Withdraw request: Finding f1" }),
      );
      // The request is rejected while the dialog is open; the refresh after the 409 shows it.
      waivers = [waiverRow({ status: "rejected", decision_note: "No." })];
      const dialog = await screen.findByRole("alertdialog");
      await user.click(within(dialog).getByRole("button", { name: "Withdraw request" }));

      expect(await within(dialog).findByRole("alert")).toHaveTextContent("already decided");
      await user.click(within(dialog).getByRole("button", { name: "Close" }));
      expect(await waiverBlock().findByText("Waiver rejected.")).toBeInTheDocument();
    });
  });
});

function setOnLine(value: boolean) {
  vi.spyOn(navigator, "onLine", "get").mockReturnValue(value);
  act(() => {
    window.dispatchEvent(new Event(value ? "online" : "offline"));
  });
}

function signalCalls() {
  return vi.mocked(globalThis.fetch).mock.calls.filter(([url]) =>
    String(url).startsWith("/api/v1/projects/acme/reports?limit=1")
  ).length;
}

describe("ChangeView watching for the next scan", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    // A test that went offline must not leave the query client paused for the next one.
    act(() => {
      window.dispatchEvent(new Event("online"));
    });
  });

  it("watches without being asked and has no button to start it", async () => {
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });

    expect(screen.queryByRole("button", { name: "Wait for a new report" })).not.toBeInTheDocument();
    expect(await screen.findByText("Watching for the next scan of main")).toBeInTheDocument();
    await waitFor(() => expect(checkedLine()).toBeInTheDocument());
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("announces the watching once, in a single polite status", async () => {
    renderPage();
    await screen.findByText("Watching for the next scan of main");

    const statuses = screen.getAllByRole("status").filter((node) =>
      node.textContent?.includes("Watching")
    );
    expect(statuses).toHaveLength(1);
    expect(statuses[0]).toHaveTextContent(/^Watching for the next scan of main$/);
  });

  it("keeps Copy all fixes", async () => {
    renderPage();
    await loadedLedger();

    expect(screen.getByRole("button", { name: "Copy all fixes" })).toBeInTheDocument();
  });

  it("watches a passing change too, without showing a strip", async () => {
    changeGate = gate({ threshold_breached: false, blocked_by: [] });
    renderPage();
    await screen.findByText("PASSING");

    await waitFor(() => expect(signalCalls()).toBeGreaterThan(0));
    expect(screen.queryByText(/Watching for the next scan/)).not.toBeInTheDocument();
  });

  it("does not watch a report with no branch", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    reports = [report({ branch: null })];
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000);
    });

    expect(signalCalls()).toBe(0);
    expect(screen.queryByText(/Watching for the next scan/)).not.toBeInTheDocument();
  });

  it("shows the scanning stamp while a newer scan runs, then moves to the new change", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });

    signalReports = [
      report({
        id: "r2",
        commit_sha: NEWER_SHA,
        status: "processing",
        created_at: "2025-01-02T00:00:00Z",
      }),
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    expect(await screen.findByText("SCANNING")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "A newer commit is being scanned.",
    );
    expect(screen.getByTestId("where")).toHaveTextContent(FULL_SHA);

    signalReports = [
      report({
        id: "r2",
        commit_sha: NEWER_SHA,
        status: "completed",
        created_at: "2025-01-02T00:00:00Z",
      }),
    ];
    reports = [
      report(),
      report({ id: "r2", commit_sha: NEWER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [] });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    await waitFor(() =>
      expect(screen.getByTestId("where")).toHaveTextContent("/acme/changes/2222222")
    );
    expect(await screen.findByText("PASSING")).toBeInTheDocument();
  });

  it("counts another scanner's report of the same commit instead of leaving the page", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    changeGate = gate({ blocked_by: ["f1"], blocking_count: 1 });
    renderPage(`/acme/changes/${FULL_SHA}?report=r1`);
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this change.",
    );
    signalReports = [report()];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    const leaks = report({
      id: "leaks",
      tool_name: "gitleaks",
      created_at: "2025-01-01T00:05:00Z",
    });
    signalReports = [leaks];
    reports = [report(), leaks];
    changeGate = gate({ blocked_by: ["f1", "f2"], blocking_count: 2 });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        "2 findings block this change.",
      )
    );
    expect(screen.getByTestId("where")).toHaveTextContent(`/acme/changes/${FULL_SHA}`);
    expect(screen.getByText(/^Scanned by gitleaks and trivy,/)).toBeInTheDocument();
    // Watching goes on for the next commit.
    const before = signalCalls();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });
    expect(signalCalls()).toBeGreaterThan(before);
  });

  it("stays on the change when an earlier commit of the branch is scanned again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const EARLIER_SHA = "3333333333333333333333333333333333333333";
    branchReports = [
      report(),
      report({ id: "e1", commit_sha: EARLIER_SHA, created_at: "2024-12-31T00:00:00Z" }),
    ];
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });

    // Someone re-runs the earlier commit's CI.
    signalReports = [
      report({
        id: "e2",
        commit_sha: EARLIER_SHA,
        status: "processing",
        created_at: "2025-01-02T00:00:00Z",
      }),
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });
    expect(screen.queryByText("SCANNING")).not.toBeInTheDocument();

    signalReports = [
      report({ id: "e2", commit_sha: EARLIER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    expect(screen.getByTestId("where")).toHaveTextContent(`/acme/changes/${FULL_SHA}`);
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("ignores an older report on the branch", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });

    signalReports = [
      report({ id: "r0", commit_sha: NEWER_SHA, created_at: "2024-12-01T00:00:00Z" }),
    ];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    expect(screen.getByTestId("where")).toHaveTextContent(FULL_SHA);
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("stays on an old change when the branch already has a newer report", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    signalReports = [
      report({ id: "r2", commit_sha: NEWER_SHA, created_at: "2025-01-02T00:00:00Z" }),
    ];
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });
    await waitFor(() => expect(signalCalls()).toBe(1));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });

    expect(screen.getByTestId("where")).toHaveTextContent(FULL_SHA);
    expect(screen.queryByText(/Watching for the next scan/)).not.toBeInTheDocument();
    expect(signalCalls()).toBe(1);
  });

  it("says no new report arrived after ten minutes, and keeps watching", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(600_500);
    });

    expect(
      await screen.findByText(`No new report since ${formatClockTime("2025-01-01T00:00:00Z")}`),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /Check that the CI job ran on your last push and that its scan step uploads to Specht\. Still watching; checked/,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check again" })).not.toBeInTheDocument();

    const before = signalCalls();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(31_000);
    });
    expect(signalCalls()).toBeGreaterThan(before);
  });

  it("does not announce the strip a second time once the stalled notice speaks", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(600_500);
    });
    await screen.findByText(/No new report since/);

    const strip = screen.getByText("Watching for the next scan of main");
    expect(strip).not.toHaveAttribute("role", "status");
  });

  it("says it is offline while the connection is gone, and clears when it is back", async () => {
    renderPage();
    await screen.findByRole("list", { name: "Blocking findings" });

    setOnLine(false);

    expect(
      await screen.findByText(
        /^You are offline\. This is the verdict from \d{2}:\d{2}; it updates when the connection is back\.$/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Paused while you are offline")).toBeInTheDocument();
    expect(screen.queryByText("Watching for the next scan of main")).not.toBeInTheDocument();

    setOnLine(true);

    await waitFor(() => expect(screen.queryByText(/You are offline/)).not.toBeInTheDocument());
    expect(screen.getByText("Watching for the next scan of main")).toBeInTheDocument();
  });

  it("says offline on a passing change as well", async () => {
    changeGate = gate({ threshold_breached: false, blocked_by: [] });
    renderPage();
    await screen.findByText("PASSING");

    setOnLine(false);

    expect(await screen.findByText(/^You are offline\./)).toBeInTheDocument();
  });
});

describe("ChangeView grouping by fix", { timeout: 40_000 }, () => {
  // Fetching dozens of blockers a few at a time takes longer than the default wait on a busy machine.
  beforeAll(() => configure({ asyncUtilTimeout: 15_000 }));
  afterAll(() => configure({ asyncUtilTimeout: 1000 }));

  const LODASH = "Upgrade lodash to 4.17.21";

  /** Puts `count` blockers on the gate that one lodash upgrade fixes, and returns their ids. */
  function lodashBlockers(count: number, prefix = "g"): string[] {
    const ids = Array.from({ length: count }, (_, index) => `${prefix}${index}`);
    for (const id of ids) findings[id] = upgradeFinding(id);
    return ids;
  }

  function setBlockers(ids: string[]) {
    changeGate = gate({ blocked_by: ids, blocking_count: ids.length });
  }

  function groupButton(instruction = LODASH) {
    return screen.findByRole("button", {
      name: new RegExp(`^\\d{2} \\S+ ${instruction} clears \\d+ blockers$`),
    });
  }

  async function openGroup(instruction = LODASH) {
    const user = userEvent.setup();
    const button = await groupButton(instruction);
    if (button.getAttribute("aria-expanded") !== "true") await user.click(button);
    return { user, entry: within(button.closest("li") as HTMLElement) };
  }

  async function sendRequest(user: ReturnType<typeof userEvent.setup>, reason = "Not reachable.") {
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Why is this safe to ship?"), reason);
    await user.click(within(dialog).getByRole("button", { name: "Send request" }));
    return dialog;
  }

  /** Lets every finding request that is waiting come back. */
  async function releaseHeld() {
    await act(async () => {
      while (heldFindings.length > 0) heldFindings.shift()?.();
    });
  }

  it("folds blockers that share a real fix into one entry, with the others as plain rows", async () => {
    const group = lodashBlockers(24);
    findings.y0 = upgradeFinding("y0", { packageName: "express", fixed: "4.19.0", fallback: true });
    findings.x0 = upgradeFinding("x0", { fixed: "4.17.19", installed: "3.10.1" });
    findings.x1 = upgradeFinding("x1", { fixed: "4.17.19", installed: "3.10.1" });
    findings.z0 = { ...finding("z0"), finding_kind: "sast" };
    setBlockers(["y0", ...group, "x0", "x1", "z0"]);
    renderPage();

    expect(await groupButton()).toHaveAccessibleName(
      /^02 \S+ Upgrade lodash to 4\.17\.21 clears 24 blockers$/,
    );
    expect(await groupButton("Upgrade lodash to 4.17.19")).toHaveAccessibleName(/^03 /);
    // The fallback and the other kind stay as rows of their own, numbered by their place.
    expect(entryButton("Finding y0")).toHaveAccessibleName(/^01 /);
    expect(entryButton("Finding z0")).toHaveAccessibleName(/^04 /);
    const ledger = screen.getByRole("list", { name: "Blocking findings" });
    expect(ledger.querySelectorAll(":scope > li[data-entry-id]")).toHaveLength(4);
    // Grouping needed every suggestion, so every blocker was fetched.
    expect(findingFetches).toHaveLength(28);
  });

  it("explains the grouping in plain words and lists each member with its own number", async () => {
    setBlockers(lodashBlockers(3));
    renderPage();

    const { entry } = await openGroup();

    expect(entry.getByText(/highest fixed version the scanner reports for them clears all of them/))
      .toBeInTheDocument();
    expect(entry.getByText(/each one still blocks this change until a new scan no longer finds it/))
      .toBeInTheDocument();
    expect(entry.getByText(/together they block this change/)).toBeInTheDocument();
    expect(entry.getByText("lodash (npm)")).toBeInTheDocument();
    expect(entry.getByText("4.17.15")).toBeInTheDocument();
    const links = entry.getAllByRole("link");
    expect(links.map((link) => link.textContent)).toEqual([
      "Finding g0",
      "Finding g1",
      "Finding g2",
    ]);
    expect(links[1]).toHaveAttribute("href", `/acme/findings/g1?from=change&commit=${FULL_SHA}`);
    expect(document.body.textContent).not.toMatch(/the merge/);
  });

  it("copies the single upgrade instruction", async () => {
    setBlockers(lodashBlockers(2));
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    renderPage();
    const { user, entry } = await openGroup();

    await user.click(entry.getByRole("button", { name: `Copy fix: ${LODASH}` }));

    expect(writeText).toHaveBeenCalledWith(LODASH);
  });

  it("counts a group once in the checklist and marks every member done together", async () => {
    setBlockers(lodashBlockers(3));
    renderPage();
    const { user, entry } = await openGroup();
    expect(screen.getByText("0 of 1 handled")).toBeInTheDocument();

    await user.click(entry.getByRole("checkbox", { name: `I've done this: ${LODASH}` }));

    expect(screen.getByText("1 of 1 handled")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: `${LODASH} (clears 3 blockers)` })).toBeChecked();
    expect(screen.getByText("BLOCKED")).toBeInTheDocument();
  });

  it("copies all fixes with the group as one numbered line", async () => {
    findings.p = { ...finding("p"), suggestion: undefined, remediation: { summary: "Fix p" } };
    setBlockers(["p", ...lodashBlockers(2)]);
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
    renderPage();
    await groupButton();

    await userEvent.setup().click(screen.getByRole("button", { name: "Copy all fixes" }));

    expect(writeText).toHaveBeenCalledWith(
      "1. Finding p: Fix p\n2. Upgrade lodash to 4.17.21 (clears 2 blockers)",
    );
  });

  it("fetches a few blockers at a time and says how far it has got", async () => {
    setBlockers(lodashBlockers(14));
    holdFindings = true;
    renderPage();

    await waitFor(() => expect(findingFetches).toHaveLength(4));
    expect(await screen.findByText(/Loading blockers: 0 of 14/)).toBeInTheDocument();
    // Rows stay as plain entries, in order, until every blocker is known.
    expect(screen.queryByRole("button", { name: /clears/ })).not.toBeInTheDocument();

    await act(async () => {
      heldFindings.shift()?.();
    });
    await waitFor(() => expect(findingFetches).toHaveLength(5));
    expect(await screen.findByText(/Loading blockers: 1 of 14/)).toBeInTheDocument();

    await waitFor(async () => {
      await releaseHeld();
      expect(screen.getByRole("button", { name: /clears 14 blockers$/ })).toBeInTheDocument();
    });
    expect(findingFetches).toHaveLength(14);
    expect(maxFindingsInFlight).toBeLessThanOrEqual(4);
    expect(screen.queryByText(/Loading blockers/)).not.toBeInTheDocument();
  });

  it("announces once, politely, when the grouping is done", async () => {
    findings.z0 = finding("z0");
    setBlockers([...lodashBlockers(3), "z0"]);
    renderPage();

    const note = await screen.findByText(
      "Loaded all 4 blockers. 3 of them are grouped into 1 fix.",
    );
    expect(note).toHaveAttribute("role", "status");
    expect(note).toHaveClass("sr-only");
  });

  it("says when no blockers share a fix", async () => {
    renderPage();

    expect(await screen.findByText("Loaded all 2 blockers. None share a fix.")).toBeInTheDocument();
  });

  it("moves focus to the group, not the page, when the focused row folds into it", async () => {
    const others = ["o0", "o1", "o2", "o3", "o4"];
    for (const id of others) findings[id] = finding(id);
    setBlockers([...lodashBlockers(3), ...others]);
    holdFindings = true;
    renderPage();
    await waitFor(() => expect(heldFindings).toHaveLength(4));
    await releaseHeld();
    // Eight blockers, four loaded: the row in focus is a plain row for now.
    const row = await screen.findByRole("button", { name: entryName("Finding g1") });
    act(() => row.focus());
    expect(row).toHaveFocus();

    await waitFor(async () => {
      await releaseHeld();
      expect(screen.getByRole("button", { name: /clears 3 blockers$/ })).toBeInTheDocument();
    });

    await waitFor(() =>
      expect(screen.getByRole("button", { name: /clears 3 blockers$/ })).toHaveFocus()
    );
  });

  it("leaves focus where it is when the focused row does not fold", async () => {
    for (const id of ["o0", "o1", "o2", "o3", "o4", "o5"]) findings[id] = finding(id);
    setBlockers(["o0", ...lodashBlockers(2), "o1", "o2", "o3", "o4", "o5"]);
    holdFindings = true;
    renderPage();
    await waitFor(() => expect(heldFindings).toHaveLength(4));
    await releaseHeld();
    const row = await screen.findByRole("button", { name: entryName("Finding o0") });
    act(() => row.focus());

    await waitFor(async () => {
      await releaseHeld();
      expect(screen.getByRole("button", { name: /clears 2 blockers$/ })).toBeInTheDocument();
    });

    expect(screen.getByRole("button", { name: entryName("Finding o0") })).toHaveFocus();
  });

  describe("when some blockers fail to load", () => {
    it("names the ones that failed, groups the rest, and retries just those", async () => {
      setBlockers(lodashBlockers(4));
      const missing = findings.g3;
      delete findings.g3;
      renderPage();

      expect(await screen.findByText(/Could not load 1 of 4 blockers:/)).toHaveTextContent("g3");
      expect(
        screen.getByText(
          "Loaded 3 of 4 blockers. 1 could not be loaded. 3 of them are grouped into 1 fix.",
        ),
      ).toBeInTheDocument();
      expect(await groupButton()).toHaveAccessibleName(/clears 3 blockers$/);
      // The failed one keeps its own row, with its own retry.
      expect(screen.getByText(/Could not load this finding/)).toBeInTheDocument();
      findingFetches.length = 0;

      findings.g3 = missing;
      await userEvent.setup().click(
        screen.getByRole("button", { name: "Retry the 1 that failed" }),
      );

      expect(await screen.findByRole("button", { name: /clears 4 blockers$/ }))
        .toBeInTheDocument();
      expect(screen.queryByText(/Could not load 1 of 4/)).not.toBeInTheDocument();
      expect(findingFetches).toEqual(["g3"]);
    });

    it("lists the first five failed ids and counts the rest", async () => {
      setBlockers(Array.from({ length: 8 }, (_, index) => `m${index}`));
      findings = {};
      renderPage();

      const notice = await screen.findByText(/Could not load 8 of 8 blockers:/);
      expect(notice).toHaveTextContent("m0, m1, m2, m3, m4 and 3 more");
      expect(screen.getByRole("button", { name: "Retry the 8 that failed" })).toBeInTheDocument();
    });
  });

  describe("when the server asks the page to slow down", () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    function sixBlockers() {
      const ids = lodashBlockers(6);
      setBlockers(ids);
      return ids;
    }

    function fetchesOf(id: string): number {
      return findingFetches.filter((fetched) => fetched === id).length;
    }

    it("waits and tries again after a 429, and says it is waiting", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      sixBlockers();
      rateLimited.set("g0", { left: 1 });
      renderPage();

      expect(await screen.findByText(/Loading blockers: 5 of 6, waiting for the server/))
        .toBeInTheDocument();
      expect(screen.queryByText(/Could not load/)).not.toBeInTheDocument();
      expect(fetchesOf("g0")).toBe(1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1100);
      });

      expect(await groupButton()).toHaveAccessibleName(/clears 6 blockers$/);
      expect(fetchesOf("g0")).toBe(2);
      expect(screen.queryByText(/Could not load/)).not.toBeInTheDocument();
      expect(screen.queryByText(/waiting for the server/)).not.toBeInTheDocument();
    });

    it("waits as long as Retry-After says", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      sixBlockers();
      rateLimited.set("g0", { left: 1, retryAfter: "3" });
      renderPage();
      await screen.findByText(/waiting for the server/);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(2500);
      });
      expect(fetchesOf("g0")).toBe(1);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(700);
      });
      expect(await groupButton()).toHaveAccessibleName(/clears 6 blockers$/);
      expect(fetchesOf("g0")).toBe(2);
    });

    it("backs off 1 s, 2 s, 4 s when no Retry-After comes", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      sixBlockers();
      rateLimited.set("g0", { left: 3 });
      renderPage();
      await screen.findByText(/waiting for the server/);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(1100);
      });
      expect(fetchesOf("g0")).toBe(2);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1500);
      });
      expect(fetchesOf("g0")).toBe(2);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(700);
      });
      expect(fetchesOf("g0")).toBe(3);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(4200);
      });
      expect(await groupButton()).toHaveAccessibleName(/clears 6 blockers$/);
      expect(fetchesOf("g0")).toBe(4);
    });

    it("counts a finding as failed only once the retries run out", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const ids = sixBlockers();
      rateLimited.set("g0", { left: 99, retryAfter: "1" });
      renderPage();
      await screen.findByText(/waiting for the server/);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });

      expect(await screen.findByText(/Could not load 1 of 6 blockers:/)).toHaveTextContent(ids[0]);
      // One try and four more, then it is a failure with its own retry.
      expect(fetchesOf("g0")).toBe(5);
      expect(screen.queryByText(/waiting for the server/)).not.toBeInTheDocument();
      expect(await groupButton()).toHaveAccessibleName(/clears 5 blockers$/);

      rateLimited.clear();
      await userEvent.setup({ advanceTimers: vi.advanceTimersByTime }).click(
        screen.getByRole("button", { name: "Retry the 1 that failed" }),
      );
      expect(await screen.findByRole("button", { name: /clears 6 blockers$/ }))
        .toBeInTheDocument();
    });
  });

  describe("waiver for a group", () => {
    it("sends one request naming every member, then focuses the group's note", async () => {
      setBlockers(lodashBlockers(3));
      renderPage();
      const { user, entry } = await openGroup();

      await user.click(
        entry.getByRole("button", { name: `Request one waiver for all 3: ${LODASH}` }),
      );
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText(/the 3 findings that upgrading lodash to 4\.17\.21 fixes/))
        .toBeInTheDocument();
      await sendRequest(user);

      await waitFor(() => expect(waiverPosts).toHaveLength(1));
      expect(waiverPosts[0].target_ids).toEqual(["g0", "g1", "g2"]);
      const note = await entry.findByText(/3 blockers left out: 3 with a request waiting/);
      await waitFor(() => expect(note).toHaveFocus());
      // The members now say so, and the verdict is unchanged.
      expect(screen.getAllByText("Waiver requested")).toHaveLength(3);
      expect(screen.getByText("BLOCKED")).toBeInTheDocument();
    });

    it("shows why a member's waiver was rejected, so the next request can answer it", async () => {
      setBlockers(lodashBlockers(2));
      waivers = [
        {
          ...pendingWaiver("g0"),
          status: "rejected",
          decided_by: "u-kim",
          decided_by_name: "A. Kim",
          decision_note: "Needs a fix date before we can accept this.",
        },
      ];
      renderPage();
      const { entry } = await openGroup();

      expect(entry.getByText("Waiver rejected")).toBeInTheDocument();
      expect(entry.getByText(/^Note from A\. Kim: Needs a fix date before we can accept this\.$/))
        .toBeInTheDocument();
      // A member nobody rejected carries no note.
      expect(entry.getAllByText(/^Note from/)).toHaveLength(1);
    });

    it("leaves out members already waived or waiting, and says so", async () => {
      setBlockers(lodashBlockers(4));
      waivers = [
        pendingWaiver("g0"),
        {
          ...pendingWaiver("g1"),
          id: "w2",
          status: "approved",
          expires_at: "2099-01-01T00:00:00Z",
        },
      ];
      renderPage();
      const { user, entry } = await openGroup();

      expect(entry.getByText(/2 blockers left out: 1 already waived, 1 with a request waiting/))
        .toBeInTheDocument();
      await user.click(
        entry.getByRole("button", { name: `Request one waiver for 2 findings: ${LODASH}` }),
      );
      await sendRequest(user);

      await waitFor(() => expect(waiverPosts).toHaveLength(1));
      expect(waiverPosts[0].target_ids).toEqual(["g2", "g3"]);
    });

    it(
      "names the first 50 when the group is larger, then the rest on the next request",
      async () => {
        setBlockers(lodashBlockers(52));
        renderPage();
        const { user, entry } = await openGroup();

        expect(entry.getByText(/One request can name at most 50 findings\. 52 can be requested/))
          .toBeInTheDocument();
        await user.click(
          entry.getByRole("button", { name: `Request one waiver for the first 50: ${LODASH}` }),
        );
        await sendRequest(user);
        await waitFor(() => expect(waiverPosts).toHaveLength(1));
        expect(waiverPosts[0].target_ids).toEqual(
          Array.from({ length: 50 }, (_, index) => `g${index}`),
        );

        await user.click(
          await entry.findByRole("button", {
            name: `Request one waiver for 2 findings: ${LODASH}`,
          }),
        );
        await sendRequest(user, "The rest.");
        await waitFor(() => expect(waiverPosts).toHaveLength(2));
        expect(waiverPosts[1].target_ids).toEqual(
          Array.from({ length: 2 }, (_, index) => `g${index + 50}`),
        );
      },
      20_000,
    );

    it("sends all of a group of exactly 50 in one request", async () => {
      setBlockers(lodashBlockers(50));
      renderPage();
      const { user, entry } = await openGroup();

      expect(entry.queryByText(/at most 50/)).not.toBeInTheDocument();
      await user.click(
        entry.getByRole("button", { name: `Request one waiver for all 50: ${LODASH}` }),
      );
      await sendRequest(user);

      await waitFor(() => expect(waiverPosts).toHaveLength(1));
      expect(waiverPosts[0].target_ids).toHaveLength(50);
    });

    it("is disabled with the reason when the viewer may not ask", async () => {
      permissions = { request_waiver: false };
      setBlockers(lodashBlockers(3));
      renderPage();
      const { entry } = await openGroup();

      expect(entry.getByRole("button", { name: `Request one waiver for all 3: ${LODASH}` }))
        .toBeDisabled();
      expect(entry.getAllByText("You are not a member of this project.").length)
        .toBeGreaterThan(0);
    });

    it("reads a null waiver list as nothing covered", async () => {
      setBlockers(lodashBlockers(3));
      waivers = null as unknown as unknown[];
      renderPage();
      const { entry } = await openGroup();

      expect(
        await entry.findByRole("button", { name: `Request one waiver for all 3: ${LODASH}` }),
      ).toBeEnabled();
    });
  });

  describe("request one waiver for all", () => {
    it("names every blocker of the change, whatever the grouping", async () => {
      findings.z0 = finding("z0");
      setBlockers([...lodashBlockers(2), "z0"]);
      renderPage();
      await groupButton();
      const user = userEvent.setup();

      await user.click(
        screen.getByRole("button", {
          name: "Request one waiver for all 3: every blocker of this change",
        }),
      );
      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText("3 blocking findings")).toBeInTheDocument();
      await sendRequest(user);

      await waitFor(() => expect(waiverPosts).toHaveLength(1));
      expect(waiverPosts[0].target_ids).toEqual(["g0", "g1", "z0"]);
      await waitFor(() => expect(document.getElementById("blocker-waiver-all")).toHaveFocus());
    });

    it("is not offered for a single blocker", async () => {
      changeGate = gate({ blocked_by: ["f1"] });
      renderPage();
      await screen.findByRole("button", { name: entryName("Finding f1") });

      expect(screen.queryByRole("button", { name: /Request one waiver for/ })).not
        .toBeInTheDocument();
    });

    it("is disabled with the reason for a viewer who cannot ask", async () => {
      permissions = { request_waiver: false };
      renderPage();
      await loadedLedger();

      expect(screen.getByRole("button", { name: /^Request one waiver for all 2/ })).toBeDisabled();
    });
  });

  it("reads a null blocker list as no blockers", async () => {
    changeGate = gate({ blocked_by: null, blocking_count: 0 });
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Blocking findings" })).not.toBeInTheDocument();
  });
});

describe("ChangeView commit gate freshness", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("reads the commit gate again once a scanner that was processing completes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const trivy = report({ id: "trivy", tool_name: "trivy" });
    const semgrepRunning = report({
      id: "semgrep",
      tool_name: "semgrep",
      status: "processing",
      created_at: "2025-01-01T00:05:00Z",
    });
    reports = [trivy, semgrepRunning];
    signalReports = [semgrepRunning];
    // The server counts completed reports only, and Trivy found nothing that blocks.
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );

    // Semgrep finishes, and its finding blocks the commit.
    const semgrepDone = { ...semgrepRunning, status: "completed" };
    reports = [trivy, semgrepDone];
    signalReports = [semgrepDone];
    changeGate = gate({ blocked_by: ["f1"], blocking_count: 1 });
    for (let i = 0; i < 2; i++) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5_100);
      });
    }

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this change.",
    );
  });

  it("reads the commit gate again once a scanner that joined the page completes", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const trivy = report({ id: "trivy", tool_name: "trivy" });
    reports = [trivy];
    signalReports = [trivy];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing new in this commit blocks this change.",
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });

    // Gitleaks uploads: its report shows as processing while the server ingests it.
    const leaksRunning = report({
      id: "leaks",
      tool_name: "gitleaks",
      status: "processing",
      created_at: "2025-01-01T00:05:00Z",
    });
    reports = [trivy, leaksRunning];
    signalReports = [leaksRunning];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_100);
    });
    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        "Nothing blocks this change so far.",
      )
    );

    // The ingest finishes, and the leak blocks.
    const leaksDone = { ...leaksRunning, status: "completed" };
    reports = [trivy, leaksDone];
    signalReports = [leaksDone];
    changeGate = gate({ blocked_by: ["f1"], blocking_count: 1 });
    for (let i = 0; i < 3; i++) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5_100);
      });
    }

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "1 finding blocks this change.",
    );
  });
});

describe("ChangeView with one scanner scanning several targets", () => {
  it("does not call the commit done while another target's scan is still processing", async () => {
    // Trivy scans two images of the commit; the older one is still being ingested.
    reports = [
      report({
        id: "img-api",
        tool_name: "trivy",
        scan_target: "acme/api:sha",
        status: "processing",
      }),
      report({
        id: "img-web",
        tool_name: "trivy",
        scan_target: "acme/web:sha",
        created_at: "2025-01-01T00:01:00Z",
      }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "Nothing blocks this change so far.",
    );
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
  });

  it("names a failed target scan although a later target of the scanner passed", async () => {
    reports = [
      report({ id: "img-api", tool_name: "trivy", scan_target: "acme/api:sha", status: "failed" }),
      report({
        id: "img-web",
        tool_name: "trivy",
        scan_target: "acme/web:sha",
        created_at: "2025-01-01T00:01:00Z",
      }),
    ];
    changeGate = gate({ threshold_breached: false, blocked_by: [], blocking_count: 0 });
    renderPage();

    await screen.findByRole("heading", { level: 1 });
    expect(document.body).not.toHaveTextContent(/Nothing to do here/);
    expect(document.body).toHaveTextContent(/failed/i);
  });
});

describe("ChangeView with a waiver request waiting", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("learns that the request was approved without a reload, and the verdict follows", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    reports = [report()];
    signalReports = [report()];
    changeGate = gate({ blocked_by: ["f1", "f2"], blocking_count: 2 });
    waivers = [pendingWaiver("f1")];
    renderPage();
    await loadedLedger();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "2 findings block this change.",
    );

    // A manager approves it in another browser: the gate stops counting the finding.
    waivers = [{ ...pendingWaiver("f1"), status: "approved", expires_at: "2099-01-01T00:00:00Z" }];
    changeGate = gate({ blocked_by: ["f2"], blocking_count: 1, waived_count: 1 });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(21_000);
    });

    await waitFor(() =>
      expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
        "1 finding blocks this change.",
      )
    );
  });

  it("does not ask again when no request is waiting", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    reports = [report()];
    signalReports = [report()];
    changeGate = gate({ blocked_by: ["f1", "f2"], blocking_count: 2 });
    waivers = [];
    renderPage();
    await loadedLedger();
    const waiverCalls = () =>
      vi.mocked(globalThis.fetch).mock.calls.filter(([url]) =>
        String(url).endsWith("/api/v1/projects/acme/waivers")
      ).length;
    const before = waiverCalls();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(41_000);
    });

    expect(waiverCalls()).toBe(before);
  });
});
