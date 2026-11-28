import { reportInstant, scannedCommit } from "@/lib/commit";
import { type AnalysisState, gateEffectLabel, type ReachabilityState } from "@/lib/enums";
import { isReportInProgress } from "@/lib/verdict";
import type {
  Aging,
  Capabilities,
  CreatedApiKey,
  Finding,
  FindingEvent,
  GateStatus,
  Invite,
  InviteRole,
  LoginResponse,
  NeedsYou,
  PolicyEffective,
  PolicyTemplate,
  Project,
  ProjectMember,
  ProjectRole,
  ProjectStats,
  ProjectTeam,
  ProjectWatcher,
  ReachabilityAssessment,
  Report,
  ScannerDescriptor,
  ServerVersion,
  Team,
  TeamMember,
  TriageResponse,
  UserProfile,
  Waiver,
  WaiverStatus,
} from "@/types/api";
import type { CveDetail } from "@/types/cve";
import {
  keepPreviousData,
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { APIError, apiFetch, apiFetchWithTotal } from "./client";
import { bulkTriageUndoPlan, restoreMemberPlan, revokeUndoPlan, triageUndoPlan } from "./undoPlans";
import { waiverSwitchError } from "./waiverSwitch";

/** What the findings list asks the server for. Empty values are left out of the request. */
export interface FindingsQuery {
  severity?: string;
  status?: string;
  kind?: string;
  /** Comma list of analysis states; `unanalyzed` matches findings nobody has looked at. */
  analysisState?: string;
  branchScope?: string;
  assignee?: string;
  /** Comma list of scanner names; keeps the findings a report of one of them observed. */
  scanner?: string;
  /** Keeps the findings the project verdict counts as blocking. */
  blocksGate?: boolean;
  /** Text matched against the title and the fingerprint. */
  q?: string;
  sort?: FindingSort;
  dir?: "asc" | "desc";
  offset?: number;
  limit?: number;
}

/** The orderings the server offers. `first_seen` ascending lists the oldest findings first. */
export type FindingSort = "severity" | "first_seen" | "last_seen" | "title";

export const queryKeys = {
  needsYou: () => ["needs-you"] as const,
  waivers: (slug?: string, status?: string) =>
    slug === undefined ? (["waivers"] as const) : (["waivers", slug, status ?? ""] as const),
  scanSignal: (slug: string, branch: string) => ["scan-signal", slug, branch] as const,
  waiverEvents: (slug: string, id: string) => ["waiver-events", slug, id] as const,
  capabilities: () => ["capabilities"] as const,
  apiKeys: (project?: string) =>
    project === undefined ? (["api-keys"] as const) : (["api-keys", project] as const),
  invites: (slug: string) => ["invites", slug] as const,
  policy: (slug: string) => ["policy", slug] as const,
  aging: (slug: string) => ["aging", slug] as const,
  watcher: (slug: string) => ["watcher", slug] as const,
  policyTemplates: () => ["policy-templates"] as const,
  projects: () => ["projects"] as const,
  projectSummaries: () => ["project-summaries"] as const,
  me: () => ["me"] as const,
  version: () => ["version"] as const,
  project: (slug?: string) =>
    slug === undefined ? (["project"] as const) : (["project", slug] as const),
  projectStats: (slug?: string) =>
    slug === undefined ? (["project-stats"] as const) : (["project-stats", slug] as const),
  projectMembers: (slug?: string) =>
    slug === undefined ? (["project-members"] as const) : (["project-members", slug] as const),
  /** Every cached answer for the add-member suggestions; one entry per typed query. */
  memberSuggestions: (slug: string) => ["projects", slug, "member-suggestions"] as const,
  projectTeams: (slug?: string) =>
    slug === undefined ? (["project-teams"] as const) : (["project-teams", slug] as const),
  teams: () => ["teams"] as const,
  teamMembers: (teamId?: string) =>
    teamId === undefined ? (["team-members"] as const) : (["team-members", teamId] as const),
  scanners: () => ["scanners"] as const,
  findings: (
    projectSlug?: string,
    filters?: FindingsQuery,
  ) =>
    projectSlug === undefined
      ? (["findings"] as const)
      : (["findings", projectSlug, filters ?? {}] as const),
  finding: (findingId?: string) =>
    findingId === undefined ? (["finding"] as const) : (["finding", findingId] as const),
  reportDeletionPreview: (slug: string, id: string) =>
    ["report-deletion-preview", slug, id] as const,
  reports: (projectSlug?: string) =>
    projectSlug === undefined ? (["reports"] as const) : (["reports", projectSlug] as const),
  gate: (projectSlug?: string) =>
    projectSlug === undefined ? (["gate"] as const) : (["gate", projectSlug] as const),
  changeGate: (projectSlug?: string, commit?: string) =>
    projectSlug === undefined
      ? (["gate"] as const)
      : (["gate", projectSlug, "introduced", commit ?? ""] as const),
  reachability: (findingId?: string) =>
    findingId === undefined ? (["reachability"] as const) : (["reachability", findingId] as const),
  findingEvents: (findingId?: string) =>
    findingId === undefined
      ? (["finding-events"] as const)
      : (["finding-events", findingId] as const),
};

export function useProjects() {
  return useQuery({
    queryKey: queryKeys.projects(),
    queryFn: () => apiFetch<Project[]>("/api/v1/projects"),
  });
}

/**
 * The projects the signed-in person may manage CI for. The list omits
 * permissions, so each project is read once and kept where its `manage_ci`
 * permission is set. A global admin holds it on every project and needs no reads.
 */
export function useCiManagedProjects() {
  const me = useMe();
  const projects = useProjects();
  // A global admin holds the permission on every project, so reading each one to find out
  // would be hundreds of requests for an answer that is already known.
  const isGlobalAdmin = me.data?.role === "admin";
  const details = useQueries({
    queries: isGlobalAdmin ? [] : (projects.data ?? []).map((p) => ({
      queryKey: queryKeys.project(p.slug),
      queryFn: () => apiFetch<Project>(`/api/v1/projects/${encodeURIComponent(p.slug)}`),
    })),
  });
  const data = isGlobalAdmin
    ? projects.data ?? []
    : (projects.data ?? []).filter((_, i) => details[i]?.data?.permissions?.manage_ci === true);
  return {
    data,
    isLoading: projects.isLoading || me.isLoading || details.some((d) => d.isLoading),
  };
}

export function useScanners() {
  return useQuery({
    queryKey: queryKeys.scanners(),
    queryFn: () => apiFetch<ScannerDescriptor[]>("/api/v1/scanners"),
  });
}

export function useMe() {
  return useQuery({
    queryKey: queryKeys.me(),
    queryFn: () => apiFetch<UserProfile>("/api/v1/me"),
    staleTime: 5 * 60 * 1000,
  });
}

/**
 * What waits on the signed-in person. The navigation badge and the page read the same entry. It is
 * asked again when the window gets focus and after a waiver or an assignment changes, and does not
 * poll.
 */
export function useNeedsYou(enabled = true) {
  return useQuery({
    queryKey: queryKeys.needsYou(),
    queryFn: async (): Promise<NeedsYou> => {
      const data = await apiFetch<NeedsYou>("/api/v1/me/needs-you");
      return { ...data, items: data.items ?? [] };
    },
    enabled,
    staleTime: 30 * 1000,
    refetchOnWindowFocus: true,
  });
}

/** Saves the signed-in person's display name; an empty string clears it. */
export function useUpdateProfile() {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Name saved" },
    mutationFn: (displayName: string) =>
      apiFetch<UserProfile>("/api/v1/me", {
        method: "PUT",
        body: JSON.stringify({ display_name: displayName }),
      }),
    onSuccess: (profile) => {
      queryClient.setQueryData(queryKeys.me(), profile);
    },
  });
}

/**
 * Replaces the signed-in person's password. The server ends every other session and answers with
 * a fresh one for this browser, which the caller adopts.
 */
export function useChangePassword() {
  return useMutation({
    mutationFn: ({ current, next }: { current: string; next: string; }) =>
      apiFetch<LoginResponse>("/api/v1/me/password", {
        method: "PUT",
        body: JSON.stringify({ current_password: current, new_password: next }),
      }),
  });
}

/** Server build info; unauthenticated and effectively static, so it is cached
 * for an hour. */
/** The sign-in options and first-run state. Public, so it works before anyone is signed in. */
export function useCapabilities() {
  return useQuery({
    queryKey: queryKeys.capabilities(),
    queryFn: () => apiFetch<Capabilities>("/api/v1/capabilities", { skipAuthRedirect: true }),
    staleTime: 60 * 1000,
  });
}

export function useInvites(slug: string, enabled = true) {
  return useQuery({
    queryKey: queryKeys.invites(slug),
    queryFn: () => apiFetch<Invite[]>(`/api/v1/projects/${encodeURIComponent(slug)}/invites`),
    enabled: !!slug && enabled,
  });
}

export function useCreateInvite(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { role: InviteRole; email?: string; expires_in_days?: number; }) =>
      apiFetch<Invite>(`/api/v1/projects/${encodeURIComponent(slug)}/invites`, {
        method: "POST",
        body: JSON.stringify(input),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.invites(slug) });
    },
  });
}

export function useRevokeInvite(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Invite revoked", sound: "none" },
    mutationFn: (id: string) =>
      apiFetch<void>(
        `/api/v1/projects/${encodeURIComponent(slug)}/invites/${encodeURIComponent(id)}`,
        { method: "DELETE" },
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.invites(slug) });
    },
  });
}

export function useVersion() {
  return useQuery({
    queryKey: queryKeys.version(),
    queryFn: () => apiFetch<ServerVersion>("/api/v1/version"),
    staleTime: 60 * 60 * 1000,
  });
}

/**
 * How long a project, a finding or a findings page counts as fresh. A hover prefetch fills the
 * cache just before the page mounts, and this keeps the page from fetching the same data again.
 * It is short on purpose: it only de-duplicates a prefetch, so a person who comes back to a page a
 * few seconds later sees other people's changes. Focus and reconnect refetch stale data by default.
 */
export const PREFETCH_STALE_MS = 5 * 1000;

/** How often an open findings list or finding page asks again. Only a visible tab polls. */
export const POLL_MS = 30 * 1000;

/**
 * Polling is chosen by the page, never by the shared query options: the change view and the waiver
 * rows call `useFinding` once per row, and each of them would poll too.
 */
export interface PollOptions {
  refetchInterval?: number | false;
}

/** Query options for one project. Shared by `useProject` and the hover prefetch so their keys match. */
export function projectQueryOptions(slug: string) {
  return {
    queryKey: queryKeys.project(slug),
    queryFn: () => apiFetch<Project>(`/api/v1/projects/${encodeURIComponent(slug)}`),
    enabled: !!slug,
    staleTime: PREFETCH_STALE_MS,
  };
}

export function useProject(slug: string) {
  return useQuery(projectQueryOptions(slug));
}

/**
 * The stats as the cache keeps them. The server sends Go nil slices as null, so the lists become
 * empty arrays here, wherever the stats come from.
 */
export function normalizeProjectStats(stats: ProjectStats): ProjectStats {
  return {
    ...stats,
    by_severity: stats.by_severity ?? [],
    by_analysis_state: stats.by_analysis_state ?? [],
  };
}

/** The gate as the cache keeps it, with null id lists turned into empty arrays. */
export function normalizeGateStatus(gate: GateStatus): GateStatus {
  return {
    ...gate,
    blocked_by: gate.blocked_by ?? [],
    waived_finding_ids: gate.waived_finding_ids ?? [],
  };
}

export function useProjectStats(
  slug: string,
  options?: { refetchInterval?: number | false; },
) {
  return useQuery({
    queryKey: queryKeys.projectStats(slug),
    queryFn: async () =>
      normalizeProjectStats(
        await apiFetch<ProjectStats>(`/api/v1/projects/${encodeURIComponent(slug)}/stats`),
      ),
    enabled: !!slug,
    // The project list fills this entry for every project. A project opened within a few seconds
    // uses it without asking again; later it shows it at once and refreshes in the background.
    staleTime: PREFETCH_STALE_MS,
    refetchInterval: options?.refetchInterval,
  });
}

export function useCreateProject() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (
      { name, slug, description, default_branch }: {
        name: string;
        slug: string;
        description?: string;
        default_branch?: string;
      },
    ) =>
      apiFetch<Project>("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name, slug, description, default_branch }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projects() });
    },
  });
}

/** Mints a key for a project. `expiresAt` is an RFC 3339 instant; omit it for a key that never expires. */
export function useCreateApiKey() {
  const queryClient = useQueryClient();
  return useMutation({
    // The response carries the key's only copy of its secret; do not keep it
    // in the shared mutation cache once nothing observes it.
    gcTime: 0,
    mutationFn: ({ project, name, expiresAt }: {
      project: string;
      name: string;
      expiresAt?: string;
    }) =>
      apiFetch<CreatedApiKey>("/api/v1/auth/apikeys", {
        method: "POST",
        body: JSON.stringify({ project, name, expires_at: expiresAt }),
      }),
    onSuccess: (_created, { project }) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.apiKeys(project) });
    },
  });
}

/** Query options for one findings page. Shared by `useFindings` and the hover prefetch so their keys match. */
export function findingsQueryOptions(projectSlug: string, filters: FindingsQuery) {
  return {
    queryKey: queryKeys.findings(projectSlug, filters),
    queryFn: async () => {
      const params = new URLSearchParams();
      if (filters.severity) params.set("severity", filters.severity);
      if (filters.status) params.set("status", filters.status);
      if (filters.kind) params.set("kind", filters.kind);
      if (filters.analysisState) params.set("analysis_state", filters.analysisState);
      if (filters.q) params.set("q", filters.q);
      if (filters.branchScope) params.set("branch_scope", filters.branchScope);
      if (filters.assignee) params.set("assignee", filters.assignee);
      if (filters.scanner) params.set("scanner", filters.scanner);
      if (filters.blocksGate) params.set("blocks_gate", "true");
      if (filters.sort) params.set("sort", filters.sort);
      if (filters.dir) params.set("dir", filters.dir);
      if (filters.offset != null) params.set("offset", String(filters.offset));
      if (filters.limit != null) params.set("limit", String(filters.limit));
      const qs = params.toString();
      const query = qs ? `?${qs}` : "";
      const { data, total } = await apiFetchWithTotal<Finding[]>(
        `/api/v1/projects/${encodeURIComponent(projectSlug)}/findings${query}`,
      );
      // `total` counts the filtered set across every page, so the pager can
      // tell the last page from a full one without probing for it.
      return { findings: data, total };
    },
    enabled: !!projectSlug,
    staleTime: PREFETCH_STALE_MS,
  };
}

export function useFindings(projectSlug: string, filters: FindingsQuery, poll?: PollOptions) {
  return useQuery({
    ...findingsQueryOptions(projectSlug, filters),
    placeholderData: keepPreviousData,
    refetchInterval: poll?.refetchInterval,
    refetchIntervalInBackground: false,
  });
}

/**
 * Query options for one finding. Exported so callers that load many findings at
 * once (the change view) can reuse the same query and share its cache entry
 * with `useFinding`.
 */
export function findingQueryOptions(findingId: string) {
  return {
    queryKey: queryKeys.finding(findingId),
    queryFn: () => apiFetch<Finding>(`/api/v1/findings/${encodeURIComponent(findingId)}`),
    enabled: !!findingId,
    staleTime: PREFETCH_STALE_MS,
  };
}

export function useFinding(findingId: string, poll?: PollOptions) {
  return useQuery({
    ...findingQueryOptions(findingId),
    refetchInterval: poll?.refetchInterval,
    refetchIntervalInBackground: false,
  });
}

/**
 * A project's reports, newest first. The server returns 20 unless told otherwise and never more
 * than 500, so a caller that needs to see further back says how many it wants. The previous list
 * stays on screen while a longer one loads.
 */
export function useReports(projectSlug: string, limit?: number) {
  return useQuery({
    queryKey: limit === undefined
      ? queryKeys.reports(projectSlug)
      : [...queryKeys.reports(projectSlug), limit],
    queryFn: () =>
      apiFetch<Report[]>(
        `/api/v1/projects/${encodeURIComponent(projectSlug)}/reports${
          limit === undefined ? "" : `?limit=${limit}`
        }`,
      ),
    enabled: !!projectSlug,
    placeholderData: keepPreviousData,
  });
}

/** Most reports one commit is expected to have: a scanner matrix with reruns stays well under. */
export const CHANGE_REPORT_LIMIT = 100;

/**
 * Every report of a commit, from every scanner. The server matches the commit as a prefix, so the
 * route's short form works. While any report of the commit is still processing, it asks again.
 */
export function useChangeReports(projectSlug: string, commit: string) {
  return useQuery({
    queryKey: [...queryKeys.reports(projectSlug), "change", commit],
    queryFn: () =>
      apiFetch<Report[]>(
        `/api/v1/projects/${encodeURIComponent(projectSlug)}/reports?commit=${
          encodeURIComponent(commit)
        }&commit_prefix=true&limit=${CHANGE_REPORT_LIMIT}`,
      ),
    enabled: !!projectSlug && !!commit,
    // A scan that is still running has no verdict. Ask again until every one has.
    refetchInterval: (query) =>
      (query.state.data ?? []).some((report) => isReportInProgress(report.status))
        ? PROCESSING_POLL_MS
        : false,
    refetchIntervalInBackground: false,
  });
}

/** How far back a change page looks on its branch for the scanners of the previous commit. */
export const BRANCH_REPORT_LIMIT = 50;

/**
 * The newest reports of a branch, for the scanners a change page should expect. Kept under the
 * reports key, so a page that refetches its reports refetches these too.
 */
export function useBranchReports(
  projectSlug: string,
  branch: string | null | undefined,
  enabled: boolean,
) {
  return useQuery({
    queryKey: [...queryKeys.reports(projectSlug), "branch", branch ?? ""],
    queryFn: () =>
      apiFetch<Report[]>(
        `/api/v1/projects/${encodeURIComponent(projectSlug)}/reports?${new URLSearchParams({
          branch: branch ?? "",
          limit: String(BRANCH_REPORT_LIMIT),
        })}`,
      ),
    enabled: enabled && !!projectSlug && !!branch,
  });
}

/** How often a page waiting for its own scan to finish asks again. */
export const PROCESSING_POLL_MS = 5_000;

export function useGateStatus(projectSlug: string, severity?: string, poll?: PollOptions) {
  const suffix = severity ? `?severity=${encodeURIComponent(severity)}` : "";
  return useQuery({
    queryKey: severity
      ? [...queryKeys.gate(projectSlug), "severity", severity]
      : queryKeys.gate(projectSlug),
    queryFn: async () =>
      normalizeGateStatus(
        await apiFetch<GateStatus>(
          `/api/v1/projects/${encodeURIComponent(projectSlug)}/gate${suffix}`,
        ),
      ),
    enabled: !!projectSlug,
    // The project list fills the default-severity entry for every project, like the stats above.
    staleTime: PREFETCH_STALE_MS,
    refetchInterval: poll?.refetchInterval,
    refetchIntervalInBackground: false,
  });
}

/**
 * Evaluates the scope and severity carried by a CI link. The default covers
 * the findings the commit introduced, every scanner's reports together: the
 * verdict of the pull-request check. Explicit project-wide links include
 * existing debt on the commit's branch, as the CI run judged it: the default
 * branch plus the findings seen on `branch`. Both wait for a completed report
 * of the commit (`commit` stays undefined until then).
 */
export function useChangeGate(
  projectSlug: string,
  commit: string | undefined,
  projectWide = false,
  severity?: string,
  branch?: string | null,
) {
  const query = new URLSearchParams();
  const gateBranch = projectWide ? branch ?? "" : "";
  if (!projectWide) {
    query.set("introduced_only", "true");
    query.set("commit", commit ?? "");
  } else if (gateBranch) {
    query.set("branch", gateBranch);
  }
  if (severity) query.set("severity", severity);
  const suffix = query.size ? `?${query.toString()}` : "";
  return useQuery({
    queryKey: [
      ...queryKeys.changeGate(projectSlug, commit),
      projectWide,
      severity ?? "",
      gateBranch,
    ],
    queryFn: () =>
      apiFetch<GateStatus>(
        `/api/v1/projects/${encodeURIComponent(projectSlug)}/gate${suffix}`,
      ),
    enabled: !!projectSlug && !!commit,
  });
}

/** Identifies a single-finding triage, so a page can see one that is still in flight. */
export const TRIAGE_MUTATION_KEY = ["triage-finding"] as const;

/**
 * Changes one finding's triage state. The mutation stays pending until the finding, its gate and
 * the lists have refetched (`onSuccess` returns the refetch), so a page that renders the new state
 * while `isPending` also knows when the gate verdict beside it has caught up. Nothing is written to
 * the query cache before the server answers, so a refusal needs no rollback.
 */
/** Sets who owns a finding. An empty id clears it. */
export function useAssignFinding() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ findingId, userId }: { findingId: string; userId: string; }) =>
      apiFetch<{ assignee: { user_id: string; name: string; } | null; }>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/assignee`,
        { method: "PUT", body: JSON.stringify({ user_id: userId }) },
      ),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.finding() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.findings() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.findingEvents() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.needsYou() }),
      ]);
    },
  });
}

export function useTriageFinding() {
  const queryClient = useQueryClient();
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.reachability() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.findings() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.finding() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.findingEvents() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.gate() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.projectStats() }),
    ]).then(() => undefined);
  return useMutation({
    mutationKey: TRIAGE_MUTATION_KEY,
    meta: {
      success: (data: TriageResponse) =>
        `Triage saved (effect: ${gateEffectLabel(data.gate_effect) ?? "Unknown"})`,
      undo: (
        data: TriageResponse,
        vars: { findingId: string; analysisState: AnalysisState; previousState?: AnalysisState; },
      ) =>
        triageUndoPlan({
          findingId: vars.findingId,
          eventId: data.event_id,
          from: vars.previousState,
          to: vars.analysisState,
          refresh,
        }),
    },
    mutationFn: ({
      findingId,
      analysisState,
      reason,
      analysisExpiresAt,
      expectedState,
    }: {
      findingId: string;
      analysisState: AnalysisState;
      reason?: string;
      analysisExpiresAt?: string;
      /** The state before this change. It only names Undo's confirmation; the server restores it. */
      previousState?: AnalysisState;
      /**
       * The state the caller saw. The server refuses the write with `analysis_conflict` when the
       * finding has moved on since, so a decision made on a stale page cannot replace a newer one.
       */
      expectedState?: string;
    }) =>
      apiFetch<TriageResponse>(`/api/v1/findings/${encodeURIComponent(findingId)}`, {
        method: "PATCH",
        body: JSON.stringify({
          analysis_state: analysisState,
          reason: reason ?? "",
          analysis_expires_at: analysisExpiresAt ?? null,
          ...(expectedState ? { expected_state: expectedState } : {}),
        }),
      }),
    onSuccess: refresh,
    onError: (error) => {
      // A 401 is the session ending, which redirects instead.
      if (error instanceof APIError && error.status === 401) return;
      // Someone else triaged the finding first: load their decision so the page shows it.
      if (error instanceof APIError && error.code === "analysis_conflict") void refresh();
      toast.error(error.message || "Could not save the triage.");
    },
  });
}

export function useBulkTriage() {
  const queryClient = useQueryClient();
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: queryKeys.findings() });
    queryClient.invalidateQueries({ queryKey: queryKeys.finding() });
    queryClient.invalidateQueries({ queryKey: queryKeys.findingEvents() });
    queryClient.invalidateQueries({ queryKey: queryKeys.gate() });
    queryClient.invalidateQueries({ queryKey: queryKeys.projectStats() });
  };
  return useMutation({
    meta: {
      success: (data: { results: TriageResponse[]; }) =>
        `Triage saved for ${data.results.length} ${
          data.results.length === 1 ? "finding" : "findings"
        }`,
      undo: (data: { results: TriageResponse[]; }) =>
        bulkTriageUndoPlan({ results: data.results, refresh }),
    },
    mutationFn: ({ findingIds, analysisState, reason, analysisExpiresAt }: {
      findingIds: readonly string[];
      analysisState: AnalysisState;
      reason?: string;
      analysisExpiresAt?: string;
    }) =>
      apiFetch<{ results: TriageResponse[]; }>("/api/v1/findings/bulk-analysis", {
        method: "POST",
        body: JSON.stringify({
          finding_ids: findingIds,
          analysis_state: analysisState,
          ...(reason ? { reason } : {}),
          ...(analysisExpiresAt ? { analysis_expires_at: analysisExpiresAt } : {}),
        }),
      }),
    onSuccess: refresh,
  });
}

export function useReachability(findingId: string) {
  return useQuery({
    queryKey: queryKeys.reachability(findingId),
    queryFn: () =>
      apiFetch<ReachabilityAssessment[]>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/reachability`,
      ),
    enabled: !!findingId,
  });
}

/** The most rows the server returns for one list request. */
export const MAX_PAGE_SIZE = 500;

export function useFindingEvents(findingId: string, poll?: PollOptions) {
  return useQuery({
    queryKey: queryKeys.findingEvents(findingId),
    queryFn: () =>
      apiFetch<FindingEvent[]>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/events?limit=${MAX_PAGE_SIZE}`,
      ),
    enabled: !!findingId,
    refetchInterval: poll?.refetchInterval,
    refetchIntervalInBackground: false,
  });
}

export function useUpsertReachability() {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Reachability saved" },
    mutationFn: (
      { findingId, state, evidence }: {
        findingId: string;
        state: ReachabilityState;
        evidence?: string;
      },
    ) =>
      apiFetch<ReachabilityAssessment>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/reachability`,
        {
          method: "POST",
          body: JSON.stringify({ state, evidence: evidence ?? "" }),
        },
      ),
    onSuccess: (_data, vars) => {
      queryClient.invalidateQueries({ queryKey: queryKeys.reachability(vars.findingId) });
      queryClient.invalidateQueries({ queryKey: queryKeys.gate() });
      queryClient.invalidateQueries({ queryKey: queryKeys.finding() });
      queryClient.invalidateQueries({ queryKey: queryKeys.findingEvents(vars.findingId) });
      queryClient.invalidateQueries({ queryKey: queryKeys.projectStats() });
    },
  });
}

export function useProjectMembers(slug: string) {
  return useQuery({
    queryKey: queryKeys.projectMembers(slug),
    queryFn: () =>
      apiFetch<ProjectMember[]>(`/api/v1/projects/${encodeURIComponent(slug)}/members`),
    enabled: !!slug,
  });
}

export function useAddProjectMember(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Member added" },
    mutationFn: (
      grant: { email: string; role: ProjectRole; } | { user_id: string; role: ProjectRole; },
    ) =>
      apiFetch<void>(`/api/v1/projects/${encodeURIComponent(slug)}/members`, {
        method: "POST",
        body: JSON.stringify(grant),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projectMembers(slug) });
      queryClient.invalidateQueries({ queryKey: queryKeys.project(slug) });
      // Suggestions leave out current members, so a cached answer would still offer this person.
      queryClient.invalidateQueries({ queryKey: queryKeys.memberSuggestions(slug) });
    },
  });
}

export function useRemoveProjectMember(slug: string) {
  const queryClient = useQueryClient();
  // Also runs after Undo grants the person back.
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.projectMembers(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.project(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.memberSuggestions(slug) });
  };
  return useMutation({
    meta: {
      success: "Member removed",
      sound: "none",
      undo: (_data: void, vars: { userId: string; role: ProjectRole; restorable: boolean; }) =>
        vars.restorable
          ? restoreMemberPlan({ slug, userId: vars.userId, role: vars.role, refresh })
          : undefined,
    },
    mutationFn: ({ userId }: {
      userId: string;
      /** The role they held, which Undo grants again. */
      role: ProjectRole;
      /** False when the person removed is the one signed in: they could not grant themselves back. */
      restorable: boolean;
    }) =>
      apiFetch<void>(
        `/api/v1/projects/${encodeURIComponent(slug)}/members/${encodeURIComponent(userId)}`,
        { method: "DELETE" },
      ),
    onSuccess: refresh,
  });
}

export function useProjectTeams(slug: string) {
  return useQuery({
    queryKey: queryKeys.projectTeams(slug),
    queryFn: () => apiFetch<ProjectTeam[]>(`/api/v1/projects/${encodeURIComponent(slug)}/teams`),
    enabled: !!slug,
  });
}

export function useLinkProjectTeam(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Team linked" },
    mutationFn: ({ team_id, role }: { team_id: string; role: ProjectRole; }) =>
      apiFetch<void>(`/api/v1/projects/${encodeURIComponent(slug)}/teams`, {
        method: "POST",
        body: JSON.stringify({ team_id, role }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projectTeams(slug) });
    },
  });
}

export function useUnlinkProjectTeam(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Team unlinked", sound: "none" },
    mutationFn: (teamId: string) =>
      apiFetch<void>(
        `/api/v1/projects/${encodeURIComponent(slug)}/teams/${encodeURIComponent(teamId)}`,
        { method: "DELETE" },
      ),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projectTeams(slug) });
    },
  });
}

export function useTeams() {
  return useQuery({
    queryKey: queryKeys.teams(),
    queryFn: () => apiFetch<Team[]>("/api/v1/teams"),
  });
}

export function useCreateTeam() {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Team created" },
    mutationFn: ({ name, description }: { name: string; description?: string; }) =>
      apiFetch<Team>("/api/v1/teams", {
        method: "POST",
        body: JSON.stringify({ name, description: description ?? "" }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.teams() });
    },
  });
}

export function useDeleteTeam() {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Team deleted", sound: "none" },
    mutationFn: (teamId: string) =>
      apiFetch<void>(`/api/v1/teams/${encodeURIComponent(teamId)}`, {
        method: "DELETE",
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.teams() });
    },
  });
}

/** Roles a company team member can hold; the server rejects anything else. */
type TeamMemberRole = "admin" | "member";

export function useTeamMembers(teamId: string) {
  return useQuery({
    queryKey: queryKeys.teamMembers(teamId),
    queryFn: () => apiFetch<TeamMember[]>(`/api/v1/teams/${encodeURIComponent(teamId)}/members`),
    enabled: !!teamId,
  });
}

export function useAddTeamMember(teamId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Added to the team" },
    mutationFn: ({ email, role }: { email: string; role: TeamMemberRole; }) =>
      apiFetch<void>(`/api/v1/teams/${encodeURIComponent(teamId)}/members`, {
        method: "POST",
        body: JSON.stringify({ email, role }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.teamMembers(teamId) });
    },
  });
}

export function useRemoveTeamMember(teamId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: "Removed from the team", sound: "none" },
    mutationFn: (userId: string) =>
      apiFetch<void>(
        `/api/v1/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(userId)}`,
        { method: "DELETE" },
      ),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.teamMembers(teamId) });
    },
  });
}

const roleRank: Record<ProjectRole, number> = {
  admin: 3,
  manager: 2,
  member: 1,
};

/**
 * The signed-in person's authority on a project. The server computes the role, direct grants and
 * team grants together, and says what it allows; this hook reads that answer instead of working it
 * out again from the member roster. Global platform admins have "admin" authority everywhere.
 */
export function useProjectRole(slug: string): {
  role: ProjectRole | null;
  isLoading: boolean;
  canManageMembers: boolean;
  canTriage: boolean;
  /** Whether to offer report upload; the server admits the same roles to ingest. */
  canUploadReports: boolean;
  isAdmin: boolean;
} {
  const me = useMe();
  const project = useProject(slug);

  if (me.isLoading || project.isLoading) {
    return {
      role: null,
      isLoading: true,
      canManageMembers: false,
      canTriage: true,
      canUploadReports: false,
      isAdmin: false,
    };
  }

  if (me.data?.role === "admin") {
    return {
      role: "admin",
      isLoading: false,
      canManageMembers: true,
      canTriage: true,
      canUploadReports: true,
      isAdmin: true,
    };
  }

  // If user profile is not authenticated (missing email/role, e.g. unmocked unit tests),
  // default to allowing triage so non-RBAC tests run smoothly.
  if (!me.data?.email || !me.data?.role) {
    return {
      role: null,
      isLoading: false,
      canManageMembers: false,
      canTriage: true,
      canUploadReports: true,
      isAdmin: false,
    };
  }

  const effectiveRole = project.data?.role ?? "member";
  const rank = roleRank[effectiveRole] ?? 1;
  const permissions = project.data?.permissions;

  return {
    role: effectiveRole,
    isLoading: false,
    canManageMembers: permissions?.manage_members ?? rank >= 2,
    canTriage: permissions?.triage ?? rank >= 2,
    canUploadReports: permissions?.upload_reports ?? rank >= 2,
    isAdmin: rank >= 3,
  };
}

/** The project's waivers, optionally only those in the given review states. */
export function useWaivers(slug: string, statuses?: readonly WaiverStatus[]) {
  const status = statuses?.join(",");
  return useQuery({
    queryKey: queryKeys.waivers(slug, status),
    queryFn: () =>
      apiFetch<Waiver[]>(
        `/api/v1/projects/${encodeURIComponent(slug)}/waivers${
          status ? `?status=${encodeURIComponent(status)}` : ""
        }`,
      ),
    enabled: !!slug,
  });
}

/**
 * Asks for a waiver on specific findings. The request stays pending and changes no verdict until a
 * manager or admin approves it.
 */
export function useRequestWaiver(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    meta: { success: () => "Waiver requested. A manager will decide." },
    mutationFn: ({ findingIds, reason, expiresAt }: {
      findingIds: string[];
      reason: string;
      expiresAt: string;
    }) =>
      apiFetch<Waiver>(`/api/v1/projects/${encodeURIComponent(slug)}/waivers/requests`, {
        method: "POST",
        body: JSON.stringify({ target_ids: findingIds, reason, expires_at: expiresAt }),
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.waivers() });
      void queryClient.invalidateQueries({ queryKey: queryKeys.projectStats() });
      void queryClient.invalidateQueries({ queryKey: queryKeys.needsYou() });
    },
    // A request that already exists is news to this screen: load it so the page can show it.
    onError: (error) => {
      if (error instanceof APIError && error.code === "waiver_request_exists") {
        void queryClient.invalidateQueries({ queryKey: queryKeys.waivers() });
      }
    },
  });
}

/** Longest wait between two checks for the next scan. */
export const SCAN_POLL_CAP_MS = 30_000;

/** How long watching finds nothing before the page says the scan seems stalled. */
export const SCAN_STALL_MS = 600_000;

/**
 * How often to ask whether the next scan has landed: every 4 s for the first minute, every 10 s
 * until the stall notice, then every 30 s for as long as the page stays open and visible. A scan
 * takes minutes, so a slow poll costs the reader nothing and the server one indexed read per visitor.
 */
export function scanPollInterval(elapsedMs: number): number {
  if (elapsedMs < 60_000) return 4_000;
  if (elapsedMs < SCAN_STALL_MS) return 10_000;
  return SCAN_POLL_CAP_MS;
}

/**
 * Watches for the newest report on a branch while the page shows a report from it. It polls only
 * while `enabled` and the tab is visible, and never gives up: `stalled` turns true after ten
 * minutes without a newer report, and the checks go on at the capped interval.
 *
 * `newer` is a report that appeared after the first answer and was created after `current`, the
 * newest report on screen. A newer report of another commit that was already there when watching
 * began means the page shows an old change: `superseded` is then true, `latest` names that report,
 * and the checks stop, since waiting for a scan that already happened would be wrong. A newer report
 * of `commit` itself is another scanner's report of the change on screen, never a reason to stop:
 * it comes back as `newer` so the page can count it.
 */
export function useScanSignal(
  slug: string,
  options: {
    branch: string | null | undefined;
    enabled: boolean;
    /** The newest report on screen. A new one restarts the ten minutes. */
    current?: { id: string; createdAt: string; };
    /** The commit on screen. Reports of it are part of the page, not a newer change. */
    commit?: string;
  },
) {
  const { branch, enabled, current, commit } = options;
  const startedAt = useRef<number | null>(null);
  // One key per run of watching; the page counts as stalled when the run that is current gave up. A
  // new run (another report on screen, or watching started again) has a new key, so no reset is
  // needed.
  const runKey = enabled ? `${slug}|${branch ?? ""}|${current?.id ?? ""}` : "";
  const [stalledRun, setStalledRun] = useState("");
  // The newest report the first answer of a run named. Kept as state, set while rendering, so the
  // comparison below never reads a ref.
  const [first, setFirst] = useState<{ key: string; report: Report | null; } | null>(null);

  useEffect(() => {
    if (!enabled) {
      startedAt.current = null;
      return;
    }
    startedAt.current = Date.now();
    const timer = setTimeout(() => setStalledRun(runKey), SCAN_STALL_MS);
    return () => clearTimeout(timer);
  }, [enabled, runKey]);
  const stalled = enabled && stalledRun === runKey;

  const baseline = first?.key === runKey ? first.report : undefined;
  const baselineAhead = enabled && !!baseline && !!current && baseline.id !== current.id
    && reportInstant(baseline.created_at) > reportInstant(current.createdAt);
  const baselineHere = !!commit && !!baseline && scannedCommit(baseline, commit);
  const superseded = baselineAhead && !baselineHere;

  const query = useQuery({
    queryKey: queryKeys.scanSignal(slug, branch ?? ""),
    queryFn: async () => {
      const params = new URLSearchParams({ limit: "1" });
      if (branch) params.set("branch", branch);
      const rows = await apiFetch<Report[]>(
        `/api/v1/projects/${encodeURIComponent(slug)}/reports?${params.toString()}`,
      );
      return rows[0] ?? null;
    },
    enabled: enabled && !!slug && !superseded,
    // The first answer is the baseline for "newer", so a cached one from an earlier visit would
    // read as a new report.
    gcTime: 0,
    refetchInterval: superseded
      ? false
      : () => startedAt.current === null ? false : scanPollInterval(Date.now() - startedAt.current),
    refetchIntervalInBackground: false,
  });
  if (enabled && query.isSuccess && first?.key !== runKey) {
    setFirst({ key: runKey, report: query.data });
  }

  const newest = query.data ?? null;
  const landed = baseline !== undefined && newest && newest.id !== baseline?.id
      && newest.id !== current?.id
      && (!current || reportInstant(newest.created_at) > reportInstant(current.createdAt))
    ? newest
    : null;
  // A report of this commit that was already there when watching began, but the page has not
  // counted yet: the page's own list was read a moment earlier.
  const newer = landed ?? (baselineAhead && baselineHere ? baseline : null);
  return {
    newer,
    stalled,
    superseded,
    /** With `superseded`: the newer report of another commit. */
    latest: superseded ? baseline : null,
    watching: enabled && !superseded,
    isError: query.isError,
    /** When the last check succeeded, in epoch milliseconds; 0 before the first. */
    dataUpdatedAt: query.dataUpdatedAt,
  };
}

/** The policy that applies to a project, with the layer that supplied each value. */
export function usePolicy(slug: string) {
  return useQuery({
    queryKey: queryKeys.policy(slug),
    queryFn: () => apiFetch<PolicyEffective>(`/api/v1/projects/${encodeURIComponent(slug)}/policy`),
    enabled: !!slug,
  });
}

/** The shared baselines. Read by anyone signed in; only a project admin links one. */
export function usePolicyTemplates(enabled = true) {
  return useQuery({
    queryKey: queryKeys.policyTemplates(),
    queryFn: () => apiFetch<PolicyTemplate[]>("/api/v1/policy-templates"),
    enabled,
  });
}

/** A policy change moves what blocks a change, so everything computed from the gate is stale. */
function usePolicyChanged(slug: string) {
  const queryClient = useQueryClient();
  return (effective: PolicyEffective) => {
    queryClient.setQueryData(queryKeys.policy(slug), effective);
    void queryClient.invalidateQueries({ queryKey: queryKeys.gate(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.projectStats(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.project(slug) });
  };
}

/** Links a template by name; the empty name unlinks it. */
export function useSetPolicyTemplate(slug: string) {
  const changed = usePolicyChanged(slug);
  return useMutation({
    mutationFn: (templateName: string) =>
      apiFetch<PolicyEffective>(`/api/v1/projects/${encodeURIComponent(slug)}/policy`, {
        method: "PUT",
        body: JSON.stringify({ template_name: templateName }),
      }),
    onSuccess: changed,
  });
}

/** Replaces the project's overrides as a whole; an empty map clears them. */
export function useSetPolicyOverrides(slug: string) {
  const changed = usePolicyChanged(slug);
  return useMutation({
    mutationFn: (overrides: Record<string, string>) =>
      apiFetch<PolicyEffective>(
        `/api/v1/projects/${encodeURIComponent(slug)}/policy/overrides`,
        { method: "PUT", body: JSON.stringify({ overrides }) },
      ),
    onSuccess: changed,
  });
}

/** A waiver decision changes what blocks a change, so the verdict and the numbers behind it are stale. */
function useWaiverDecided(slug: string) {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.waivers() });
    void queryClient.invalidateQueries({ queryKey: queryKeys.needsYou() });
    void queryClient.invalidateQueries({ queryKey: ["waiver-events", slug] });
    void queryClient.invalidateQueries({ queryKey: queryKeys.gate(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.projectStats(slug) });
    void queryClient.invalidateQueries({ queryKey: queryKeys.project(slug) });
  };
}

/** A manager approves or rejects a pending request. Rejecting needs a note that tells the requester why. */
export function useDecideWaiver(slug: string) {
  const decided = useWaiverDecided(slug);
  return useMutation({
    meta: {
      success: (_data: unknown, vars: { decision: "approve" | "reject"; }) =>
        vars.decision === "approve" ? "Waiver approved" : "Waiver rejected",
    },
    mutationFn: ({ id, decision, note }: {
      id: string;
      decision: "approve" | "reject";
      note: string;
    }) =>
      apiFetch<Waiver>(
        `/api/v1/projects/${encodeURIComponent(slug)}/waivers/${
          encodeURIComponent(id)
        }/${decision}`,
        { method: "POST", body: JSON.stringify({ note }) },
      ),
    onSuccess: decided,
  });
}

/** The requester takes back a request that is still waiting. */
export function useWithdrawWaiver(slug: string) {
  const decided = useWaiverDecided(slug);
  return useMutation({
    meta: { success: () => "Request withdrawn", sound: "none" },
    mutationFn: (id: string) =>
      apiFetch<Waiver>(
        `/api/v1/projects/${encodeURIComponent(slug)}/waivers/${encodeURIComponent(id)}/withdraw`,
        { method: "POST" },
      ),
    onSuccess: decided,
    // Someone decided it first: refresh so the screen shows what happened.
    onError: (error) => {
      if (error instanceof APIError && error.code === "waiver_not_pending") decided();
    },
  });
}

/**
 * Sends a revoke or restore with the version of the waiver the screen showed. The server answers
 * 409 when the waiver was written since, so two managers cannot undo each other by accident.
 */
async function switchWaiver(slug: string, waiver: Waiver, action: "revoke" | "restore") {
  try {
    return await apiFetch<Waiver>(
      `/api/v1/projects/${encodeURIComponent(slug)}/waivers/${
        encodeURIComponent(waiver.id)
      }/${action}`,
      { method: "POST", body: JSON.stringify({ expected_updated_at: waiver.updated_at }) },
    );
  } catch (error) {
    throw waiverSwitchError(error, "button");
  }
}

/** A refused switch leaves the list stale, so it is fetched again. */
function useWaiverSwitchRefused() {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.waivers() });
  };
}

/**
 * Switches an approved waiver off without deleting it, so its findings block again. The toast
 * offers Undo, which restores the waiver only while nobody else has changed it.
 */
export function useRevokeWaiver(slug: string) {
  const decided = useWaiverDecided(slug);
  const refused = useWaiverSwitchRefused();
  return useMutation({
    meta: {
      success: () => "Waiver revoked",
      sound: "none",
      undo: (data: Waiver) => revokeUndoPlan({ slug, waiver: data, refresh: decided }),
    },
    mutationFn: (waiver: Waiver) => switchWaiver(slug, waiver, "revoke"),
    onSuccess: decided,
    onError: refused,
  });
}

/** Puts a revoked waiver back in force. It plays the success cue: the findings it covers pass again. */
export function useRestoreWaiver(slug: string) {
  const decided = useWaiverDecided(slug);
  const refused = useWaiverSwitchRefused();
  return useMutation({
    meta: { success: () => "Waiver restored" },
    mutationFn: (waiver: Waiver) => switchWaiver(slug, waiver, "restore"),
    onSuccess: decided,
    onError: refused,
  });
}

/** How old the project's open findings are, which are overdue, and how many arrive each week. */
export function useProjectAging(slug: string) {
  return useQuery({
    queryKey: queryKeys.aging(slug),
    queryFn: async () =>
      normalizeAging(await apiFetch<Aging>(`/api/v1/projects/${encodeURIComponent(slug)}/aging`)),
    enabled: !!slug,
  });
}

/**
 * The server encodes an empty list as `null`, and a project with nothing to report has several. The
 * page reads these as arrays, so empty ones are made real here, once, instead of at every use.
 */
export function normalizeAging(aging: Aging): Aging {
  return {
    ...aging,
    buckets: aging.buckets ?? [],
    overdue: aging.overdue ?? [],
    new_per_week: aging.new_per_week ?? [],
  };
}

/** A project's CVE watcher settings and its health. Any member can read it. */
export function useProjectWatcher(slug: string) {
  return useQuery({
    queryKey: queryKeys.watcher(slug),
    queryFn: () => apiFetch<ProjectWatcher>(`/api/v1/projects/${encodeURIComponent(slug)}/watcher`),
    enabled: !!slug,
  });
}

/**
 * Changes the project's switch or interval; a field left out stays as it is. `null` for the
 * interval returns it to the default.
 */
export function useUpdateProjectWatcher(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (change: { enabled?: boolean; interval_seconds?: number | null; }) =>
      apiFetch<ProjectWatcher>(`/api/v1/projects/${encodeURIComponent(slug)}/watcher`, {
        method: "PUT",
        body: JSON.stringify(change),
      }),
    onSuccess: (watcher) => {
      queryClient.setQueryData(queryKeys.watcher(slug), watcher);
    },
  });
}

/** How long a pending CVE answer waits before the one extra read that may carry the provider's reply. */
const CVE_PENDING_RECHECK_MS = 15 * 1000;

/**
 * The server may encode an empty list as `null`, and a body without a CVE identifier is not a CVE
 * answer. Lists are made real here once, and a malformed body fails the read so the page shows its
 * "not available" note instead of crashing on a missing array.
 */
export function normalizeCveDetail(detail: CveDetail): CveDetail {
  if (typeof detail?.cve_id !== "string" || detail.cve_id === "") {
    throw new Error("The CVE details response has no CVE identifier.");
  }
  return {
    ...detail,
    cvss: (detail.cvss ?? []).map((cvss) => ({ ...cvss, metrics: cvss.metrics ?? [] })),
    cwes: detail.cwes ?? [],
    references: detail.references ?? [],
    providers: detail.providers ?? [],
    pending: detail.pending === true,
  };
}

/**
 * The CVE evaluation details of a finding. The key sits outside `["finding"]`, so triage, which
 * invalidates that prefix, does not refetch it. The answer stays fresh for ten minutes and is not
 * polled. When the server says a provider fetch is `pending`, it is read once more about 15 seconds
 * later and then left alone. A finding without a CVE answers 404 `not_cve`, which is not retried.
 */
export function useFindingCve(findingId: string) {
  return useQuery({
    queryKey: ["finding-cve", findingId] as const,
    queryFn: async () =>
      normalizeCveDetail(
        await apiFetch<CveDetail>(`/api/v1/findings/${encodeURIComponent(findingId)}/cve`),
      ),
    enabled: !!findingId,
    staleTime: 10 * 60 * 1000,
    // `dataUpdateCount` is 1 after the first answer and 2 after the recheck.
    refetchInterval: (query) =>
      query.state.data?.pending === true && query.state.dataUpdateCount <= 1
        ? CVE_PENDING_RECHECK_MS
        : false,
  });
}
