import { POLL_MS, useGateStatus, useProject, useProjectRole, useProjectStats } from "@/api/hooks";
import { InfoTip } from "@/components/InfoTip";
import { INLINE_LINK } from "@/components/inlineLink";
import { ReportFreshness } from "@/components/ReportFreshness";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { Skeleton } from "@/components/ui/skeleton";
import { VerdictBadge } from "@/components/VerdictBadge";
import { SEVERITIES, severityLabel } from "@/lib/enums";
import { BLOCKS_GATE_QUERY, NEEDS_TRIAGE_QUERY } from "@/lib/findingViews";
import { pluralize } from "@/lib/format";
import {
  blockerCount,
  degradedMessage,
  isDegraded,
  projectVerdict,
  triageBuckets,
  type Verdict,
} from "@/lib/verdict";
import { Link } from "react-router-dom";

/** Plain-language verdict line; unknown is resolved before this point. */
function verdictSentence(verdict: Verdict, blockers: number): string {
  switch (verdict) {
    case "would_block":
      return blockers === 1
        ? "1 finding would block this project, and CI is not failing"
        : `${blockers} findings would block this project, and CI is not failing`;
    case "blocked":
      return `${pluralize(blockers, "finding")} ${
        blockers === 1 ? "blocks" : "block"
      } this project`;
    case "passing":
      return "Nothing blocks this project";
    case "no_scans":
      return "No scans yet";
    case "unknown":
      return "";
  }
}

/**
 * Project header band: verdict, policy floor, last scan and finding counters.
 *
 * The container reserves the same vertical rhythm while the gate and stats
 * load, so the tab nav below never jumps when the verdict resolves.
 */
export function VerdictBand({ slug }: { readonly slug: string; }) {
  const gateQuery = useGateStatus(slug, undefined, { refetchInterval: POLL_MS });
  const statsQuery = useProjectStats(slug, { refetchInterval: POLL_MS });
  const { data: project } = useProject(slug);
  const { canUploadReports, isAdmin, isLoading: roleLoading } = useProjectRole(slug);

  const gate = gateQuery.data;
  const stats = statsQuery.data;
  const verdict = projectVerdict({ gate, stats });
  // The setup page and its API keys are for whoever the server lets manage CI on this project.
  const canManageCI = project?.permissions?.manage_ci === true;
  const blockers = blockerCount(gate);
  const waived = gate?.waived_count ?? 0;
  const pendingWaivers = stats?.pending_waiver_count ?? 0;
  const expiringWaivers = stats?.expiring_waiver_count ?? 0;
  const unrated = gate?.unrated_count ?? 0;
  const onlyOnChangeBranches = stats?.only_on_change_branches_count ?? 0;
  const policy = gate?.policy;
  // Without a default branch, a branch whose reports name no base counts toward this verdict, so
  // the number can include findings only a pull request has. Say so once something was scanned.
  const noDefaultBranch = project !== undefined && !project.default_branch?.trim()
    && verdict !== "no_scans" && verdict !== "unknown";

  // A failed request never delivers data, so `unknown` must not animate a
  // skeleton forever: an errored, still-empty query is the error state.
  const gateFailed = gateQuery.isError && gate === undefined;
  const statsFailed = statsQuery.isError && stats === undefined;
  const gatePending = gateQuery.isPending && gate === undefined;
  const statsPending = statsQuery.isPending && stats === undefined;

  if (gateFailed || statsFailed) {
    return (
      <section aria-label="Gate verdict" className="rounded-lg border p-4">
        <div className="flex flex-wrap items-center gap-2">
          <VerdictBadge verdict="unknown" />
          <p role="alert">{"Couldn't load the verdict."}</p>
          <button
            type="button"
            className={`${INLINE_LINK} text-body`}
            onClick={() => {
              if (gateQuery.isError) void gateQuery.refetch();
              if (statsQuery.isError) void statsQuery.refetch();
            }}
          >
            Retry
          </button>
        </div>
      </section>
    );
  }

  // Only a query that is still pending without an error earns the skeleton.
  if (verdict === "unknown" && (gatePending || statsPending)) {
    return (
      <section aria-label="Gate verdict" aria-busy="true" className="rounded-lg border p-4">
        <div className="flex items-center gap-2">
          <VerdictBadge verdict="unknown" />
          <Skeleton className="h-4 w-48 rounded" />
        </div>
        <Skeleton className="mt-2 h-4 w-72 max-w-full rounded" />
        <div className="mt-3 flex gap-2">
          <Skeleton className="h-5 w-16 rounded" />
          <Skeleton className="h-5 w-16 rounded" />
          <Skeleton className="h-5 w-16 rounded" />
        </div>
      </section>
    );
  }

  const severityCounts = new Map((stats?.by_severity ?? []).map((s) => [s.severity, s.count]));
  const severityChips = SEVERITIES
    .map((severity) => ({ severity, count: severityCounts.get(severity) ?? 0 }))
    .filter(({ count }) => count > 0);

  const buckets = triageBuckets(stats?.by_analysis_state);
  const triageCounts = buckets
    ? [
      { label: "Needs triage", count: buckets.needsTriage },
      { label: "Exploitable", count: buckets.exploitable },
      { label: "Dismissed", count: buckets.dismissed },
    ].filter(({ count }) => count > 0)
    : [];
  const hasCounters = severityChips.length > 0 || triageCounts.length > 0;

  return (
    <section aria-label="Gate verdict" className="rounded-lg border p-4">
      {isDegraded(stats) && (
        <p
          role="alert"
          className="border-destructive text-destructive mb-3 rounded border px-3 py-2 text-body"
        >
          {degradedMessage(stats)}
        </p>
      )}

      {(gateQuery.isRefetchError || statsQuery.isRefetchError) && (
        <p role="alert" className="text-destructive mb-3 text-body">
          Could not refresh project data. Showing the last fetched data.{" "}
          <button
            type="button"
            className={INLINE_LINK}
            onClick={() => {
              void gateQuery.refetch();
              void statsQuery.refetch();
            }}
          >
            Retry project data
          </button>
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <VerdictBadge verdict={verdict} />
        <p role="status" className="tabular-nums">
          {/* The count opens the list of exactly those findings, so "2 block" is never a dead end. */}
          {blockers > 0 && (verdict === "blocked" || verdict === "would_block")
            ? (
              <Link to={`/${slug}/findings?${BLOCKS_GATE_QUERY}`} className={INLINE_LINK}>
                {verdictSentence(verdict, blockers)}
              </Link>
            )
            : verdictSentence(verdict, blockers)}
        </p>
        {waived > 0 && (
          <span className="text-muted-foreground text-body tabular-nums">· {waived} waived</span>
        )}
        {onlyOnChangeBranches > 0 && (
          <Link
            to={`/${slug}/findings?branch_scope=change`}
            className={`${INLINE_LINK} text-muted-foreground text-body tabular-nums`}
          >
            · {onlyOnChangeBranches} only on unmerged branches
          </Link>
        )}
        {canManageCI && (
          <Link
            to={`/${slug}/setup`}
            className="text-muted-foreground hover:text-foreground ml-auto text-meta"
          >
            CI setup
          </Link>
        )}
      </div>

      {(pendingWaivers > 0 || expiringWaivers > 0) && (
        <p className="mt-1 text-body">
          <Link to={`/${slug}/waivers`} className={INLINE_LINK}>
            {[
              pendingWaivers > 0
              && `${pluralize(pendingWaivers, "waiver request")} waiting for a decision`,
              expiringWaivers > 0 && `${pluralize(expiringWaivers, "waiver")} ending within a week`,
            ].filter(Boolean).join(" · ")}
          </Link>
        </p>
      )}

      {unrated > 0 && (
        <p className="text-sev-medium-fg mt-1 text-body">
          <Link to={`/${slug}/findings?severity=unknown`} className={INLINE_LINK}>
            {unrated} {unrated === 1 ? "finding has" : "findings have"} no severity
          </Link>
          , so the gate does not judge {unrated === 1 ? "it" : "them"}. Review{" "}
          {unrated === 1 ? "it" : "them"}, or block {unrated === 1 ? "it" : "them"} in{" "}
          <Link to={`/${slug}/policy`} className={INLINE_LINK}>Policy</Link>.
        </p>
      )}

      {noDefaultBranch && (
        <p className="text-sev-medium-fg mt-1 text-body">
          No default branch is set, so a pull request branch can count toward this verdict. {isAdmin
            ? (
              <Link to={`/${slug}/settings`} className={INLINE_LINK}>
                Set the default branch in Settings
              </Link>
            )
            : "A project admin can set it in Settings."}
        </p>
      )}

      {policy && (
        <p className="text-muted-foreground mt-1 text-body">
          Floor: {policy.severity_floor} ({policy.severity_source})
          <InfoTip term="severityFloor" className="ml-1" />
        </p>
      )}
      <ReportFreshness
        latest={stats?.latest_report}
        latestCompleted={stats?.latest_completed_report}
      />

      {verdict === "no_scans" && !roleLoading && !canUploadReports && (
        <p className="text-muted-foreground mt-2 text-body">
          A project manager or admin can upload a report or connect CI.
        </p>
      )}
      {verdict === "no_scans" && canUploadReports && (
        <p className="text-muted-foreground mt-2 text-body">
          Upload a report or send one from CI.{" "}
          <Link
            to={`/${slug}/reports/upload`}
            className={INLINE_LINK}
          >
            Upload a report
          </Link>
          {canManageCI && (
            <>
              {" · "}
              <Link
                to={`/${slug}/setup`}
                className={INLINE_LINK}
              >
                Set up CI
              </Link>
            </>
          )}
        </p>
      )}

      {hasCounters && (
        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
          {severityChips.map(({ severity, count }) => (
            <Link
              key={severity}
              to={`/${slug}/findings?severity=${severity}`}
              aria-label={`${severityLabel(severity)} ${pluralize(count, "finding")}`}
              className="inline-flex items-center gap-1"
            >
              <SeverityBadge severity={severity} />
              {/* A real space, so the visible text reads "High 2" rather than "High2". */}{" "}
              <span className="text-body">{count}</span>
            </Link>
          ))}
          {triageCounts.map(({ label, count }) =>
            label === "Needs triage"
              ? (
                <Link
                  key={label}
                  to={`/${slug}/findings?${NEEDS_TRIAGE_QUERY}`}
                  className={`${INLINE_LINK} inline-flex min-h-8 items-center text-body`}
                >
                  {label} {count}
                </Link>
              )
              : (
                <span key={label} className="text-muted-foreground text-body">
                  {label} {count}
                </span>
              )
          )}
        </div>
      )}
    </section>
  );
}
