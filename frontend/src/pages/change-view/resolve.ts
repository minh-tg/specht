import { reportInstant, scannedCommit } from "@/lib/commit";
import { reportToolLabel } from "@/lib/reportTool";
import { isReportInProgress } from "@/lib/verdict";
import type { FindingLocation, FindingRemediation, FindingSuggestion, Report } from "@/types/api";

/** Shortest commit prefix the change route accepts and renders. */
export const SHORT_COMMIT_LENGTH = 7;

/** The 7-character form of a commit used in headings and links. */
export function shortCommit(commit: string): string {
  return commit.slice(0, SHORT_COMMIT_LENGTH);
}

/** What the reports of one commit say, scanner by scanner. */
export interface CommitScans {
  /** The full SHA the commit in the route resolved to. */
  readonly sha: string;
  /** Every report of that SHA, newest first. */
  readonly reports: readonly Report[];
  /** The report the header takes its links from: the one a CI link named, else the newest. */
  readonly focus: Report;
  /** The newest report of each scanner, by scanner name. */
  readonly latest: readonly Report[];
  /** At least one report completed, so the commit has a verdict. */
  readonly judged: boolean;
  /** Scanners with a scan of the commit still being processed, one scan per target. */
  readonly running: readonly string[];
  /** Scanners with a scan of the commit that failed, one scan per target. Their findings are not counted. */
  readonly failed: readonly string[];
}

/**
 * The scans of the commit a change page is about. Every scanner's reports count: the verdict is
 * the commit's, the same one the pull-request check gives, so it does not depend on which CI step
 * a reader followed. A `reportId` only picks the SHA (when the route's prefix matches more than
 * one) and the report the header links from. A commit prefix is matched case-insensitively and
 * the newest matching report picks the SHA. Null when no report matches.
 */
export function commitScans(
  reports: readonly Report[] | undefined,
  commit: string,
  reportId?: string | null,
): CommitScans | null {
  const matching = (reports ?? []).filter((report) => scannedCommit(report, commit));
  if (matching.length === 0) return null;
  const ordered = [...matching].sort(newestFirst);
  const named = reportId ? ordered.find((report) => report.id === reportId) : undefined;
  const sha = (named ?? ordered[0]).commit_sha?.toLowerCase() ?? "";
  const own = ordered.filter((report) => report.commit_sha?.toLowerCase() === sha);

  const byScanner = new Map<string, Report>();
  for (const report of own) {
    const name = reportToolLabel(report);
    if (!byScanner.has(name)) byScanner.set(name, report);
  }
  const latest = [...byScanner.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, report]) => report);
  // A scanner can scan several targets of one commit, such as two images. Each target is judged by
  // its own newest report, so a failed or running scan of one target is not hidden by a clean
  // scan of another.
  const byTarget = new Map<string, Report>();
  for (const report of own) {
    const key = `${reportToolLabel(report)}\u0000${report.scan_target ?? ""}`;
    if (!byTarget.has(key)) byTarget.set(key, report);
  }
  const names = (keep: (report: Report) => boolean) =>
    [...new Set([...byTarget.values()].filter(keep).map((report) => reportToolLabel(report)))]
      .sort((a, b) => a.localeCompare(b));

  return {
    sha,
    reports: own,
    focus: named ?? own[0],
    latest,
    judged: own.some((report) => report.status === "completed"),
    running: names((report) => isReportInProgress(report.status)),
    failed: names((report) => report.status === "failed"),
  };
}

/**
 * Scanners that reported on the branch's previous scanned commit but have sent nothing for this one:
 * their CI step most likely has not finished. The previous commit is the one whose first report on
 * the branch came last before this commit's first report, and each of its reports counts whenever
 * it landed: a slow scanner of the previous push that reports after this commit's first scan still
 * runs on this branch. Only the commit just before counts, so a scanner taken out of the pipeline
 * drops off after one push. Empty for the first commit of a branch.
 */
export function missingScanners(
  branchReports: readonly Report[] | undefined,
  scans: CommitScans,
): string[] {
  const start = firstReportOf(scans);
  let previous: string | undefined;
  let previousAt = Number.NEGATIVE_INFINITY;
  for (const [sha, at] of firstReportedAt(branchReports)) {
    if (sha === scans.sha || at >= start) continue;
    if (previous === undefined || at > previousAt || (at === previousAt && sha > previous)) {
      previous = sha;
      previousAt = at;
    }
  }
  if (!previous) return [];
  const here = new Set(scans.reports.map((report) => reportToolLabel(report)));
  const expected = new Set(
    (branchReports ?? [])
      .filter((report) => report.commit_sha?.toLowerCase() === previous)
      .map((report) => reportToolLabel(report)),
  );
  return [...expected].filter((name) => !here.has(name)).sort((a, b) => a.localeCompare(b));
}

/**
 * Whether the branch had a report of `commit` before the first report of the commit on screen, so
 * `commit` is an earlier commit of the branch, such as one whose CI was re-run. False when the
 * branch's reports have not loaded or hold no such report: they are only the newest ones, so a
 * commit from long ago can be missing from them.
 */
export function reportedBefore(
  branchReports: readonly Report[] | undefined,
  scans: CommitScans,
  commit: string,
): boolean {
  const at = firstReportedAt(branchReports).get(commit.toLowerCase());
  return at !== undefined && at < firstReportOf(scans);
}

/** When the oldest report of the commit on screen was created, as epoch milliseconds. */
function firstReportOf(scans: CommitScans): number {
  return Math.min(...scans.reports.map((report) => reportInstant(report.created_at)));
}

/**
 * When each commit in a list of reports was first reported, as epoch milliseconds by lower-case
 * SHA. On a branch this follows the order the commits were first scanned in, which a late or re-run
 * report of an older commit does not change.
 */
function firstReportedAt(reports: readonly Report[] | undefined): Map<string, number> {
  const firsts = new Map<string, number>();
  for (const report of reports ?? []) {
    const sha = report.commit_sha?.toLowerCase();
    if (!sha) continue;
    const at = reportInstant(report.created_at);
    const known = firsts.get(sha);
    if (known === undefined || at < known) firsts.set(sha, at);
  }
  return firsts;
}

/** Newest report first by the instant it was created, then by id so equal times keep one order. */
function newestFirst(a: Report, b: Report): number {
  const at = reportInstant(a.created_at);
  const bt = reportInstant(b.created_at);
  if (at !== bt) return at < bt ? 1 : -1;
  if (a.id === b.id) return 0;
  return a.id < b.id ? 1 : -1;
}

/**
 * One line naming where a finding sits: `file:start_line`, then a resource, then
 * the scanner's free-form summary. Null when the location carries nothing.
 */
export function locationLine(location?: FindingLocation): string | null {
  if (location?.file) {
    return location.start_line != null ? `${location.file}:${location.start_line}` : location.file;
  }
  if (location?.resource) return location.resource;
  if (location?.summary) return location.summary;
  return null;
}

/**
 * Whether a suggestion is an actual fix. When the scanner supplied nothing usable, the server
 * still sends one suggestion (action "review", the file or package as its target) and marks it
 * `fallback`. That is a pointer to where to look, not a fix, so it must not be shown as the thing
 * to do or copied as one.
 */
export function isRealFix(suggestion?: FindingSuggestion): suggestion is FindingSuggestion {
  return !!suggestion && !suggestion.fallback;
}

/**
 * One actionable line for a finding: the first line of the scanner's fix summary, else the
 * reviewable suggestion's action and target. Null when the scanner supplied no fix (including when
 * the summary is only the server's fallback label or the suggestion is the server's generic
 * "review" fallback), so the caller can say so plainly instead of showing a made-up instruction.
 */
export function fixAction(
  finding: { remediation?: FindingRemediation; suggestion?: FindingSuggestion; },
): string | null {
  // `fallback` marks text the server wrote because the scanner supplied nothing; it is a label,
  // not advice, so it must not be offered as the thing to do.
  const summary = finding.remediation?.fallback ? undefined : finding.remediation?.summary;
  if (summary) {
    const first = summary.split("\n")[0].trim();
    if (first) return first;
  }
  if (isRealFix(finding.suggestion)) {
    const { action, target } = finding.suggestion;
    return target ? `${action} ${target}` : action;
  }
  return null;
}

/**
 * The fix as a sentence: the scanner's text as written, except that a suggestion such as
 * "review src/db.ts" starts with a capital. Null when there is no fix to offer.
 */
export function fixSentence(
  finding: { remediation?: FindingRemediation; suggestion?: FindingSuggestion; },
): string | null {
  const raw = fixAction(finding);
  return raw ? raw.charAt(0).toUpperCase() + raw.slice(1) : null;
}

/** Human name for the layer that supplied the effective policy floor. */
export function floorSourceLabel(source: string): string {
  switch (source) {
    case "template":
      return "team template";
    case "override":
      return "project override";
    case "default":
      return "platform default";
    default:
      return source;
  }
}

/**
 * Findings that block the project but were not introduced by the change: the
 * project gate's `blocked_by` minus the change gate's `blocked_by`. Order
 * follows the project gate so it stays stable.
 */
export function existingBlockers(
  projectBlockedBy: string[] | undefined,
  changeBlockedBy: string[] | undefined,
): string[] {
  const introduced = new Set(changeBlockedBy ?? []);
  return (projectBlockedBy ?? []).filter((id) => !introduced.has(id));
}
