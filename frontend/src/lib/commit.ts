import type { Report } from "@/types/api";

/** Whether a report scanned this commit: its SHA starts with `commit`, ignoring case. */
export function scannedCommit(report: Pick<Report, "commit_sha">, commit: string): boolean {
  return !!commit && !!report.commit_sha?.toLowerCase().startsWith(commit.toLowerCase());
}

/**
 * A report time such as `created_at` as epoch milliseconds, for ordering reports. The server writes
 * its local offset (`-04:00`) and trims trailing zeros of the fraction, so the strings do not sort
 * in time order across a change of offset, or between `.1Z` and `.15Z`. An unreadable time counts as
 * the oldest.
 */
export function reportInstant(iso: string | null | undefined): number {
  const at = iso ? Date.parse(iso) : Number.NaN;
  return Number.isNaN(at) ? Number.NEGATIVE_INFINITY : at;
}
