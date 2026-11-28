# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Specht is an early preview: schemas, settings, and the API may change between
releases.

## [Unreleased]

### Added

- A "Needs you" page and a link with a number in the navigation. The page groups what waits on the
  person: waiver requests to decide, waivers about to end, findings assigned to them, and the
  answers to requests they made. The number counts every request, ending waiver and assigned
  finding, and the answers from the last three days. A group lists at most 50 and says so when it
  holds more ("Showing 50 of 120"). Before this, nobody learned a waiver request existed unless they
  opened that project's Waivers tab. The page lives at `/needs-you`, so a new project can no longer
  take the slug `needs-you`; an existing project with that slug keeps it, and its overview is hidden
  behind the page.
- `GET /api/v1/me/needs-you` lists what waits on the signed-in person across their projects:
  waiver requests they may decide (their own when they are a global admin or nobody else can, as
  with approving), the answers to requests they made for 14 days (not those they decided
  themselves), approved waivers on projects they manage that end within a week, and open findings
  assigned to them. Each kind lists at most 50 items and `totals` counts all of them. `count`, the
  number for a badge, is the totals of the first three kinds plus the answers from the last three
  days. It keeps no read marks. A project key gets 403, since it has no person behind it.
- A project that was scanned but has no default branch says so in its header: "No default branch is
  set, so a pull request branch can count toward this verdict", with a link to Settings for a project
  admin. Without one, a branch whose reports name no base counts toward the project verdict, so the
  number could include findings only a pull request has, with nothing on the page to explain it. The
  field in Settings no longer shows a grey `main` that looks like a saved value.
- The finding page links a SAST finding's rule documentation, in a new tab, where it used to say
  "follow the rule documentation" with nothing to follow. The link shows when the scanner named the
  page, such as Semgrep's registry page for the rule; without one the text stays as it was.
- A SAST finding carries its rule's documentation page. The SARIF and Semgrep scanners read the
  rule's `helpUri` (`metadata.source` in Semgrep's `--json` output), which both dropped before, and
  `GET /api/v1/findings/{id}` returns it as `remediation.url`. Without fix text the summary stays
  the kind-level label with `fallback` true. A Checkov guideline now comes back the same way, where
  `summary` used to be empty and the full finding page hid the link. A link that is not an absolute
  http or https URL is dropped at ingest for every scanner and never returned, because the finding
  page puts it in an href.
- New projects start with a default branch. The new project form asks for it, filled in with
  `main`, and `POST /api/v1/projects` takes `default_branch`: blank leaves it unset, and more than
  255 bytes or a control character is 400 `invalid_field`. Before, the default branch could only be
  set afterwards in Settings, so until someone did, every branch whose reports name no base counted
  as the trunk and the verdict could include findings only a pull request had.
- The CLI sets the default branch too: `specht projects create --default-branch main`, and
  `specht projects update <slug> --default-branch <branch>`, where an empty value clears it.
  `specht projects get` shows it.
- `GET /projects/{slug}/gate?introduced_only=true&commit=<sha>` judges a whole commit: the findings
  that every completed report of the commit introduced, whichever scanner sent it. This is the
  verdict of the pull-request check for that commit. A commit with no completed report answers 404
  `no_report_for_commit`, and `commit` with `report_id` answers 400 `conflicting_scope`.
- The findings list can be narrowed to scanners. `GET /projects/{slug}/findings` takes `scanner`, a
  comma list of scanner names, and each listed finding carries `scanners`, the scanners whose reports
  observed it.
- "2 findings block this project" in the project header is a link to exactly those findings. The
  findings list has a "Blocks the gate" quick view and filter, and `GET /projects/{slug}/findings`
  takes `blocks_gate=true`, which keeps the `blocked_by` of the project gate. Before this, the only
  way to find the blockers was to scan the list by severity, where findings seen only on unmerged
  branches sit among them.
- The findings list has a scanner filter and a Scanner column, so one tool's findings can be triaged
  at a time. The filter lives in the URL like the others, and on a phone the scanner joins the line
  under each title.
- A report can say where it came from. `POST /api/v1/reports` takes `repository_url`,
  `pull_request_number`, `pull_request_title` and `ci_run_url`, and report responses return them.
  They are display only. A URL must be absolute http or https and carry no user name or password,
  so a GitLab `CI_REPOSITORY_URL` with its job token is refused with 400 and never stored.
- The change view links back to the code. Next to the commit it links the pull or merge request
  and the CI run, and each blocker's location opens the file at the scanned commit and line on GitHub
  or GitLab. A link shows only when the report named its repository and Specht knows the host.
- `specht-adapter` sends the repository, pull or merge request and run from GitHub Actions and
  GitLab CI on its own, and takes `-repo-url`, `-pull-request` and `-run-url` elsewhere. A value the
  server would refuse is left out with a note instead of failing the upload.
- `GET /api/v1/project-summaries` returns the gate and the statistics of every project the caller
  can see, the same values `GET /projects/{slug}/gate` and `/stats` return. The project list uses
  it, so 33 projects load in 3 requests instead of 68.
- A generic SARIF report names the tool that wrote it. Report responses carry `producer`, read from
  the SARIF `tool.driver.name`, and the report history and change view show it, such as
  "Gosec (SARIF)" instead of "SARIF".
- A finding can have an owner. `PUT /api/v1/findings/{id}/assignee` sets it: a manager can assign anyone
  in the project, and a member can take a finding or let go of their own. The findings list shows it and
  gains an "Assigned to me" view, and `GET /projects/{slug}/findings` takes `assignee`, with `me` for the
  caller.
- Waiver changes reach people. A request, an approval, a rejection, a waiver ending within a week and
  a waiver that ended now go out over the Slack and webhook channels the server already has, whether or
  not the watcher runs. The project page says how many requests wait for a decision and how many
  waivers end soon. `SPECHT_BASE_URL` puts a link in those messages.
- The CI setup page shows the first report's status at the top and offers a sample report, so someone
  can see findings and a verdict before touching a pipeline. It asks how strict to start, shows one
  pipeline at a time, warns when the address it puts in the snippets cannot be reached from a hosted
  runner, and starts a new key with a one-year expiry instead of none.
- A link opened in a new tab stays signed in. Each tab still keeps its session in its own storage,
  and signing in now also sets an `HttpOnly`, `SameSite=Strict` session cookie scoped to the new
  `POST /api/v1/auth/resume`, which gives a new tab its own session in the same sign-in. Closing the
  browser usually ends it, and a browser left idle for a week signs in again. Signing out in one tab now signs out every tab of that sign-in; other sign-ins stay.
- A project can roll the gate out gradually with the `gate_mode` policy key. `enforce` is the default
  and fails every breached gate. `changes_only` fails a pull request that introduces a blocker and
  lets existing debt report without failing the default branch. `report_only` fails nothing. The verdict
  is evaluated the same in every mode. Gate and ingest responses carry `report_only`, the adapter exits
  0 and says the gate would fail, a GitHub check concludes neutral, and the UI stamp reads WOULD BLOCK.
- Bulk triage can be undone. The toast after a bulk decision offers Undo, and
  `POST /api/v1/findings/bulk-analysis/undo` restores each finding's own earlier analysis. A finding
  someone has decided on since keeps that decision, and the result says which. Bulk decisions made
  before this release recorded no earlier analysis and cannot be undone.
- The API keys page marks a key as "Creator is not a project member" when its creator has
  left the project or is a global admin who never joined it, and shows a Revoke button on
  that row. The key still works until it is revoked.
- A project can name its default branch. A project admin sets it on the project's
  Settings page or with `default_branch` on `PUT /api/v1/projects/{slug}`, and the
  project response returns it. Reports on that branch count as the baseline for
  pull requests even after the branch was the head of a pull request, and its push
  builds no longer carry introduced findings forward. Without it, a default branch
  that was once a pull request head is not a baseline.
- Report responses carry `scan_completeness` (`complete`, `partial` or `unknown`), the value
  stored for the report. `unknown` means the scanner output does not say whether the scan was
  complete, and a declared `scan_filter` is separate.
- Waiver responses carry `decision_reason`. It is `expired` when a pending request
  outlived its expiry and the server rejected it, and null for a reviewer's decision.
  Requests rejected that way before this release are backfilled.
- The fix suggestion on the finding detail response carries `fallback`, which is true
  when the scanner gave no usable fix, and for `sca` findings the `package`, `ecosystem`,
  `installed_version` and `fixed_version` the scanner reported. `fixed_version` is
  omitted when it is unknown.
- A report upload can declare a scan filter (`scan_filter` with `severities` and
  `fixable_only`) for scans run with Trivy `--severity` or `--ignore-unfixed` or
  Grype `--only-fixed`, whose output does not record the flags. A filtered report
  closes and verifies only findings its filter cannot have hidden, so a
  HIGH,CRITICAL scan no longer marks open medium findings fixed. `specht-adapter`, `specht reports upload`
  and the GitHub Action take `-scan-severities` and `-fixable-only`; for Trivy the
  adapter also reads `TRIVY_SEVERITY` and `TRIVY_IGNORE_UNFIXED`.
- `FINGERPRINT_KEY` keeps the key that Gitleaks secret identities are hashed with
  out of the database. Unset, the key is still made on first use and stored in
  `instance_secrets`. `deploy/README.md` explains what each choice protects and how
  to move an existing instance without changing any identity.
- Raw report payloads expire. The lifecycle sweep clears `raw_data` for reports
  older than `RAW_RETENTION_DAYS` (default 30; `0` keeps every payload). Report
  rows, findings and their summaries stay. Report responses and the finding detail
  response carry `raw_data_expired` and `raw_data_expires_at`, and the finding detail
  page says when the raw evidence expired.
- Report ingestion for Trivy, OSV-Scanner, Grype, OWASP Dependency-Check,
  Semgrep, SARIF 2.1.0 (CodeQL and others), Checkov, tfsec, Gitleaks, Nuclei,
  and CycloneDX or SPDX SBOMs.
- A finding ledger: findings persist across scans, track when they first
  appeared, and move through triage (open, fixed, returned, waived).
- Bulk triage from the findings list, with selection, sorting, filtering, and
  server-side search.
- Policy per project, with organization-wide policy templates and a severity
  floor that a project can override.
- Waivers with an expiry date, explicit scope, and a request and approval flow.
- A CI gate in `specht-adapter` that fails a build on blocked findings and
  explains the block: a why-it-blocks panel in the web UI and annotations and
  check runs in CI.
- A GitHub Action (`minh-tg/specht`) that verifies the adapter release
  signature before it runs the gate, and a GitLab merge request gate for
  findings introduced by the change.
- Teams and project access: project members and teams. Team rosters show
  member names to anyone signed in.
- Single-use project invite links, and an invite dialog for teammates.
- First-run setup with a one-time setup token; self-service registration is
  off by default.
- Single sign-on over OpenID Connect, with ID-token verification, optional
  domain allowlisting, and admin groups.
- API keys per project, managed by project managers and admins.
- Account recovery from the host: `specht` commands that restore access to a
  locked-out instance.
- A readiness endpoint at `GET /api/v1/ready` that checks the database, next
  to the liveness endpoint at `/api/v1/health`.
- A CVE feed watcher that checks tracked packages against OSV, with Slack and
  webhook notifications signed with HMAC-SHA256 (opt-in per project).
- Tracker dispatch for finding lifecycle events (created, verified fixed,
  regression) to a webhook, off by default.
- Threat intelligence on finding detail pages: EPSS scores and CISA KEV status.
- Docker Compose deployment with Postgres 17, rate limiting on by default,
  and a published server image.
- Web UI pages for findings, reports, policy, waivers, insights, the watcher,
  access, and administration, with a command palette.
- A profile page to change your name and password, and a one-time password
  reset link an administrator can hand to someone who is locked out.
- Project settings to rename, describe and delete a project.
- Evidence, reviewer sign-off, a fix check, and a way back to "not triaged"
  on the finding page; report deletion; waiver editing, deletion and history.
- API key expiry, and project managers can manage their project's keys.
- Add a project or team member by email address.
- An inventory of environments, scan targets and artifacts on the Insights
  page.
- Audit log entries for membership, team, policy, waiver, evidence, sign-off
  and retention changes, including refused attempts.
- A published-image compose file with a source-build override, backup and
  restore instructions, and a CI check that restores a dump.
- Project admins can classify an environment (tier, reachable from the
  internet, data sensitivity) from the Insights page. Scans create an
  environment with a tier guessed from its name and never overwrite what an
  admin set.
- The report upload page takes `.jsonl` and `.ndjson` files, such as Nuclei
  output, and names the line that is not valid JSON.
- Ingest keeps every CVSS vector a Trivy, Grype, OSV-Scanner, Dependency-Check
  or CycloneDX report states (all versions, with the scoring source), and the
  EPSS percentile and the KEV due date and ransomware use are read from the
  feeds. `INTEL_ENABLED=false` turns the EPSS and KEV feeds off, so an
  air-gapped install makes no feed calls.
- Restore a revoked waiver from the Closed list of the waivers page (project managers and
  admins). `POST /waivers/{id}/revoke` and `/restore` name the wanted state, so a repeat changes
  nothing, and an optional `expected_updated_at` answers 409 `waiver_changed` when someone else
  wrote the waiver first. The Undo on the revoke toast uses it, so it no longer overrides a
  restore and revoke made in between. A waiver past its expiry cannot come back until its expiry
  is extended (409 `waiver_expired`), shows as Expired instead of Revoked, and no longer counts
  in the project's waiver total. History and the audit log record who revoked or restored a
  waiver and when. `POST /waivers/{id}/toggle` still works for approved waivers but is
  deprecated, and it refuses pending, rejected, withdrawn and expired ones.
- `GET /api/v1/findings/{id}/cve` returns the CVE evaluation details of a
  finding: every CVSS vector its scan reports carry with score, severity and
  each metric, EPSS and KEV, CWEs, dates and references, each with its source.
  When a report lacks a CVSS v3 or v4 vector, or both a CWE and a published
  date, the server can fetch the rest from NVD, VulnCheck or OSV
  (`CVE_DETAIL_PROVIDERS`, off by default). Only the CVE identifier is sent;
  answers are cached in PostgreSQL and the admin status lists each provider.
- A bare `?` opens the keyboard shortcut sheet, and a "Single-key shortcuts"
  switch in the account menu turns it off together with the findings list keys
  `j`, `k` and `x`. The findings list and the finding page now refresh every
  30 seconds while the tab is visible, show when they were last updated, and
  a Ctrl+K pressed with a list row focused opens the command palette.
- A "CVE details" section on the finding page: every CVSS version with its
  score, severity word and each metric in plain language, the vector with a
  copy button, EPSS as a percentage, KEV dates, CWE links and references. Each
  value says whether the scan report, the CVE watcher, a provider or a feed
  supplied it. The section is folded to a one-line summary until opened.
- A scan report only scopes the gate of the project it belongs to: asking for
  another project's report answers 403 and never evaluates its findings.
  Deleting a finding's evidence now requires the evidence to belong to that
  finding, so a mismatched pair, a missing finding and a missing evidence id
  all answer 404.
- The API key list carries `creator_is_member`, which is `false` for a key
  whose creator is no longer a direct or team member of the project. Removing
  a person never revokes their keys, so a CI key can outlive them on purpose;
  the field lets a manager see which keys to review.
- `SSO_ALLOW_PRIVATE_ISSUER=true` lets the server connect to the host of
  `SSO_ISSUER_URL` when that host resolves to a private, loopback or link-local
  address, for an identity provider on an internal network. It is off by default
  and accepts only `true` or `false`; any other value stops startup. Other hosts,
  including the endpoints the discovery document names, stay blocked, and
  carrier-grade NAT ranges stay blocked even for the issuer host.

### Changed

- The GitHub Actions snippet on the CI setup page and in `examples/ci/github-actions.yml` grants
  `checks: write`, so the gate publishes the "Specht Security Gate" check on the pull request.
  Before, the permission was commented out, no check appeared, and branch protection had no check to
  require. A workflow without the permission still gates through the job's exit code.
- The change view judges the whole commit. Every scanner's reports of the commit count together,
  the verdict the pull-request check gives, so the Trivy step's link and the Gitleaks step's link
  show the same blockers. A `report` in the link now only picks which CI run the header links to.
  The header names the scanners it counted, and while a scanner of the commit is still scanning or
  failed it says so and does not say "Nothing to do here". Another scanner's report of the same
  commit joins the page instead of ending the watch for the next push, and a page showing an older
  commit links to the newer one.
- The change view waits for scanners that reported on the branch's previous commit but have sent
  nothing for this one yet. It names them and says "Nothing blocks this change so far" until they
  report, so a fast scanner's clean result no longer reads as the whole verdict.
- The change view judges the project gate on the branch of the report it shows, so a pull request
  is no longer measured against the default branch's verdict alone. A change on an older commit says
  that the project gate it shows is the one as of now, not the one at that commit.
- A project's verdict answers for its default branch. A finding seen only on change branches stays
  out of it until the default branch reports it, so an open pull request or an abandoned branch can
  no longer turn `main` red. A pull request is still judged on what it introduces, and a full gate
  run on a branch counts that branch's own findings too. `GET /projects/{slug}/gate` takes `branch`,
  `GET /projects/{slug}/findings` takes `branch_scope` and returns `only_on_branches`, and project
  stats return `only_on_change_branches_count`. Findings with no branch to go by still count.
- The adapter's exit code on a project-wide gate counts only the findings its own scanner (`-tool`)
  reported, so a Semgrep step no longer fails on Trivy findings that the Trivy step can close. The log
  still prints the project total across all scanners, and the published commit check keeps the
  project verdict across all scanners. `GET /projects/{slug}/gate` takes `scanner`; without it the
  verdict and the UI count every scanner, as before.
- Two CI jobs of one scanner without `-artifact` no longer close each other's findings. A full report
  that finds another report of its scan scope at the same commit with different content closes
  nothing, and the ingest response carries a `warnings` entry, printed by the adapter and shown on
  the upload page, that says to give each job its own `-artifact`.

- A full scan closes a finding it no longer reports, for every scanner. OSV-Scanner, Semgrep,
  Dependency-Check, Gitleaks, tfsec, Nuclei and SBOMs with a vulnerability section left findings open
  for good, so fixing one left the gate blocked. A failed run, a Semgrep run with errors, a rule a
  Semgrep SARIF does not list, a plain SBOM inventory and a scan declared incremental or filtered
  still close nothing. A project can keep a scanner manual on its Policy page or with the
  `manual_close_scanners` policy key, and `supports_auto_close` on a finding's scanner reflects that.
- A finding with no severity no longer passes the gate silently. No floor can judge one, so a
  Checkov-only project always passed. The gate response carries `unrated_count`, the project page and
  the adapter say how many it left out, and the `unrated_gate` policy key (`ignore` by default, or
  `block`) makes them block.
- `specht-adapter -tool nuclei` accepts an empty file, which is what a clean Nuclei run writes, and
  reports it as a clean scan instead of failing.
- The scan scope of OSV-Scanner and Dependency-Check reports no longer depends on their results, and
  Dependency-Check names its target from `projectInfo.name` instead of the first dependency. Before,
  a clean run landed in another scope, and a lodash finding could show a jQuery target.
- Plainer words on the Access and Teams pages, and in the change view. An upload refused for the wrong
  scanner offers the right one. The adapter names up to five blockers when a whole-project gate fails,
  and calls findings on the base branch that instead of pre-existing debt. Locations no longer carry
  `?lodash` from Dependency-Check or a leading `/` from Checkov. That changes the identity of Checkov
  findings, so they are reported once more as new.
- Findings read better on screen. A scanner message used as a title becomes a one-line name with the
  rest below it, a repeated prefix goes, and an advisory id gains its package. Long paths in the findings
  list keep the file name. Someone who cannot record a decision sees the fix first, evidence and sign-off
  fold away, a phone no longer scrolls sideways on a long title, and branch names and commits are no
  longer shown in capitals.
- The change view numbers its rows in the order they read, stops repeating the fix in an open row, and
  "Copy all fixes" no longer outranks the fixes themselves.
- The finding page explains when to fix, accept, waive or mark a finding unreachable. The waiver dialog
  says a waiver applies on every branch. A manager sees why they cannot approve their own request, and a
  waiver a global admin approved for themselves says so.
- Releases are signed with cosign v3 (cosign-installer 4.1.2) in the legacy format, so `SHA256SUMS.sig`, `SHA256SUMS.pem` and the image signatures still verify with cosign v2 and v3 and with the action. The action installs the same cosign release.
- API key names and project names are limited to 100 characters, and project descriptions to 2000. Control characters are refused in all three (descriptions may hold line breaks and tabs). A longer or unclean value answers `400 invalid_field` on `POST /api/v1/auth/apikeys`, `POST /api/v1/projects` and `PUT /api/v1/projects/{slug}`; existing values are left as they are.
- The adapter sends the repository default branch as `base_revision` on push builds of a
  branch other than the default branch, so the server compares the report with the newest
  full report on the default branch, as it already does for pull and merge requests. GitHub
  takes the default branch from the event payload and GitLab from `CI_DEFAULT_BRANCH`. Tag
  builds and builds of the default branch are unchanged, and `-base-ref` or a pull or merge
  request base still wins. The gate scope does not change: `-introduced-only` stays off by
  default on these builds.
- Stored raw evidence for Trivy, Semgrep and Checkov reports is redacted before it is stored.
  Secret matches and the source around them are removed at any depth, and a payload that cannot
  be redacted is stored as `{"redaction":"failed"}` while its findings still ingest. A payload
  over 64 KiB keeps its first 64 KiB of redacted output, stored as
  `{"truncated":true,"original_bytes":N,"prefix":"..."}`. Findings, severities and fingerprints
  are unchanged. Gitleaks and Nuclei evidence is not capped. The keys and the cap are in
  `deploy/README.md`.
- Stored raw evidence for Trivy, Semgrep and Checkov also loses the content of any key named
  `secret`, `password`, `passwd`, `token`, `api_key`, `apikey`, `access_key` or `private_key`, and
  the value of any key whose name contains `password`, `passwd`, `secret`, `token`, `api_key`,
  `apikey` or `authorization` (`db_password`, `auth_token`, `Authorization`), at any depth, a scalar
  or an object. The fragment match also removes any key containing `token`, `tokenizer_version`
  included, a known false positive.
- Checkov findings no longer copy a failed check's `code_block`, the matched source, into the
  finding extensions that occurrence stores.
- Semgrep findings no longer copy the rule's `fix` template into the finding extensions, and stored
  raw evidence removes it. Semgrep fills the template with the matched values, so a fix that reuses
  a captured password carried the password.
- A report is a replay only when its body matches a stored one byte for byte, before redaction.
  Before, two bodies that differed only in whitespace, or only in a secret that redaction removes,
  shared a replay key, and the second was answered with the first report, so its findings were
  never recorded. A report stored before this change keeps its old key, so re-posting an unchanged
  report whose body was redacted ingests it once more.
- A finding's severity is kept per scan scope, and the project-wide severity is the highest
  one any scope reports. Before, the last scan to ingest set the severity, so a scan from
  another branch or scanner could lower a finding for the whole project, and the gate could
  pass while main still reported it as high. The scope is the scan's scanner, target,
  artifact, branch and environment, the same key auto-fix uses. The gate reads the
  project-wide severity. Each change of a scope's severity, or of the project-wide severity,
  writes one `severity_changed` finding event with the old and new values, the scope hash and
  the scan's report id. A repeat at the same severity writes no event. Existing findings keep
  their stored severity until a scan reports them again (see `deploy/README.md`, section 8).
- Stored Gitleaks and Nuclei evidence no longer keeps a secret under a key written in another
  case (`secret`, `sEcReT`, `Request`, `RESPONSE`) or inside a nested object. Both scanners'
  redaction now matches key names without regard to case, at any depth. A Nuclei JSON Lines
  report with a line over 1 MiB is refused as unreadable instead of losing the later events.
- A report can no longer copy megabytes of scanner text into the database through a target
  name, scan scope value, artifact metadata or a finding's extra data. Target names are cut
  at 1024 bytes and kinds at 64, scope values at 1024 bytes, and one finding's extra data at
  16 KiB (whole keys are dropped, largest first, and `_truncated` is set). NUL bytes in extra
  data, which PostgreSQL refuses, are removed. An oversized target name used to make the
  target record fail without an error.
- A Semgrep report with an extremely long rule id no longer fails the whole ingest. The
  finding's fingerprint is now capped at 512 bytes like every other scanner's, and NUL
  bytes are removed. Fingerprints of normal findings do not change.
- Semgrep SARIF reports parse in linear time. Looking up the rule of each result scanned every
  rule, so a report with 40,000 rules and 40,000 results took several seconds and a larger one
  held an ingest slot for minutes.
- A report that would produce more than 100,000 findings and packages is refused with a
  422 `too_many_findings` that names the limit and asks you to split the report. The parser
  stops at the limit instead of converting the whole file, so one oversized upload can no
  longer exhaust the server's memory. Set `INGEST_MAX_FINDINGS` to change the limit; see
  `deploy/README.md` for the memory it costs.
- The finding limit can no longer be bypassed with padding. A report whose finding arrays
  hold `null`, strings, numbers or empty arrays instead of objects, whose array names are
  spelled in another case or with a JSON escape (`"RESULTS"`), or whose fields hold millions
  of scalar entries is refused with `422 too_many_findings` before it is decoded. Such a
  20 MB upload used to be accepted and cost the server about 1.5 GiB of memory.
- A report nested more than 64 levels deep is refused with the same `422 too_many_findings`.
  A 200-level document reached 67x to 70x its size in memory while a parser decoded it, above
  the 64x the memory budget charges. The captured reports for the supported scanners nest at
  most 14 levels, so the cap leaves them unaffected.
- Report ingests share a memory budget. Before it decodes a report, an ingest reserves 64
  bytes per byte of the report out of `INGEST_MEMORY_BUDGET` (default 2 GiB, for example
  `512MiB`). A report that does not fit waits up to 15 seconds and then gets
  `503 ingest_busy`, so a few large uploads can no longer decode side by side and exhaust
  the server's memory. `deploy/README.md` now gives the real arithmetic instead of the earlier
  1.1 GB estimate.
- Secrets are no longer stored when redaction cannot read a report. A Gitleaks or Nuclei
  report with a number that does not fit a double (`1e400`) in an ignored field made the
  redaction step give up and store the report as it came, with the secret or the request
  and response in `reports.raw_data`. Redaction now reads any valid JSON. When it still
  cannot read a report, the stored evidence is `{"redaction":"failed"}` and the server logs
  a warning with the scanner and size. The report's findings are still ingested.
- A NUL character (`\u0000`) in a report no longer fails the whole ingest with a generic
  `ingest_failed`. The database cannot store it, so it is dropped from the strings of the
  report and its stored evidence, and the report is ingested. A NUL in a field name is
  refused with `malformed_report`, because dropping it would rename the field. A NUL in a
  request field such as `branch`, `commit_sha` or `environment` is refused with
  `400 invalid_field` naming the field.
- Undo after a triage change works for every earlier state. The server keeps a snapshot of
  the analysis it replaced (state, reason, expiry, source, manual and review flags) in the
  triage event, and `POST /api/v1/findings/{id}/analysis/undo` puts it back as a new event.
  Only the finding's newest change can be undone; older events and bulk triage answer 409
  `undo_unavailable`. `PATCH /api/v1/findings/{id}` accepts `expected_state`, answers 409
  `analysis_conflict` when the finding changed, and returns the new `event_id`. The finding
  response now carries `analysis_reason`, `analysis_expires_at`, `analysis_source`,
  `manual_override` and `review_required`.
- A report that is not the named scanner's output is refused with a 422 that
  names the scanner it looks like (`unrecognized_format`), instead of being
  recorded as a clean scan with no findings. A report that cannot be read is
  `malformed_report`, and an unknown scanner is `unknown_scanner`.
- A clean OSV-Scanner run, with no vulnerabilities, can now be ingested.
- `specht-mcp`, the MCP bridge, is built into every release next to `specht`
  and `specht-adapter`, reports the release version, answers `-version` and
  `-help`, and has a setup guide in `docs/mcp.md` that a test keeps in step
  with the tools it registers.
- The `specht` command can triage findings (`findings triage`, `bulk-triage`,
  `events`) and manage waivers (`waivers list`, `get`, `create`, `request`,
  `approve`, `reject`, `withdraw`, `toggle`, `delete`, `events`). The new
  commands honour `--format json`.
- Bulk triage no longer reports a decode error after the server has applied it.
- The Add Direct Member dialog suggests people as you type (three characters or more, at most
  eight, by email or the start of a name word). Only project managers and admins get
  suggestions, a limit of 30 requests a minute applies per person, and the list stays empty
  while open sign-up or SSO with unverified emails could let someone register under a
  colleague's name. Typing a full address still works. The team roster dialog suggests from
  the account list it already loads.
- The server compresses its own web app files (gzip), so the main script is about 250 kB on
  the wire instead of 830 kB. API responses are never compressed.
- A password must not be on a list of about 2,000 commonly used passwords or match the account's
  email address, the part before the @, or its display name, and it needs a visible character.
  Setting a password shows a strength bar (loaded only when a password field is used) with one
  line of advice. The minimum counts characters, the maximum counts bytes (72, the limit of the
  hash), and the message now says bytes. The new refusals answer `password_too_common` and
  `password_matches_account`.
- The Docker image carries `LICENSE` and `THIRD_PARTY_NOTICES` in `/usr/share/doc/specht`.
- The top bar uses the same button look as the rest of the app: links have a hover and a
  current-page fill, and Profile and Sign out moved into an account menu. The scan file
  field on the upload page is a drop area that also takes a dragged file, and the remaining
  hand-built buttons, inputs and text links use the shared components. A test now fails
  when a page declares its own input, textarea, select or button look.
- `--format json` now applies to `projects`, `findings`, `stats`, `teams`, `project-teams`,
  `policy` and `watcher` as well. They printed their table before. A command with nothing
  to list prints `[]`, not `null`.
- `specht findings events --type` and the MCP `finding_events` tool now filter by event
  type. The server ignored the filter before.
- `specht reports upload` drops a UTF-8 byte order mark, says when a file is UTF-16 (what
  PowerShell's `>` writes) or empty, and `--limit` values too large for the API are refused
  instead of wrapping to a small number. The MCP tools refuse them the same way.
- The `specht` command can upload a scanner's file (`reports upload`, which also reads standard
  input and line-based `.jsonl`), list, show and delete reports, change an environment's
  exposure and data sensitivity (`environments set`), and list targets, artifacts and the
  scanners Specht reads (`scanners list`).
- The `specht` command can create, rename and delete projects (`projects create`,
  `update`, `delete`, which needs `--yes`) and manage `members`, `api-keys`,
  `users` and `invites`. Account and invite commands need a signed-in session
  token in `API_KEY`, not a project key.
- `specht-mcp` also offers projects, stats, aging, reports, environments, targets,
  artifacts and a finding's history, and `scanners_list` for a signed-in session.
  With `MCP_ALLOW_MUTATIONS=true` it can record a triage decision, request a
  waiver, withdraw a request and reclassify an environment. It has no tool to approve or reject a waiver
  request, which stays with a person.
- A Semgrep finding keeps its identity when the code above it moves. The line
  is no longer part of it: a finding is the rule, the file and what was
  matched (Semgrep's own match id when the run is logged in, otherwise the
  message), and two alike in one file are told apart by their order.
- The upload page names scanners the way people know them ("Trivy", "SARIF (any
  tool)") and, once one is chosen, shows the files it reads, the command that
  produces each, and the tool version it was checked with. It accepts `.sarif`
  files. The same information is in `GET /api/v1/scanners` and in the README,
  where it is generated from the parsers.
- Semgrep reports are read from `semgrep --json` as well as `--sarif`. Both
  formats give the same findings, so switching keeps a project's history.
- A Checkov run over a directory with several kinds of files (Terraform,
  Kubernetes, Dockerfile), which Checkov writes as one report per framework,
  is ingested as one report. It used to be refused.
- A CycloneDX file that lists vulnerabilities (Grype writes one with
  `-o cyclonedx-json`) is ingested as findings, with the same identity Grype's
  own JSON gives them. It used to be read as a bare inventory with none.
- Two different secrets of one rule in one file (a `.env` with two keys) are
  two findings. A finding's identity is the rule, the file and a keyed hash of
  the credential, so it stays put when its line moves, a rotated credential is
  a new finding, and the credential itself is never stored. The key is made on
  first use and kept in the database, so it travels with a backup.
- A Gitleaks scan of a directory (`gitleaks dir`, or `--no-git`) keeps its findings
  when the checkout moves. Gitleaks writes the file as the path it was given, so a scan
  of `$CI_PROJECT_DIR` put the runner's directory into the finding's identity and the
  same secret closed and reopened on every new runner. The file is now relative to the
  checkout, in the JSON and the SARIF format.
- A generic SARIF finding keeps its identity when the checkout moves. A producer that was
  given an absolute target writes the path (or a `file:///` URI) into the result's location,
  which put the runner's directory into the fingerprint. The location is now relative to the
  checkout.
- A Semgrep scan of an absolute directory (`semgrep scan "$PWD"`) keeps its findings when
  the checkout moves, in the `--json` and the `--sarif` format.
- The server validates all of its settings at startup and reports every
  problem in one message.
- Request logs carry a request ID that matches the `X-Request-Id` response
  header.
- The server waits for the database at startup, up to `DB_CONNECT_TIMEOUT`.
- The database pool size comes from `DB_MAX_CONNS` and `DB_MIN_CONNS`.
- A stop waits for in-flight requests up to `SHUTDOWN_TIMEOUT`.
- A report left in processing by a stopped server is marked failed after 15
  minutes, so the scan can be uploaded again.
- Report history pages through older reports, and a finding's history shows
  every event instead of the newest 20.
- Roles granted through a linked team now show the controls they allow.
- Fonts are served as files, which the Content-Security-Policy allows.
- A rule's numeric `security-severity` now sets a SARIF finding's severity before the
  result `level`. A score of 9.0 and up is critical, 7.0 to 8.9 high, 4.0 to 6.9 medium,
  and anything above 0 low. Before, CodeQL's `error` level, set on nearly every security
  query, made a 6.1 log injection and a 9.8 SQL injection equally high. This changes gate
  results for CodeQL users: a `warning` rule scored 9.0 is now critical, a policy that
  blocks on high stops blocking findings scored below 7.0, and a policy that blocks on
  critical starts blocking the top band. A rule without a valid score uses the result
  level, then its default level, as before. Semgrep keeps level-based ranking.
- Findings from OSV-Scanner, CycloneDX SBOMs, Gitleaks SARIF, tfsec, Dependency-Check and
  Trivy get new identities on the next upload. An open finding from these scanners
  closes and then reopens once.
- OSV-Scanner's fingerprint version is 3. A package's purl is built from its ecosystem
  and installed version, so two copies of one package at different versions no longer
  share a finding.
- CycloneDX vulnerability findings drop purl qualifiers such as `type`, `arch` and
  `distro`, so one package keeps one identity across exports. The SBOM fingerprint
  version is 2.
- Gitleaks SARIF reports use the keyed identity of Gitleaks JSON: rule, file and a keyed
  hash of the secret. Before, every secret of one rule in one file shared one fingerprint.
- tfsec and Dependency-Check record repo-relative file paths, not absolute checkout
  paths, so a checkout in another directory keeps its identities. tfsec keys a finding
  on its rule, resource and file. Dependency-Check keys a dependency with no purl on its
  CVE and file.
- Trivy keys a misconfiguration on its rule, resource and file, so one failed resource is
  one finding. A secret is keyed on its rule, its file and a hash of Trivy's masked match,
  so it keeps its identity and triage when lines above it move; a match Trivy did not
  mask falls back to the line (fingerprint version 2).
- OSV-Scanner writes Go module versions without the `v` (`1.3.1`). Specht now adds it to
  the purl, the package inventory and the location, so the same module gets the same purl
  from OSV-Scanner, Grype and Trivy.
- Single sign-on requires the `issuer` in the provider's discovery document to equal
  `SSO_ISSUER_URL` exactly, trailing slash included, as OpenID Connect Discovery 1.0
  section 4.3 requires. A mismatch fails the login with `503`, and the server log names
  both values. Copy the `issuer` value from `/.well-known/openid-configuration` into
  `SSO_ISSUER_URL` unchanged.
- The server and adapter images, `go.mod`'s `toolchain` line and the dev shell move to Go
  1.27.3. CI and the pre-commit hook lint with golangci-lint v2.15.0, configured in
  `.golangci.yml`; v1 cannot read Go 1.27 export data. The `go` directive stays at 1.26.0.

### Fixed

- `GET /api/v1/findings/{id}/patch-preview` no longer reads the finding page's placeholder text as
  the scanner's fix. For a dependency finding with no fixed version, the refusal named an
  "upgrade/medium" suggestion built from "No fixed version reported by the scanner"; it now names
  the "review/low" fallback. No proposal changes: both were refused.
- A pull request check that only reports, because of the project's gate mode, is titled "N
  finding(s) would block (report only)". Before, a change-scoped check with blockers in that mode was
  titled "N finding(s), none mappable to files", even when every finding had a file and line.
- A finding opened from a change's blocker is judged with that change's gate, the verdict the change
  view showed. Before, the finding page used the project gate of the default branch, so a blocker
  seen only on the change's branch read "does not block (only on an unmerged branch)" and its
  Request waiver button was off. The link now names the commit, and the scope and severity of the
  CI link, so it also works when opened in a new tab. Findings opened from existing debt keep the
  project gate, which is the gate they block.

- A change page with a waiver request waiting asks for the waivers and the gate again every 20
  seconds, so a tab left open learns that a manager approved it. Before, it stayed blocked until a
  reload or a window focus.
- A rejected finding in a fix group on the change page shows the reviewer's note. It was on the
  Waivers tab only, so a developer asked again with the same reason.
- The change page reads the commit's verdict again when a scanner that was still processing
  completes. Before, it kept "Nothing new in this commit blocks this change" after a slow scanner
  finished with a blocker, until a reload.
- The change page judges each target of a scanner on its own. A scanner that scans two images of a
  commit no longer hides a failed or running scan of one image behind a clean scan of the other.
- The finding page no longer draws a second rule under its header, which read as an empty tab
  strip, and the fingerprint in the side list breaks after `:`, `/`, `|` and `@` instead of in the
  middle of a word such as `npm`.
- A person whose password was changed on another device is told so. The change, a reset link or the
  host-side recovery revokes every sign-in, and the next refresh of a tab that was open read the
  revoked token as a replay, so the sign-in page said the token "was used twice" and to change the
  password the person had just changed. `POST /auth/refresh` now answers `password_changed`, and the
  page says the password was changed and to sign in with the new one. An SSO login that linked the
  account and removed its password answers `sso_linked`, and the page says to sign in with SSO. The
  server records why each refresh token was revoked (migration 000080) to tell these apart; a token
  spent by a rotation and presented again is still a replay and still ends its sign-in.
- A person whose account an admin deactivated is told so. The next request of a tab that was open
  reads a revoked sign-in, which the server took for a replayed token, so the sign-in page said the
  token "was used twice" and to change the password. `POST /auth/refresh` now answers
  `account_disabled`, and the page says an administrator deactivated the account.
- A rerun of a CI job gets the same exit code as the first run in `changes_only` mode. The server
  answered `change_report: false` for an identical upload it replayed, so the adapter took the
  project's report-only verdict and let a branch push that introduced a blocker pass on "Re-run
  failed jobs".
- A change page on the branch head stays put when someone re-runs the CI of an earlier commit of the
  branch. Before, the re-run's report counted as a newer change: the page said "A newer commit is
  being scanned" and then moved to the older commit. The page now moves only to a commit the branch
  had no report of before the commit on screen.
- The change page waits for the branch's reports before it calls a passing commit complete, and
  when they fail to load it says it could not check which scanners of the previous commit still have
  to report. Before, it said "Nothing to do here" while that list was loading or after it failed,
  then changed to "No report for abcdef1 yet from semgrep" once the list arrived.
- The change page waits for every scanner of the previous commit, also one whose report of that
  commit landed after this commit's first report. Before, a slow Semgrep of the previous push that
  finished after this push's Trivy was not expected, and the page said "Nothing to do here" before
  Semgrep reported on this commit. A late or re-run report of an older commit no longer makes that
  commit count as the previous one.
- The change page compares report times as instants. The server writes them with its local offset
  and trims trailing zeros of the fraction, and the page compared the text, so across a
  daylight-saving change, or between `.1Z` and `.15Z`, it took an older report for the newer one. A
  retried scan could still read as failed, a scanner of the previous commit was not waited for, and
  a newer scan on the branch went unnoticed.
- A page on another site can no longer plant its own resume cookie in a visitor's browser. Sign-in,
  register, setup, invite accept, SSO exchange and change password set the cookie only for a request
  with a JSON content type that the browser does not mark `Sec-Fetch-Site: cross-site`. Before this, a
  plain-text form post from any site to the login route set it, and the visitor's next new tab signed
  in as the attacker. The sign-in itself is unchanged.
- A Slack waiver notice escapes the heading. It names the person who acted, and a project member sets
  their own display name, so a name such as `<!channel>` pinged the whole channel and a name with a
  link rendered as a link sent by Specht.
- A waiver given a new end date after its "ends within a week" warning is warned about again before
  the new date. The server recorded that it had warned and never cleared the record when the
  expiry changed, so an extended waiver ended without a second warning and its findings started
  blocking without notice.
- A waiver request that outlives its expiry without a decision no longer sends "Waiver ended, so its
  findings block again". The expiry sweep rejects such a request, but the store dropped the status
  the sweep returned, so the notifier took every expired request for an approved waiver and
  announced the end of a waiver that was never in force.
- `specht-adapter` says the gate would fail on a pull request under `report_only` that introduces a
  blocker, and names the blockers the check counts. It printed "SPECHT SECURITY GATE: PASSED" while
  the check it published concluded neutral: the run read only a failing check as a breach and
  dropped the server's verdict. The run still exits 0.
- `specht-adapter` fails a `changes_only` rerun the way the first run failed. When a push build of
  a branch uploaded the same report again and the server answered `409 duplicate_report`, the
  answer named no report, so the adapter could not ask what the report introduced and passed on the
  existing debt after the first run had failed on a new blocker. It now asks the introduced-only
  gate of the commit when the upload names a base other than its branch, and exits 2 when the
  commit has no stored report. A build of the default branch still only reports its debt.
- `GET /metrics` answers 404 with a plain-text body. Before, the web app's fallback served its HTML
  page there with 200, so a Prometheus scrape looked configured and gathered nothing. Specht has no
  metrics endpoint yet.
- The compose file passes `SPECHT_BASE_URL`, `SSO_ALLOW_PRIVATE_ISSUER` and `GOMEMLIMIT` to the
  server, and sets `GOMEMLIMIT` to `2700MiB`, about 90% of the default 3 GiB container limit.
  Before, setting them in `deploy/.env.prod` did nothing: waiver notifications went out without a
  link, an identity provider on a private address stayed refused, and without a soft limit the
  garbage collector let the heap grow to twice its live size, which a large ingest could push past
  the container limit. `scripts/compose-config-test.sh` now fails when a variable the server reads
  is missing from the compose file.
- A project's only manager can approve their own waiver request with a note. Before, nobody could
  approve it unless a global admin stepped in. The approval is marked self-approved, as a global
  admin's is. Anyone else on the project with manager or admin rights, directly or through a team, or a
  global admin who is a member, keeps the two-person rule. The project read carries
  `permissions.self_approve_waivers`, and the Waivers page and the change view say when no other
  manager can decide.
- The admin page no longer calls a working watcher stale when every project polls less often than
  twice `WATCHER_POLL_INTERVAL`. The window now covers the longest interval of a project with the
  watcher on.
- A changed watcher interval, or a project added or switched on, takes effect within a minute. The
  daemon slept until the next poll due, up to the longest interval, so a project moved from hourly
  to every two minutes waited out the hour while the page already showed the new value.
- A CVE watcher finding writes fixed versions the way the ecosystem does. npm findings read
  `v4.19.0` because the matcher compares versions in Go semver form.
- A CVE watcher finding shows its fix and the package it is about on the finding page and in the
  findings list. Its observation belongs to no report, so the page said "No remediation reported" and
  "The scanner gave no file" even though the advisory named a fixed version.
- A refused SSO sign-in returns to the sign-in page with a reason. It left the browser on a plain text
  error at the callback address, such as `sso account not provisioned`, and a provider that denied
  access read as `missing code`. Clients that do not ask for HTML still get the status codes.
- Standalone text links on a touch screen are at least 24px tall, the WCAG 2.2 minimum: "Open the full
  finding", the back links, breadcrumbs and finding titles in the list. Some were 14px. A mouse sees
  no change.
- A CVE watcher finding that does not block says why. The page read "This finding does not block the
  gate" on a critical finding, when the reason was the project policy keeping watcher findings out
  until someone triages them.
- A finding the CVE watcher files sends the tracker a created event, as a new finding from a scan does.
  It sent nothing, so a tracker missed the advisories that arrive between scans.
- Signing in from a deep link, such as the change link in a CI log, returns to that page. Login
  sent everyone to the projects list because its already-signed-in check ran after the token was
  set and overrode the redirect.
- The adapter's "new blocking findings" count covers every blocker. It counted only those with a
  file and line, so a change blocked by two dependency findings and one Terraform finding printed
  1. Blockers with no line are now counted and named as "and 2 more".
- Trivy misconfiguration findings carry the fix text and link from the report. The parser read
  neither `Resolution` nor `PrimaryURL`, so the change view said "No known fix" on findings where
  Trivy had given one. A finding picks up the text at its next scan; its identity does not change.
- `GET /api/v1/projects/{slug}/findings` returns each finding's `location`, as the single finding
  response does. The findings list showed "None" in its Where column on every row because the list
  response left the field out.
- `GET /api/v1/findings/{id}/signoff` answers 204 when nobody has signed the finding off yet, and
  keeps 404 for a finding that does not exist. The old 404 logged a failed request in the browser
  console on every finding page.
- A dependency finding's suggestion names its ecosystem, read from the package URL. No parser records
  an ecosystem, so the change view could never group a scanner's findings under one upgrade.
- The change view folds blockers on one installed version of a package into one upgrade to the
  highest fixed version. Two lodash findings fixed in 4.17.21 and 4.18.0 read as separate work,
  with "None share a fix", though 4.18.0 clears both. A fixed version that cannot be ordered, such
  as a prerelease, stays on its own row.
- The change view's "I've done this" list survives a reload. It lives in the tab and belongs to one
  report, so a newer scan starts it empty.
- A 30 day waiver reads "ends in 30 days" straight after it is requested. The count rounded down,
  so it read 29.
- Access, API keys and Teams show dates as "7 Nov 2026", like the rest of the app. They used the
  browser's numeric format, which reads `07/11/2026` and does not say which number is the month.
- First-run setup marks every missing field when submitted empty. It flagged only the password,
  with a message about requirements the empty form does not show yet.
- An ingest that runs past its two minute processing window now answers `503 ingest_timeout` with `Retry-After` instead of `422 ingest_failed`. CI clients read a 422 as a bad report and stopped; the report is still marked failed. `specht-adapter` reports the error and a hint to run the job again, and does not retry it itself, because each try would use another full window.
- Creating a project and making its creator the first admin is one transaction that
  share-locks the creator's account first. A deactivation of that account at the same
  moment either finishes first, and `POST /api/v1/projects` answers `401 unauthorized`
  without creating anything, or waits and then sees the new project. A project could
  end up with a deactivated account as its admin before.
- The server marks only the hashed files under `/assets/` as cached for a year. Root files
  such as `/theme-init.js`, the web manifest and the icons keep a fixed URL across releases and
  are now revalidated, so a browser no longer keeps an old copy after an upgrade.
- `TRACKER_PROVIDER` is read the same way at startup validation and at dispatch. A value such
  as `Webhook` passed validation and then ran no tracker without a message. The server now
  uses the lowercased, trimmed value, and logs an error for a provider it does not know.
- One pending waiver request per finding now holds when requests arrive at the same time. Before, eight simultaneous requests for one finding could create several pending requests; the others now answer 409 `waiver_request_exists`.
- `PUT /api/v1/projects/{slug}` writes only the fields the request names. Two admins changing different fields (for example the name and the default branch) at the same time no longer lose one of the changes.
- Revoking an API key that is already revoked answers 404 instead of 204. It no longer moves `revoked_at` forward or writes a second revoke audit line.
- `GET /api/v1/auth/apikeys` returns `expires_at` for each key, as the API reference says. The API keys page showed every key as never expiring; it now shows the real end date, and a key past its expiry reads "Expired" and stays listed until it is revoked.
- The seeded system account can no longer be added to a project or team by user id (adding it by email was already refused), and the last-admin check no longer counts it as an admin who can sign in. A project whose only other admin seat was the system account is guarded like one with a single admin.
- A refresh token that is used twice (the sign-in it belonged to is revoked) and a wrong setup token each write an audit line (`auth.refresh`, `setup.complete` with outcome `failure`) with the client address. Token values are never logged.
- `SETUP_TOKEN` gets the refusal `JWT_SECRET` already has: a placeholder such as `change-me` or a token of a few repeated characters is refused like a short one: the startup log names the reason and first-run setup is not offered until the token is replaced.
- Deactivating an account revokes its refresh tokens in the same transaction, and reactivating it starts a new token generation, so a session from before the deactivation never works again.
- A report that names one triaged finding many times now writes one material-change
  event and one review flag for it, and reads its fixed version once. Each entry
  used to write its own event, so one report could flood the finding's history.
- A pull request no longer counts a finding of one trunk image as introduced
  because the trunk's newest scan was of another image. The baseline is now the
  newest trunk report of the uploaded report's scan scope (same scanner, target,
  artifact name and environment), and the earlier scans that answer for a filtered
  baseline come from that scope too. Without a trunk report in the scope, the
  newest trunk report of the scanner is used as before.
- `specht-adapter` no longer exits 2 when the server answers `409 duplicate_report` (the same report uploaded again, as when a job reruns without a code change). It prints that the report was already uploaded and exits with the stored verdict: the project gate, or the change-scoped verdict for the commit. It still exits 2 when that verdict cannot be read.
- `specht-adapter` prints the scan filter it declares (`declaring scan filter: severities=..., fixable_only=...`) with the flag or variable each part came from, so a filter taken from `TRIVY_SEVERITY` or `TRIVY_IGNORE_UNFIXED` is visible in the job log.
- A filtered trunk scan no longer makes the trunk's own open findings count as
  introduced by a pull request. A finding the baseline's declared filter may have
  hidden is judged by the newest earlier full scan of that branch that could have
  seen it, and without one it is classified as if the base was never scanned.
- `POST /api/v1/projects/{slug}/waivers/check-match` answers 404 for a finding id that
  does not exist or belongs to another project (it answered 500 and 403), and 400 for a
  malformed id.
- Linking a team to a project now requires that the caller can see the team (they belong
  to it, it is linked to a project they reach, or they are a global admin). A team they
  cannot see answers 404 and its name is not returned.
- The stale report sweep measures a report's age on the database clock, so a server
  whose clock runs ahead no longer fails an upload that is still running. A report that
  was already marked failed can no longer be set back to completed by a late upload;
  the upload answers 409 `report_interrupted` and the scan has to be sent again.
- The analysis expiry sweep works in batches of 500 findings, skips rows an upload or a
  triage holds, and no longer deadlocks with a report upload or delays other projects'
  rows. Skipped rows are reset by the next sweep. A new index on `findings.analysis_expires_at`
  keeps the sweep from scanning the whole table.
- A report that names one finding thousands of times no longer takes minutes to ingest. A
  SARIF run with 23,000 results in one file and rule (3 MiB) ran past the request limit and
  the client saw the connection close, because every result updated the same finding row
  inside the ingest transaction and each update was slower than the last. The row is now
  written for the finding's first and last result, and the same report ingests in about one
  second.
- An ingest that outlives the 2 minute processing window now stops at the window. It used to
  stop 30 seconds after the response deadline had passed, so the client saw the connection
  close instead of the error response.
- A branch can no longer pass the introduced-only gate by pushing again. When no
  baseline resolves from `base_revision` (the target branch was never scanned, or a
  push build sent no base ref), a finding the previous report in the same scan scope
  recorded as introduced stays introduced while the new report still observes it.
  This applies only to change branches: the report names a `base_revision` other than
  its branch, or an earlier report on the branch did. Push builds on a branch that
  never named a base, such as `main`, keep counting only findings new to the project.
  `introduced_count` in the ingest response counts the carried findings too.
- The pull request check for one report annotates every finding that report's
  introduced-only gate blocks on, and a replayed upload returns the introduced count
  the report recorded. Both used to list only the findings first attributed to that
  report, so a finding carried from an earlier push failed the check with no
  annotation and a replay counted it as pre-existing.
- Slack notifications now show the CVE, package, project and severity as attachment fields and
  link the title to the first advisory reference. Slack ignored the keys sent before, so the
  channel only saw the titles. The generic webhook payload is unchanged.
- A cold-start watcher round that creates many findings is sent as several Slack messages of at
  most 50 attachments, and several webhook deliveries of at most 200 rows, in order. Slack
  rejects a message with more than 100 attachments, so the whole round used to be dropped.
- The tracker event sent when a verification marks a finding fixed now carries the project slug,
  like the created and regression events, so receivers that route by project get it.
- An OSV answer over 32 MiB now fails with a size error. It used to be cut at 32 MiB and
  parsed or stored as evidence as if it were complete.
- `LOG_LEVEL` is applied in any letter case. `LOG_LEVEL=WARN` passed validation but the
  server ran at info.
- JSON request bodies with content after the first JSON value (such as
  `{"a":1} GARBAGE`) are refused with 400 instead of being read up to the first value.
- The web app's HTML, JavaScript and CSS are served with `charset=utf-8`, and its responses
  carry `Strict-Transport-Security` behind a trusted TLS-terminating proxy, as API
  responses already did. The first page load used to go out without it.
- The sign-in page now ignores a `redirect` that holds a control character or a backslash. A
  value such as `/<tab>/host` was accepted, and browsers read it as `//host`.
- The change page no longer says a passing scan "found no new finding" at the severity floor
  when waivers or dismissals made it pass. It says no new finding at the floor is left
  blocking the change, and names the waived count.
- The change page no longer says Specht recorded its verdict when the scan uploaded, or that a
  passing scan "did not examine" earlier blockers. The server stores no per-report verdict:
  the page works it out now from the report on screen and today's findings and waivers.
- On a 360 px phone the change page wraps a long branch name and the title and location of an
  earlier blocker instead of scrolling sideways.
- Verifying a fix now needs the latest report to have covered the finding's kind, the same
  proof auto-close uses. A Trivy report with no vulnerability result class used to verify a
  vulnerability finding as fixed; the answer is now inconclusive and the finding stays open.
- A Trivy document that lists no result class (an empty `Results` array) is stored with
  `scan_completeness` `unknown` instead of `complete`, so the change view no longer says
  it scanned the target in full.

### Security

- The server refuses to start when `WATCHER_SLACK_URL` or `WATCHER_WEBHOOK_URL` is a plain `http`
  URL to a host other than loopback, also with `WATCHER_ENABLE` off. Waiver notices use both
  channels whether or not the watcher runs, but the URLs were checked only with the watcher on, so a
  mistyped `http://` URL sent signed notices in clear text.

- An API key reads a finding's assignee as an id with an empty `name`. Before, `assignee.name`
  gave a key the person's display name, or their email address when they set none, while the member
  list and waiver history give a key no names.

- `POST /findings/bulk-analysis/undo` answers 404 when an id matches no finding, as it does for a
  finding in a project the caller cannot see. Before, an unknown id came back as a per-item
  `analysis_conflict` while a hidden finding answered 404, so any signed-in user could test which
  finding ids exist in other projects.

- The database init script refuses a `POSTGRES_PASSWORD` or `SPECHT_APP_DB_PASSWORD` that
  contains `change-me` or `changeme`, in any case, and names the variable. Before, it refused only
  an empty password, so a `deploy/.env.prod` copied from the example without editing ran Postgres
  with the placeholder passwords published in the repository. The server already refused such a
  `JWT_SECRET`.
- The server and adapter are built with Go 1.27.4, which fixes GO-2026-6859: an HTTP/1 server
  could crash on a data race between `http.MaxBytesReader` and the request headers. Specht wraps
  request bodies in `MaxBytesReader`, so a client could take the server down. Go 1.27.3 was affected.

- The compose deployment runs the server's queries as `specht_app`, a role with only
  `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the tables and `USAGE` on the sequences.
  Migrations run as `specht`, the owner, through the new `MIGRATE_DATABASE_URL`, which
  falls back to `DATABASE_URL` when unset. Before, the server queried as the bootstrap
  superuser, so a SQL injection or a leaked `DATABASE_URL` could alter or drop tables,
  truncate the waiver deletion log, or run shell commands in the database container
  through `COPY ... PROGRAM`. A new database gets the role
  from `deploy/postgres/initdb/10-specht-app-role.sql`. **Upgrade step:** an existing
  compose install must set `SPECHT_APP_DB_PASSWORD` and run that script once before it
  starts this version (deploy/README.md, "Database roles"); compose refuses to start
  without the password. The server logs a warning at startup when `DATABASE_URL` is a
  superuser or owns the tables.
- `SSO_ADMIN_GROUPS` now takes back the admin role it granted. An account that became a
  global admin through an admin group goes back to member at its next SSO login without
  one, including a login whose groups claim is missing, and its open admin sessions stop
  at their next request. Admin roles granted any other way (first-run setup,
  `ADMIN_EMAILS`, `PUT /api/v1/users/{id}/role`, `specht grant-admin`) are never taken
  back, and the last active admin keeps the role with a warning. Each change writes an
  `audit=user.role` line with `principal_id=sso`. Admins that existed before this release
  count as granted by hand; to hand such an account over to the IdP, demote it and let
  its next SSO login promote it again.
- `specht reset-password` refuses an account that signs in only through SSO and has no
  local password, as the reset link on the Admin page already did. It used to give such an
  account a password. `--allow-sso-account` does it anyway, for an identity provider that
  is down; the command then says the account now has a local password, and the audit line
  carries `detail="allow-sso-account: ..."`. A reset that races the account's first SSO
  link writes nothing and asks to run the command again.
- `specht`, `specht-mcp` and `specht-adapter` no longer follow a redirect that changes the
  scheme or host of the API request. An `https` server that answered with a redirect to
  `http://` on the same host name used to get the API key resent in clear text.
- The CVE watcher escapes an advisory id before it puts the id in the OSV record URL and
  skips, with a log line, an id that is not letters, digits and `. _ : + -` (128 characters at
  most). An id with `/`, `?` or a control character used to change the request path or fail the
  whole poll.
- The EPSS feed reader skips a row whose score or percentile is not a finite number in
  [0, 1], and logs it. A `NaN` score used to be stored and made every finding response for
  that CVE come back without a body.
- Finding titles and other one-line scanner text lose ANSI escape sequences and
  control characters, and CR and LF become a space, before they are stored. A
  scanner title could clear the adapter's log line or a GitHub annotation line
  and print a forged gate verdict. Descriptions, fix descriptions and code
  snippets keep their line breaks. Fingerprints, target names and dimension
  values keep their spelling, so no finding or scan scope changes identity.
  Findings stored before this release keep their titles until a scan reports
  them again.
- A change can no longer shed its blockers by pushing again under another
  environment, artifact name or branch name, or with no base. Carrying introduced
  findings forward depended on the previous report in the same scan scope, which
  those fields define. A report of a change with no usable baseline now counts a
  finding as pre-existing only when the trunk still has it, and as introduced
  otherwise. With a default branch set, every report off that branch counts as a
  change. Projects that never scan their trunk now see every finding a change
  observes as introduced, including findings shared with other open changes;
  scanning the default branch, or waiving the shared findings, keeps them off
  the change gate.
- Once a project names its default branch, only reports on that branch are
  baselines for the introduced-only gate. A report without a branch, or on any
  other branch, used to be accepted when its branch had never named another base,
  so an ingest key could upload the branch's blockers under a fresh branch name
  or no branch and name that report as the base.
- Stored scan evidence redacts more credential keys. Key names are compared lowercased with `-` and
  `_` removed, so `x-api-key`, `privateKey` and `ssh_private_key` match, and `credentials`,
  `passphrase`, `pwd` and `cookie` (as a whole name or a suffix) are added. A credential-named list
  or object is replaced whole, so `db_password: [{"value": "..."}]` no longer keeps its value.
  Trivy image reports also lose the values of `Metadata.ImageConfig.config.Env` (the `NAME=` part
  stays) and every `history[].created_by` command.
- `specht reset-password` and `specht grant-admin` write an audit line (`user.reset_password` or `user.role`, principal `cli`, the account id as target) on success and on failure. `grant-admin` now refuses a deactivated account, as the `ADMIN_EMAILS` bootstrap does.
- `specht`, `specht-mcp` and `specht-adapter` refuse an `API_URL` with plain `http://` to a host that is not loopback, because the API key or session token would be sent unencrypted. `SPECHT_ALLOW_INSECURE_HTTP=1` allows it for a server on a trusted network.
- MCP tool results print every scanner- or user-supplied value (titles, paths, names, comments, branch and commit names) as one double-quoted string with newlines escaped, and error messages on one line. A finding title can no longer add list entries or text that looks like the tool's own output to a result.
- `specht-adapter` and the GitHub Action script print finding titles, file names, branch names and server error messages on one line with terminal escapes and bidirectional overrides removed. A scanner-supplied title can no longer start a line with `::` and forge or hide workflow commands such as `::notice::`, `::add-mask::` or `::stop-commands::` in the CI log.
- A report filtered by severity no longer closes a finding it omits. The filter
  test read the severity the finding had when last seen, so a finding the scanner
  re-rated below a HIGH,CRITICAL filter disappeared from the next filtered report
  and was closed as fixed. The server cannot see the new rating, so only an
  unfiltered scan, or a filter that lists every severity, closes findings by
  absence now, and verifying a finding against a severity-filtered report stays
  inconclusive. Fixable-only reports still close omitted findings that have a fix.
- A `base_revision` can no longer make a branch's own blockers pre-existing. The
  introduced-only gate, the ingest verdict and the pull request check used any
  report the base revision resolved to as the baseline, so a blocked branch passed
  by naming itself, one of its earlier commits or another blocked branch as its
  base. A baseline must now be a report of another branch that never compared its
  reports against a different base. Otherwise the report is classified as if its
  base was never scanned, and what the branch introduced earlier stays introduced.
  A default branch that was once a pull request head stops being a baseline too,
  since the server does not know the default branch.
- An invite link works only while the account that made it is active and could still make it: after its creator is deactivated, removed from the project, demoted below the invite's role, or loses global admin, the link answers like an expired one. Deactivating an account also revokes the open links it made.
- A report whose JSON values are packed tighter than the memory budget charges for is
  refused with `422 too_many_findings` before it is decoded. Under the 64-level nesting cap,
  bodies of one-key objects or alternating objects and arrays still peaked at 75x to 99x
  their size (the budget charges 64x), so a few concurrent uploads could use more memory than
  `INGEST_MEMORY_BUDGET` allows. The server now estimates each document's decoded size and
  refuses one past 40x its length. Each element of a scanner's finding arrays is priced at
  5.5 KiB on top of its JSON, so a report of minimal findings (26 bytes each) is refused too:
  it used to grow the server's memory by up to 223x its size. Captured reports estimate at 6x
  to 20x, so they are unaffected.
- Self-service registration is closed unless `REGISTRATION_ENABLED=true`.
- An SSO exchange code works only in the browser that started the login. The
  exchange refuses a code from a browser without that login's `sso_state_<id>`
  cookie with `403 sso_browser_mismatch`, and the code stays valid. A login
  started on one device must finish on that device.
- Forwarding headers are trusted only from the CIDRs in `TRUSTED_PROXIES`.
- Request bodies are size-capped, and ingest rejects oversized reports with
  413.
- The MCP bridge hides state-changing tools unless `MCP_ALLOW_MUTATIONS=true`.
- The rate limiters hold at most 100,000 client buckets each. When that is
  full, clients without a bucket share one, so a flood of new addresses is
  throttled without evicting anyone already tracked.
- Every per-IP rate limit counts an IPv6 client by its /64 prefix instead of
  its full address, so rotating through addresses in one network no longer
  gives a fresh login budget each time. IPv4 stays per address, and an
  IPv4-mapped IPv6 address counts as the IPv4 address.
- Repeated failed password logins for one email now slow that account down,
  whichever address they come from. After three failures in a row the account
  waits 1 second, then 2, 4 and so on up to 60 seconds. Sign-in attempts during
  the wait get `429` with `Retry-After` and are not checked against the
  password. A successful sign-in resets the count, and it clears on its own
  after 15 minutes without a failure. There is no lockout, and unknown emails
  are counted the same way so the wait does not reveal which accounts exist.
- The per-account sign-in delay no longer shares one counter between emails
  when its table is full. Before, a flood of made-up emails could push every
  other account onto one shared counter and refuse real users' sign-ins with
  `429`. Now a new email takes the place of the stalest entry that has not
  started waiting yet, and if every entry is waiting the new email is only
  limited by the per-IP login bucket.
- Behind a trusted proxy, every `X-Forwarded-For` line is read, not just the
  first. A proxy that adds its own line (HAProxy `option forwardfor`) used to
  leave the client's line first, which let a client pick the address its rate
  limit bucket was keyed on. The client is now the rightmost entry that is not
  a trusted proxy, and `X-Real-IP` is used only when `X-Forwarded-For` gives no
  usable address.
- `PUT /api/v1/me/password` now slows wrong current passwords per account, the
  same way sign-in does, and both count together. Before, a stolen access token
  could guess the current password from many addresses. After three failures
  in a row the answer is `429` `too_many_attempts` with `Retry-After`, and the
  password is not checked during the wait. A correct current password resets
  the count.
- First-run setup stays available until a global admin exists. A stranger who
  registers before you no longer closes it. If the address you enter at setup
  already belongs to an account, setup answers 409 and you pick another one.
- `ADMIN_EMAILS` promotes only accounts that proved the address: the account
  first-run setup created, or one that signed in through SSO while the identity
  provider reported the email as verified. A password-registered account is
  never promoted, and neither is a deactivated one. If you relied on
  registering a listed address and restarting, create the admin with first-run
  setup, sign in with SSO, or run `specht grant-admin`. At startup the server
  logs one warning for each listed address whose account is not promoted.
- An API key whose stored scopes include anything other than `ingest` and
  `read` is refused with 401, like an unknown key. The API never mints an
  `admin` scope, and a key given one directly in the database used to pass the
  route check and then fail with 500 on most reads. Project management routes
  are for people with a role on the project, and every API key gets 403 there.
- Deactivating an account revokes every API key it created, in every project,
  and writes one audit line per key. Reactivating the account does not bring
  the keys back. A key whose creator is deactivated is also refused at
  authentication, with the answer an unknown key gets.
- Signing in through SSO for the first time into an account that already
  existed revokes every API key that account created before the link, in the
  same transaction as the link. Someone who registered the address first can
  no longer keep a key to the account the owner then takes over.
- A password reset link no longer works for an account that is deactivated or
  that has no local password because it signs in through SSO. The link answers
  the same "not valid" error an expired one gives. Before, such a link could
  still set a password on the account.
- Deactivating an account, setting its password again and clearing its password
  now end every password reset link the account had pending, in the same
  transaction. Before, a link issued earlier still worked after any of these,
  and reactivating a deactivated account brought it back. Issuing a link also
  waits for a deactivation in flight and then refuses the account.
- Linking an existing account to a first SSO sign-in now clears its password,
  ends its sessions and refresh tokens, retires its pending password reset
  links and revokes the API keys it created, all in one transaction with the
  link. Before, a failure between those steps could leave a linked account that
  still had the previous holder's password and refresh tokens, and an old reset
  link could give that holder a password again.
- Creating an API key now serialises with the deactivation of its creator. A
  key request that had passed sign-in just before the deactivation used to be
  able to commit after the deactivation revoked the account's keys, and that key
  worked again once the account was reactivated. The request now gets `403` when
  the creator is deactivated, and a key stored a moment earlier is revoked with
  the rest.
- Email addresses are now lower-cased for ASCII letters only, and an address
  with another character that has a different lower case (for example the Kelvin
  sign U+212A, which Go and some PostgreSQL locales fold to a plain `k`) is
  refused as an invalid address at registration, invites, member lookups and
  recovery commands, and matches no account at sign-in or SSO. Before, an
  identity provider that vouched for `Kate@corp` spelled with the Kelvin sign
  could link to the account `kate@corp`. An `ADMIN_EMAILS` entry written that
  way is skipped with a warning.
- A password reset link stops working when the account is deactivated, when its password
  changes, and when a single sign-on link removes the password. It is also refused for a
  deactivated account and for an account that signs in through single sign-on. A link a
  previous owner of the address kept can no longer set a password after the real owner
  signed in.
- Linking an existing password account to single sign-on now ends the previous owner's
  password, sessions, refresh tokens, reset links and API keys in one step, so a failure
  halfway cannot leave a linked account with the old credentials.
- Creating an API key checks that its creator is still active and holds the creator's row
  while it does, so a key created while the account is being deactivated no longer
  survives it.
- Email addresses are matched with ASCII case folding only. An address that contains a
  non-ASCII letter with a lower-case form (for example an upper-case accented letter or the
  Kelvin sign) is refused at registration and sign-in, because it could match a different
  account than the one shown. Type such an address in lower case.
- A sign-in now ends after an absolute lifetime, 30 days by default
  (`SESSION_MAX_AGE`, for example `720h`). Before, a client that kept
  refreshing renewed its session a week at a time forever, so a deactivated or
  stolen session never expired. A refresh after the limit answers `401`
  `refresh_failed`, like an expired token, and the user signs in again.
  Sessions that already exist get 30 days counted from their latest token.
- A refresh token is single-use, and reusing one only ends the sign-in it
  belongs to, not the user's other devices. Any second use of a rotated token,
  however soon after the first, answers `401` `refresh_reused` and revokes that
  sign-in's tokens, successor included. Logging out with a rotated token does
  the same. The web client keeps one refresh in flight at a time and shows a
  message on the sign-in page when the server ended its session this way. A
  script that refreshes the same token from two processes at once now loses
  its session and has to sign in again.
- A password change and the host `reset-password` command now end the
  account's refresh tokens in the same transaction that starts the new token
  generation, and a refresh locks the account row when it stores its
  successor. Before, a refresh that was in flight during the change could
  store a token that the change had already passed over, and that token kept
  the old session alive.
- Expired refresh tokens, and ones revoked more than 7 days ago, are now
  deleted. The `refresh_tokens` table used to grow by a row on every sign-in
  and every refresh, forever. The sweep runs at startup and then every
  `LIFECYCLE_SWEEP_INTERVAL`, and deletes at most 50,000 rows per run.
- The email address an SSO provider sends on a first login now has to pass the
  checks registration applies: at most 254 bytes, no control characters and a
  bare address. A claim that fails is refused with `403` and a message that
  names the provider's address, and no account is looked up or created.
- Email addresses are capped at 254 bytes and display names at 100 characters
  on registration, first-run setup, invite links, adding a member by email and
  the profile update. Before, only the 1 MiB request body limited them. A name
  over the cap is refused with `400` `invalid_display_name` on the profile
  update, and with the usual credential error on setup and invite acceptance.
- Audit lines for sign-in and registration now carry the masked email
  (`a***@example.com`) instead of the address as typed, on success and on
  failure. The audit logger also escapes control characters, such as a newline
  or an ANSI escape sequence, in the project, target, request id and error
  fields, and cuts those fields at 512 bytes, so a crafted value cannot forge a
  second event or repaint an operator's terminal.
- Outbound requests (the SSO provider, CVE detail providers, tracker and watcher webhooks)
  now also refuse addresses in 0.0.0.0/8, 6to4 (2002::/16), IPv4-compatible (::/96), Teredo
  (2001::/32), site-local (fec0::/10), 100::/64 and the ORCHID ranges. A hostname that
  resolved into one of them could reach an internal IPv4 host through a relay or a DNS64
  gateway.
- Outbound requests also refuse the SIIT IPv4-translated range (`::ffff:0:0:0/96`),
  6to4 relay anycast (192.88.99.0/24), 2001:2::/48, 3fff::/20 and 5f00::/16. A hostname that
  resolved into the SIIT range could reach an internal IPv4 host through a translator. The
  deploy guide now also says that behind a TLS proxy missing from `TRUSTED_PROXIES` the SSO
  sign-in cookie is sent without `Secure` and no HSTS header is set.
- With `SSO_ENABLE=true` the server now checks the SSO settings at startup and refuses to
  start, naming every problem, when the issuer, client id or redirect URI is missing, when
  the issuer or redirect URI is not an absolute `https` URL (`http` is accepted for a
  loopback host only), or when the client secret is empty. A public identity provider
  client can set `SSO_PUBLIC_CLIENT=true` to allow the empty secret. Before, an empty
  secret was accepted and silently switched PKCE off.
- The web app no longer accepts a session token from the URL fragment (`#sso_token=...`). The
  server stopped sending one when single sign-on moved to a one-time exchange code, but the
  page still installed any token it found there while an SSO sign-in was pending, so a crafted
  link could sign the visitor into the sender's account. Only the exchange code is read now.
- A single sign-in is now bound to the browser that started it. Before, the PKCE verifier
  and the OIDC nonce were computed from the `state` value that also appears in the callback
  URL, so anyone who obtained an unused callback URL (from a log, a browser extension or a
  shared device) could set a cookie of their own and finish the victim's login. Each login
  now gets a signed `sso_state_<id>` cookie with a random secret, the verifier and nonce are
  derived from that secret, and a callback without the matching cookie is refused before the
  code is sent to the identity provider. Several tabs can sign in at once, a browser keeps at
  most four pending logins, and a login cookie expires after 10 minutes. PKCE is now also sent
  when no client secret is configured, and the `redirect` return path is limited to 1024 bytes.
  The cookie is signed with a key derived from `JWT_SECRET`. Sign-ins in flight during the
  upgrade fail once and succeed on retry.
- Updating or deleting a waiver now writes an audit line with the person, the project and
  the waiver. Deleting a waiver keeps a copy of the waiver, its scope and its event history
  in an append-only record, so a change that lets findings through the gate cannot be erased.
- A waiver context written with the documented `environment_id`, `target_id` and
  `artifact_id` keys now keeps those ids. The server used to ignore them and store a context
  that named nothing, so the waiver covered only findings without an environment. A context
  that names no environment, target or artifact is now refused, and an old one stops matching
  instead of applying to every finding. A waiver with no environment in its contexts applies
  in every environment.
- A waiver scoped to one environment no longer covers a finding that another environment
  also reported. The gate used the environment of the newest scan, so a dev scan after a
  production scan of the same code let a dev waiver cover the production finding. The waiver
  now has to cover every environment that reported the finding.
- A waiver scoped to an artifact or target, or to a mix of environments and artifacts, no
  longer covers a finding because of the newest scan. A dev-image scan after a production scan
  let a dev-image waiver cover the production finding, and a waiver for `{dev}` and
  `{production, batch image}` covered a production finding on another image. The environment,
  target and artifact of every scan that reported the finding must now fit one of the waiver's
  contexts together. A context row that names nothing no longer counts as covering an
  environment.
- Creating or updating a waiver checks that every finding, environment, target and artifact
  it names belongs to the project. An id from another project used to be accepted and a
  missing id answered 500. Both now answer the same 404, and a malformed id answers 400.
- The pull-request check answered 500 for a `report_id` that does not exist but 403 for one
  that belongs to another project, which let a caller probe for report ids. Both now answer
  403 `project_access_denied`. A malformed `report_id` on the pull-request check and on the
  introduced-only gate answers 400 `invalid_id` instead of 500.
- With rate limiting on, an API key now has its own request budget. Before, all keys
  made by one person and that person's browser session shared one, so a busy CI key could
  lock out other projects' keys and the web UI.
- With rate limiting on, requests with an invalid or non-bearer `Authorization` header
  now count against the per-address limit and get `429` once it is used up. Before, any
  such header skipped the per-address limit, so made-up keys could be tried without limit.
- Report ingest now checks its metadata. `commit_sha` may hold at most 64 letters, digits,
  `.`, `_` and `-`. `branch` and `base_revision` may be at most 255 bytes, `environment` 64,
  and `owner`, `digest` and the `artifact_*` fields 255. `changed_files` may list at most
  5000 files of at most 1024 bytes each. A value over a limit, or one with a control
  character such as a newline, is refused with `400 invalid_field` that names the field.
- A failed ingest no longer leaves environment, target or artifact rows behind. Before, a
  report that failed after those rows were created kept them, and made-up names piled up in
  the environment list and the waiver pickers.
- An ingest no longer stops halfway when the client hangs up. The write phase now runs to
  its end, still bounded by the server's own time limit, and a report that fails is marked
  failed even if the request was cancelled. Before, a CI job that timed out left a report
  stuck in `processing` and findings with no occurrence that no later scan could close.
- The stale-report sweep now marks a report that has been `processing` for more than 10
  minutes (it was 15) as failed and removes the findings that report created and no
  occurrence supports. Findings it only brought back from archive, or that someone had
  already triaged, are archived instead.
- A signed-in user with no access to a project can no longer hold every ingest slot and make
  every tenant's CI get `503 ingest_busy`. Report ingest now reads only the start of the body
  (64 KiB) to find `project`, checks that the caller may ingest into it, and answers `403`
  before it reads or decodes the rest. Put `project` before `raw_data` in the JSON body: a
  body that names its project later is refused with `400 missing_field`. A body that repeats
  `project` with another value is refused with `400 invalid_field`.
- A slow upload no longer holds an ingest slot. The slot is taken only after the whole body
  has arrived, and the body has 30 seconds (`408 request_timeout` otherwise). One user or API
  key may hold at most half of the ingest slots at once, and its ingests share half of the
  ingest memory budget. A single large report is charged against the whole budget, so it can
  hold more than half of it. Its further requests wait in their own queue and get
  `503 ingest_busy` with `Retry-After`, and other callers are not delayed.
- One project can no longer hold every ingest slot. The limit was per caller, so a project
  manager's session plus one API key (or two keys) could together fill all 8 slots and the
  whole memory budget, and another project's CI got `503 ingest_busy`. A project is now held
  to half of `INGEST_MAX_CONCURRENCY` (4 at the default, at least 1), whatever the number of
  callers behind it, and its ingests share an allowance of half of `INGEST_MEMORY_BUDGET`.
  The allowance does not lower one ingest's charge against the whole budget, so a single
  large report can still hold more than half of it. A single-project install
  runs at most 4 ingests at once at the default; raise `INGEST_MAX_CONCURRENCY` if its CI
  needs more.
- A password sign-in whose password check was still running when the account changed no
  longer gets a session. Signing in through SSO for the first time into an account
  (which clears its password), changing the password, and deactivating the account each
  used to be able to commit inside the check, and the sign-in then returned a working
  access token and a refresh token that the change never saw. The server now confirms
  under a row lock that the account is active, has the same password hash and the same
  token generation, and otherwise answers the same "invalid email or password" as a wrong
  password.
- Creating an API key now also checks the creator's token generation under the row lock.
  A key request that had passed sign-in just before the creator's first SSO sign-in
  used to commit after the link revoked the account's keys, and the key stayed live on
  the account the owner now holds. The request now gets `403`, the same answer as for a
  deactivated creator.
- Linking an existing account to a first SSO sign-in now locks the account row and checks
  again that it is not deactivated. A deactivation that committed between the check and
  the link used to leave a deactivated account with a proven email, and its SSO sign-in
  then received tokens. The link now answers the same "not provisioned" refusal as any
  other deactivated account and changes nothing.
- A deactivated account no longer counts as a project admin. The last admin who
  can sign in cannot leave or step down just because a deactivated admin still
  holds a row, and a deactivated admin can be removed from the roster.
  Deactivating an account that is the only active admin of a project now
  answers 409 `sole_project_admin` and lists the projects; send `{"force":
  true}` (or `specht users deactivate --force`) to go ahead.
- The sole-admin check on deactivation now runs in the deactivation's transaction,
  under the membership lock of each project the account administers. Before, two
  deactivations of a project's two admins, or a removal racing a deactivation, could
  both pass the check and leave the project with no admin who can sign in. A promotion
  of the account to admin of a project now waits for its deactivation, and the other way
  round, so it cannot slip in between the checks. Accepting an invite no longer deadlocks
  with a deactivation or a role change when the creator and the invitee are both admins.
- A report upload no longer lands when its API key is revoked or expires, or its creator
  or, for a session upload, the signed-in account is deactivated or its session ended
  (a password change, a reactivation), before the body finishes arriving. The ingest transaction now locks the key and the account and answers `401`
  as a revoked key does. Before, such an upload was stored with `201`.
- When PostgreSQL ends a request's transaction as a deadlock victim, the deactivation,
  role change, membership, invite and report routes answer `503` `retry_later` with
  `Retry-After: 1` instead of `500`. Nothing was saved, so the request can be repeated.
- `PUT /api/v1/projects/{slug}/waivers/{id}` answers `404` for a waiver of another project
  and for an id that does not exist, whatever the body holds. Before, an emptied
  `conditions` list gave `404` for the first and `400` for the second.
- The `waiver_deletions` archive now refuses `DELETE` and `TRUNCATE` as well as `UPDATE`,
  including from the application's own database role. Deleting a project still removes
  its archived records.
- A person whose manager or admin rank on a project comes only from a linked
  team can no longer grant manager or admin through a member row, a team link
  or an invite. Before, they could write a direct admin row for themselves and
  keep admin after the team was unlinked. Granting member level is unchanged,
  and a direct manager or admin keeps their own role as the limit.
- A project manager can no longer undo an admin's promotion by changing or
  removing the same person at the same moment. The rule that a manager may not
  touch an admin is now checked on the person's role as it is when the change
  is saved, not on an earlier read.
- Updating or deleting a project, listing, linking and unlinking its teams, and
  setting its policy or policy overrides answered differently for a project that
  exists and one that does not, which let any signed-in account find out which
  project slugs exist. They now answer 403 `project_access_denied` in both
  cases (a global admin still gets 404 for a missing project). A missing slug
  no longer answers 400 or 500 on these routes.
- Behavior change: the team directory is limited to the teams a person belongs to
  and the teams linked to a project they can reach. `GET /api/v1/teams` no
  longer lists every team of the instance to anyone with one project, and a
  team outside that set answers 404 on `GET /api/v1/teams/{id}/members` and on
  adding or removing members, the same as a team that does not exist. Global
  admins still see every team. A project manager now links a team from the ones
  they can see; a global admin can link any team. See "Who sees which teams" in
  `deploy/README.md`.
- Changing a password, and resetting one from the server's recovery command, now write the
  new hash, start a new token generation and revoke the refresh tokens and pending reset
  links in one transaction under the account row lock. They used to revoke first and write
  second as separate statements, so a password sign-in that stored its session between the
  two kept a refresh token that the new password never ended. A password change also
  refuses to write if the account was linked to SSO (which clears its password) after the
  current password was checked, instead of giving the account a password again.
- A password change now stores the caller's own new session against the hash and token
  generation the change wrote, the way a password sign-in stores its session. An SSO link
  that committed right after the change used to leave that session alive under a
  generation the link never expected. The change now answers 409 `account_changed`, issues
  no session, and the caller signs in again.
- Watcher and tracker webhook failures no longer write the endpoint URL to the log. A Slack
  incoming-webhook URL or a tracker URL with a token in its path or query used to appear in
  the transport-error line. The log now names the scheme and host and the cause only.
- Startup fails when `WATCHER_SLACK_URL`, `WATCHER_WEBHOOK_URL` (watcher enabled) or
  `WATCHER_WEBHOOK_URLS` (`TRACKER_PROVIDER=webhook`) is not `https`. `http` stays allowed for a
  loopback host. The error names the variable and does not repeat the URL.
- Slack notifications escape `&`, `<` and `>` in finding titles, package names, CVE ids and project
  names, so a hostile advisory summary such as `<!channel>` is shown as text and no longer pings
  the channel or renders a link.
- One project can no longer fill the CVE detail fetch queue and starve the others. Each
  project holds at most 8 waiting fetches. When a fetch cannot be queued, because the
  queue is full or the project used its share, the CVE detail now reports the provider as
  `error` instead of `pending`, so the page stops waiting for a fetch that will not run.
- Reading findings no longer starts one EPSS and KEV refresh per CVE without a limit. Four
  refreshes run at once with up to 256 waiting, and a read past that serves the cached value.
  Only well-formed CVE ids (`CVE-YYYY-NNNN`) are refreshed, and a failed KEV download is not
  repeated for a minute.
- The OSV watcher client now refuses redirects and connections to private, link-local
  and other non-public addresses, as the CVE detail providers and notifiers already
  do. A loopback endpoint is still allowed. An OSV mirror on a private address is
  refused, and so is egress through `HTTPS_PROXY`.
- A failed OSV request records only the status code and its standard reason in the
  watcher's last error (shown by `GET /api/v1/watcher/status`) and in the logs. It no
  longer includes up to 512 bytes of the response body.
- The EPSS and CISA KEV feed clients now refuse redirects and connections to private,
  link-local and other non-public addresses. A loopback feed URL is still allowed. A
  feed mirror on a private address is refused, and so is egress through `HTTPS_PROXY`.
- Report upload reserves its share of the ingest memory budget before it reads the
  body, sized by `Content-Length` (the 25 MiB limit when the length is not declared,
  shrunk to the bytes that arrive). A request the budget cannot hold now gets
  `503 ingest_busy` without its body being buffered, so many API keys can no longer
  hold request bodies in memory outside `INGEST_MEMORY_BUDGET`.
- Report upload holds one byte of the ingest memory budget per byte of body while the
  body is read, a 64 KiB chunk ahead of the bytes that have arrived. A declared
  `Content-Length` only bounds the read, so idle connections that declare a large body hold
  a chunk each. The 64x charge for decoding is taken once the whole body is in memory. A
  request the budget cannot hold gets `503 ingest_busy` without its body being buffered,
  so many API keys can no longer hold request bodies in memory outside
  `INGEST_MEMORY_BUDGET`, and a slow upload does not keep other projects' uploads waiting.
  One upload at a time waits for its decoding charge, so two uploads that cannot both be
  charged no longer both fail with 503 when either would fit alone, and an upload waiting
  for memory no longer holds up smaller uploads whose memory is free.
- The embedded web app compresses each file once and serves the stored gzip bytes with
  `Content-Length` and an `ETag` (answering `If-None-Match` with 304). It used to gzip
  every asset on every request, which let one anonymous client keep a CPU core busy.
- The server refuses a `JWT_SECRET` that is long enough but weak: fewer than 8 distinct
  characters (such as 32 times `a`), or a value containing `change-me` or `changeme`, which
  covers the placeholder in `deploy/.env.prod.example`. The error says to generate one with
  `openssl rand -hex 32`.
- The server logs a warning at startup when `TRUSTED_PROXIES` contains `0.0.0.0/0` or
  `::/0`, which makes every client a trusted proxy and lets it forge its address and
  protocol.
- A release tag now publishes only a commit that is reachable from `main` and whose `ci`
  run on `main` passed. Before, any successful `ci` push run for the commit was enough, so a
  tag on an unmerged branch commit could publish and sign an image.
- The server and adapter images are both built with Go 1.27.3, the release CI tests. The
  adapter was still built with Go 1.26.9, and the server with Go 1.27.2; both have fixed
  standard library advisories, among them a crypto/x509 one fixed in 1.26.10 and 1.27.3. A CI check now fails
  when the Dockerfiles use different Go builder images or when go.mod's `toolchain` line, which
  CI installs, differs from them.
