package usecase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	urlpkg "net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/minh-tg/specht/internal/auth"
	"github.com/minh-tg/specht/internal/domain"
	"github.com/minh-tg/specht/internal/intel"
	"github.com/minh-tg/specht/internal/port"
	"github.com/minh-tg/specht/internal/remediate"
	"github.com/minh-tg/specht/internal/scanner"
)

// ProjectResponse is the API representation of a project.
type ProjectResponse struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	// DefaultBranch is the branch whose reports serve as the baseline for
	// pull requests; null when unset.
	DefaultBranch *string   `json:"default_branch"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// Role is the signed-in caller's effective role on the project (admin,
	// manager or member), including team-conferred membership. Permissions
	// derive from it. Both are omitted for API keys and on list endpoints.
	Role        string              `json:"role,omitempty"`
	Permissions *ProjectPermissions `json:"permissions,omitempty"`
}

// FindingResponse is the API representation of a finding.
type FindingResponse struct {
	ID              string   `json:"id"`
	ProjectID       string   `json:"project_id"`
	FindingKind     string   `json:"finding_kind"`
	Fingerprint     string   `json:"fingerprint"`
	CurrentTitle    string   `json:"current_title"`
	CurrentSeverity string   `json:"current_severity"`
	CurrentScore    *float64 `json:"current_score"`
	State           string   `json:"state"`
	TriageStatus    string   `json:"triage_status"`
	AnalysisState   string   `json:"analysis_state"`
	GateEffect      string   `json:"gate_effect"`
	// AnalysisReason and AnalysisExpiresAt carry the recorded decision's
	// reason and expiry. AnalysisSource says who set the standing (system,
	// manual, bulk or auto_rule). ManualOverride marks a person's decision;
	// ReviewRequired marks a standing a later scan asked to be looked at again.
	AnalysisReason    *string    `json:"analysis_reason,omitempty"`
	AnalysisExpiresAt *time.Time `json:"analysis_expires_at,omitempty"`
	AnalysisSource    string     `json:"analysis_source"`
	ManualOverride    bool       `json:"manual_override"`
	ReviewRequired    bool       `json:"review_required"`
	FirstSeenAt       time.Time  `json:"first_seen_at"`
	LastSeenAt        time.Time  `json:"last_seen_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	// IntroducedByReportID and IntroducedCommitSha materialize
	// introduced-by-change attribution: the report that first
	// observed the finding and the revision it scanned. Both nil means
	// unattributed — never a guess.
	IntroducedByReportID *string `json:"introduced_by_report_id,omitempty"`
	IntroducedCommitSha  *string `json:"introduced_commit_sha,omitempty"`
	// Context is the latest observed deployment context. Nil when the
	// finding has no linked scan occurrence — missing context is explicit.
	Context *FindingContextResponse `json:"context,omitempty"`
	// Scanner is the scanner of the finding's latest observation. Set on the
	// detail view only, and nil when the scanner is not registered.
	Scanner *FindingScannerResponse `json:"scanner,omitempty"`
	// RawDataExpired and RawDataExpiresAt describe the report of the latest observation, the
	// evidence a finding was last seen in. Only the detail view computes them, so the list leaves
	// both out.
	RawDataExpired   *bool      `json:"raw_data_expired,omitempty"`
	RawDataExpiresAt *time.Time `json:"raw_data_expires_at,omitempty"`
	// Remediation is the source-aware fix guidance from the latest
	// observation. Nil only when the finding has no linked occurrence;
	// a present-but-empty guidance section means the source supplied
	// nothing usable (labeled per kind, never invented).
	Remediation *RemediationResponse `json:"remediation,omitempty"`
	// Location points at the exact package, rule, resource, file, or URL
	// when the latest observation supplies one.
	Location *LocationResponse `json:"location,omitempty"`
	// Assignee is who owns this finding. Absent means nobody does.
	Assignee *AssigneeResponse `json:"assignee,omitempty"`
	// OnlyOnBranches names the change branches of a finding seen only there.
	// Such a finding is left out of the project verdict. Absent means it counts.
	OnlyOnBranches []string `json:"only_on_branches,omitempty"`
	// Scanners names the scanners whose reports observed the finding. The
	// finding list sends it, empty for a finding no scanner reported; other
	// responses leave it out.
	Scanners []string `json:"scanners,omitempty"`
	// Suggestion is the reviewable remediation proposal for this finding,
	// built from persisted dimensions and source guidance.
	Suggestion *SuggestionResponse `json:"suggestion,omitempty"`
	// Intel carries EPSS/KEV intelligence for the finding's CVE, resolved on
	// the read path.
	// Nil when the finding has no CVE-shaped vulnerability_id dimension or
	// no configured feed knows the identifier.
	Intel *intel.Record `json:"intel,omitempty"`
}

// FindingScannerResponse names the scanner that last observed a finding and
// says whether its reports can close the finding.
type FindingScannerResponse struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	// SupportsAutoClose is false when a later scan that omits the finding leaves
	// it open: the project keeps this scanner manual, or the scanner cannot
	// close findings at all.
	SupportsAutoClose bool `json:"supports_auto_close"`
}

// FindingContextResponse carries the human-readable deployment context of
// a finding's latest observation for detail views and routing.
type FindingContextResponse struct {
	TargetName      string `json:"target_name,omitempty"`
	TargetKind      string `json:"target_kind,omitempty"`
	TargetOwner     string `json:"target_owner,omitempty"`
	EnvironmentName string `json:"environment_name,omitempty"`
	Branch          string `json:"branch,omitempty"`
	CommitSha       string `json:"commit_sha,omitempty"`
	// SourceLink is the full URL to the source code at the observed commit,
	// derived from TargetOwner (provider://owner/repo) + CommitSha + file.
	// evidence source provenance. Empty when no target owner is set.
	SourceLink string `json:"source_link,omitempty"`
}

// RemediationResponse is one finding's fix guidance with its provenance.
type RemediationResponse struct {
	Summary string `json:"summary,omitempty"`
	// URL is the scanner's page for the rule or policy, always http or
	// https. It can come with Fallback set.
	URL string `json:"url,omitempty"`
	// Source names the scanner whose observation supplied the guidance.
	Source string `json:"source,omitempty"`
	// Fallback is true when the source supplied no fix text and Summary
	// is a kind-level label instead of tool guidance.
	Fallback bool `json:"fallback,omitempty"`
}

// AssigneeResponse names the person a finding is assigned to.
type AssigneeResponse struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
}

// LocationResponse points at the affected subject.
type LocationResponse struct {
	File      string `json:"file,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// SuggestionResponse is one reviewable remediation proposal.
type SuggestionResponse struct {
	Action     string `json:"action"`
	Target     string `json:"target,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Confidence string `json:"confidence"`
	Source     string `json:"source,omitempty"`
	// Fallback is true when no real fix exists and the suggestion is the
	// generic kind-level guidance.
	Fallback         bool   `json:"fallback"`
	Package          string `json:"package,omitempty"`
	Ecosystem        string `json:"ecosystem,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
}

// suggestionFromEvidence builds the remediation suggestion from persisted
// dimensions plus the assembled remediation section. The fix summary comes
// from source guidance when present (rem.Fallback marks the kind-level label,
// which is not a fix). The URL is the scanner's own whether or not the summary
// is the label.
func suggestionFromEvidence(f port.Finding, dims []port.FindingDimension, tool string, rem *RemediationResponse) *SuggestionResponse {
	in := remediate.Input{
		FindingID: f.ID, FindingKind: f.FindingKind, Title: f.CurrentTitle,
		Dims: dimensionValues(dims), Tool: tool,
	}
	if rem != nil {
		in.FixURL = rem.URL
		if !rem.Fallback {
			in.FixSummary = rem.Summary
		}
	}
	s := remediate.Suggest(in)
	return &SuggestionResponse{
		Action: s.Action, Target: s.Target, Detail: s.Detail,
		Confidence: string(s.Confidence), Source: s.Source,
		Fallback: s.Fallback, Package: s.Package, Ecosystem: s.Ecosystem,
		InstalledVersion: s.InstalledVersion, FixedVersion: s.FixedVersion,
	}
}

// ReportResponse is the API representation of an ingested report.
type ReportResponse struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	ToolName  string `json:"tool_name"`
	// Producer names the tools the file says wrote it, such as "Gosec" for
	// a generic SARIF upload. Display only; ToolName stays the scanner.
	Producer *string `json:"producer,omitempty"`
	// RepositoryURL, PullRequestNumber, PullRequestTitle and CIRunURL say
	// where the report came from, as the uploader sent them. Each is omitted
	// when it was not sent.
	RepositoryURL     *string `json:"repository_url,omitempty"`
	PullRequestNumber *int32  `json:"pull_request_number,omitempty"`
	PullRequestTitle  *string `json:"pull_request_title,omitempty"`
	CIRunURL          *string `json:"ci_run_url,omitempty"`
	ToolVersion       *string `json:"tool_version"`
	ScanType          string  `json:"scan_type"`
	ScanTarget        *string `json:"scan_target"`
	Status            string  `json:"status"`
	TotalFindings     *int32  `json:"total_findings"`
	Branch            *string `json:"branch"`
	CommitSha         *string `json:"commit_sha"`
	// BaseRevision is the revision an incremental scan was compared
	// against; ScanMode is full or incremental; ChangedFiles lists the
	// paths an incremental scan covered. Together they keep incremental
	// scans identified and reproducible.
	BaseRevision *string  `json:"base_revision,omitempty"`
	ScanMode     string   `json:"scan_mode,omitempty"`
	ChangedFiles []string `json:"changed_files,omitempty"`
	// ScanCompleteness is the stored completeness: complete, partial or
	// unknown. Unknown means the scanner output does not say whether the scan
	// was complete. A declared ScanFilter is separate and does not change it.
	ScanCompleteness string `json:"scan_completeness"`
	// ErrorMessage explains a failed report. It holds a fixed, sanitized
	// reason and is omitted for reports that did not fail.
	ErrorMessage *string    `json:"error_message,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at"`
	// RawDataExpired is true once the retention sweep cleared the raw_data payload. Then
	// RawDataExpiresAt is the date the window ended for it; it is null while the payload is kept.
	RawDataExpired   bool       `json:"raw_data_expired"`
	RawDataExpiresAt *time.Time `json:"raw_data_expires_at"`
	// ScanFilter is what the uploader declared the scan left out on purpose.
	// It is omitted for an unfiltered scan.
	ScanFilter *ScanFilterResponse `json:"scan_filter,omitempty"`
}

// ScanFilterResponse is the declared scan filter of a report.
type ScanFilterResponse struct {
	Severities  []string `json:"severities"`
	FixableOnly bool     `json:"fixable_only"`
}

// FindingEvent is the API representation of a finding audit event.
type FindingEvent struct {
	ID        string    `json:"id"`
	FindingID string    `json:"finding_id"`
	UserID    string    `json:"user_id"`
	UserName  string    `json:"user_name,omitempty"`
	EventType string    `json:"event_type"`
	OldValue  *string   `json:"old_value,omitempty"`
	NewValue  *string   `json:"new_value,omitempty"`
	Comment   *string   `json:"comment,omitempty"`
	Changes   []byte    `json:"changes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func uuidStr(id string) string {
	return id
}

func timePtr(t time.Time) time.Time {
	return t
}

func timeOpt(t *time.Time) *time.Time {
	return t
}

func strOpt(t *string) *string {
	return t
}

func scoreOpt(n *float64) *float64 {
	return n
}

func intOpt(i *int32) *int32 {
	return i
}

func toProject(p port.Project) ProjectResponse {
	return ProjectResponse{
		ID:            uuidStr(p.ID),
		Slug:          p.Slug,
		Name:          p.Name,
		Description:   strOpt(p.Description),
		DefaultBranch: strOpt(p.DefaultBranch),
		CreatedAt:     timePtr(p.CreatedAt),
		UpdatedAt:     timePtr(p.UpdatedAt),
	}
}

func toFinding(f port.Finding) FindingResponse {
	return FindingResponse{
		ID:                   uuidStr(f.ID),
		ProjectID:            uuidStr(f.ProjectID),
		FindingKind:          f.FindingKind,
		Fingerprint:          f.Fingerprint,
		CurrentTitle:         f.CurrentTitle,
		CurrentSeverity:      f.CurrentSeverity,
		CurrentScore:         scoreOpt(f.CurrentScore),
		State:                f.State,
		TriageStatus:         f.TriageStatus,
		AnalysisState:        f.AnalysisState,
		GateEffect:           f.GateEffect,
		AnalysisReason:       strOpt(f.AnalysisReason),
		AnalysisExpiresAt:    timeOpt(f.AnalysisExpiresAt),
		AnalysisSource:       f.AnalysisSource,
		ManualOverride:       f.ManualOverride,
		ReviewRequired:       f.ReviewRequired,
		FirstSeenAt:          timePtr(f.FirstSeenAt),
		LastSeenAt:           timePtr(f.LastSeenAt),
		CreatedAt:            timePtr(f.CreatedAt),
		UpdatedAt:            timePtr(f.UpdatedAt),
		IntroducedByReportID: strOpt(f.IntroducedByReportID),
		IntroducedCommitSha:  strOpt(f.IntroducedCommitSha),
	}
}

// rawExpiresAt dates an expired raw payload: the report's creation plus the retention window,
// which is when the sweep became due to clear it. It is nil while the payload is kept and when no
// window is set, because then there is no date to give.
func rawExpiresAt(created time.Time, expired bool, retentionDays int) *time.Time {
	if !expired || retentionDays <= 0 {
		return nil
	}
	t := created.AddDate(0, 0, retentionDays)
	return &t
}

func toReport(r port.Report, retentionDays int) ReportResponse {
	return ReportResponse{
		ID:                uuidStr(r.ID),
		ProjectID:         uuidStr(r.ProjectID),
		ToolName:          r.ToolName,
		Producer:          strOpt(r.ProducerName),
		RepositoryURL:     strOpt(r.RepositoryURL),
		PullRequestNumber: intOpt(r.PullRequestNumber),
		PullRequestTitle:  strOpt(r.PullRequestTitle),
		CIRunURL:          strOpt(r.CIRunURL),
		ToolVersion:       strOpt(r.ToolVersion),
		ScanType:          r.ScanType,
		ScanTarget:        strOpt(r.ScanTarget),
		Status:            r.Status,
		TotalFindings:     intOpt(r.TotalFindings),
		Branch:            strOpt(r.Branch),
		CommitSha:         strOpt(r.CommitSha),
		BaseRevision:      strOpt(r.BaseRevision),
		ScanMode:          r.ScanMode,
		ChangedFiles:      changedFilesOpt(r.ChangedFiles),
		ScanCompleteness:  completenessOrUnknown(r.ScanCompleteness),
		ErrorMessage:      reportFailureReasonForResponse(r.ErrorMessage),
		CreatedAt:         timePtr(r.CreatedAt),
		CompletedAt:       timeOpt(r.CompletedAt),
		RawDataExpired:    r.RawDataExpired,
		RawDataExpiresAt:  rawExpiresAt(r.CreatedAt, r.RawDataExpired, retentionDays),
		ScanFilter:        scanFilterOpt(r),
	}
}

// completenessOrUnknown returns the stored completeness. A report built
// without one reads unknown, the column default, so the field is never empty.
func completenessOrUnknown(c string) string {
	if c == "" {
		return string(domain.CompletenessUnknown)
	}
	return c
}

// scanFilterOpt returns the report's declared filter, or nil for an unfiltered
// scan. Severities is never nil, so a client reads an empty list, not null.
func scanFilterOpt(r port.Report) *ScanFilterResponse {
	if len(r.FilterSeverities) == 0 && !r.FilterFixableOnly {
		return nil
	}
	severities := r.FilterSeverities
	if severities == nil {
		severities = []string{}
	}
	return &ScanFilterResponse{Severities: severities, FixableOnly: r.FilterFixableOnly}
}

// changedFilesOpt decodes the stored path list; corrupt or empty content
// decodes as nil so readers never see a half-parsed list.
func changedFilesOpt(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var files []string
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil
	}
	return files
}

// CreateProjectInput carries the fields of a new project.
type CreateProjectInput struct {
	Name        string
	Slug        string
	Description string
	// DefaultBranch names the branch whose reports are the baseline for pull
	// requests. Blank leaves it unset.
	DefaultBranch string
	// CreatorID is the global admin who becomes the project's first admin.
	CreatorID string
}

// CreateProject creates a project and makes the authenticated global admin
// its admin member, establishing the tenant-isolation invariant that every
// project has an admin. Project-scoped API keys cannot create projects.
func (u *Usecases) CreateProject(ctx context.Context, in CreateProjectInput) (*ProjectResponse, error) {
	ident := auth.ContextIdentity(ctx)
	if ident == nil || ident.IsAPIKey || ident.Role != auth.RoleAdmin || ident.UserID != in.CreatorID {
		return nil, ErrProjectAccessDenied
	}
	if err := validateProjectSlug(in.Slug); err != nil {
		return nil, err
	}
	if err := checkName("name", strings.TrimSpace(in.Name)); err != nil {
		return nil, err
	}
	if err := checkDescription("description", strings.TrimSpace(in.Description)); err != nil {
		return nil, err
	}
	defaultBranch, err := normalizeDefaultBranch(&in.DefaultBranch)
	if err != nil {
		return nil, err
	}
	p, err := u.deps.Stores.Projects.Create(ctx, port.CreateProjectInput{
		Slug:                in.Slug,
		Name:                in.Name,
		Description:         in.Description,
		DeploymentThreshold: "high",
		Settings:            []byte("{}"),
		DefaultBranch:       defaultBranch,
		// The creator becomes the first admin in the same transaction,
		// under a lock on the creator's account, so a deactivation that
		// races the request leaves either no project or a project whose
		// admin row it found and handled.
		AdminID: in.CreatorID,
	})
	if err != nil {
		switch {
		case errors.Is(err, port.ErrSlugTaken):
			return nil, ErrSlugTaken
		case errors.Is(err, port.ErrAccountDeactivated), errors.Is(err, port.ErrNotFound):
			// Deactivated after the token was checked: the same answer
			// the account's next request gets.
			return nil, ErrAccountDeactivated
		}
		return nil, fmt.Errorf("create project %q: %w", in.Slug, err)
	}
	resp := toProject(p)
	return &resp, nil
}

// ErrInvalidDefaultBranch is returned for a default branch that is too long
// or holds a control character.
var ErrInvalidDefaultBranch = errors.New("invalid default branch")

// maxDefaultBranchBytes matches the limit on a report's branch.
const maxDefaultBranchBytes = 255

// normalizeDefaultBranch trims a requested default branch. Nil stays nil, a
// blank value becomes nil (unset), and a value over 255 bytes or with a
// control character is ErrInvalidDefaultBranch.
func normalizeDefaultBranch(branch *string) (*string, error) {
	if branch == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*branch)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) > maxDefaultBranchBytes {
		return nil, fmt.Errorf("%w: at most %d bytes", ErrInvalidDefaultBranch, maxDefaultBranchBytes)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return nil, fmt.Errorf("%w: control characters are not allowed", ErrInvalidDefaultBranch)
		}
	}
	return &trimmed, nil
}

// UpdateProject renames a project, changes its description, and sets or
// clears its default branch. Only global admins and project-admin members may
// mutate a project (the same gate as member management); API keys never may.
// A nil name leaves the name unchanged; a nil description or default branch
// leaves it unchanged while a blank one clears it.
func (u *Usecases) UpdateProject(ctx context.Context, slug string, name, description, defaultBranch *string) (*ProjectResponse, error) {
	newBranch, err := normalizeDefaultBranch(defaultBranch)
	if err != nil {
		return nil, err
	}
	if name != nil {
		if err := checkName("name", strings.TrimSpace(*name)); err != nil {
			return nil, err
		}
	}
	if description != nil {
		if err := checkDescription("description", strings.TrimSpace(*description)); err != nil {
			return nil, err
		}
	}
	p, err := u.projectBySlugOrDenied(ctx, slug)
	if err != nil {
		return nil, err
	}
	if err := u.requireProjectAdmin(ctx, p.ID); err != nil {
		return nil, err
	}
	change := port.ProjectUpdate{}
	if name != nil {
		if trimmed := strings.TrimSpace(*name); trimmed != "" {
			change.Name = &trimmed
		}
	}
	if description != nil {
		change.SetDescription = true
		if trimmed := strings.TrimSpace(*description); trimmed != "" {
			change.Description = &trimmed
		}
	}
	if defaultBranch != nil {
		change.SetDefaultBranch = true
		change.DefaultBranch = newBranch
	}
	updated, err := u.deps.Stores.Projects.Update(ctx, slug, change)
	if err != nil {
		return nil, fmt.Errorf("update project %q: %w", slug, err)
	}
	resp := toProject(updated)
	return &resp, nil
}

// DeleteProject removes a project and all its data (reports, findings,
// waivers, members, API keys cascade via ON DELETE CASCADE). Gated like
// UpdateProject. Returns the deleted project for audit purposes.
func (u *Usecases) DeleteProject(ctx context.Context, slug string) (*ProjectResponse, error) {
	p, err := u.projectBySlugOrDenied(ctx, slug)
	if err != nil {
		return nil, err
	}
	if err := u.requireProjectAdmin(ctx, p.ID); err != nil {
		return nil, err
	}
	deleted, err := u.deps.Stores.Projects.Delete(ctx, slug)
	if err != nil {
		return nil, fmt.Errorf("delete project %q: %w", slug, err)
	}
	resp := toProject(deleted)
	return &resp, nil
}

// ListProjects returns the projects the caller's identity may see.
// Global admins see everything; project-scoped API keys see only their own
// project; other session users see only projects they belong to.
func (u *Usecases) ListProjects(ctx context.Context) ([]ProjectResponse, error) {
	projects, err := u.visibleProjects(ctx)
	if err != nil {
		return nil, err
	}
	return toProjects(projects), nil
}

// visibleProjects is the access filter behind ListProjects. It returns the
// stored projects, so a caller can evaluate each one without looking it up
// again by slug.
func (u *Usecases) visibleProjects(ctx context.Context) ([]port.Project, error) {
	ident := auth.ContextIdentity(ctx)
	if ident == nil {
		return nil, ErrProjectAccessDenied
	}
	if ident.IsAPIKey {
		if ident.ProjectID == "" {
			return nil, ErrProjectAccessDenied
		}
		p, err := u.deps.Stores.Projects.GetByID(ctx, ident.ProjectID)
		if err != nil {
			if errors.Is(err, port.ErrNotFound) {
				return nil, nil
			}
			return nil, fmt.Errorf("get api key project: %w", err)
		}
		return []port.Project{p}, nil
	}
	if ident.Role == auth.RoleAdmin {
		projects, err := u.deps.Stores.Projects.List(ctx)
		if err != nil {
			return nil, fmt.Errorf("list projects: %w", err)
		}
		return projects, nil
	}

	// Non-admin session users see only accessible projects (direct or team).
	ids, err := u.deps.Stores.Projects.ListAccessibleProjectIDs(ctx, ident.UserID)
	if err != nil {
		return nil, fmt.Errorf("list member projects: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}

	projects, err := u.deps.Stores.Projects.ListByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("list projects by ids: %w", err)
	}
	return projects, nil
}

func toProjects(projects []port.Project) []ProjectResponse {
	resp := make([]ProjectResponse, len(projects))
	for i, p := range projects {
		resp[i] = toProject(p)
	}
	return resp
}

// GetProject resolves a project by slug for principals authorized to see
// it: global admins, project members, or the project-scoped API key.
// Everyone else — including unauthenticated callers — gets a denial that
// does not disclose whether the slug exists.
func (u *Usecases) GetProject(ctx context.Context, slug string) (*ProjectResponse, error) {
	p, err := u.deps.Stores.Projects.GetBySlug(ctx, slug)
	if err != nil {
		return nil, fmt.Errorf("get project %q: %w", slug, err)
	}
	ident := auth.ContextIdentity(ctx)
	if ident == nil {
		return nil, ErrProjectAccessDenied
	}
	if ident.IsAPIKey {
		if p.ID != ident.ProjectID {
			return nil, ErrProjectAccessDenied
		}
		resp := toProject(p)
		return &resp, nil
	}
	if ident.Role != auth.RoleAdmin {
		ok, err := u.deps.Stores.Projects.IsMemberEffective(ctx, p.ID, ident.UserID)
		if err != nil {
			return nil, fmt.Errorf("check membership: %w", err)
		}
		if !ok {
			return nil, ErrProjectAccessDenied
		}
	}
	resp := toProject(p)
	resp.Role, resp.Permissions, err = u.callerPermissions(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// FindingFilter scopes a finding list. All fields are optional; empty means
// unfiltered. Environments and Targets match by name against the
// environments/targets linked to a finding's observations.
type FindingFilter struct {
	Severities   []string
	States       []string
	Kinds        []string
	Environments []string
	Targets      []string
	// AnalysisStates keeps findings in these analysis states; "unanalyzed"
	// stands for a finding nobody has looked at.
	AnalysisStates []string
	// Search is free text matched against the title and the fingerprint (which
	// carries the CVE id and package for dependency findings).
	Search string
	// Assignee keeps the findings assigned to this person. "me" is the caller.
	Assignee string
	// Scanners keeps the findings a report of one of these scanners observed.
	Scanners []string
	// BranchScope is "default" for findings that count toward the project
	// verdict, "change" for those seen only on change branches, empty for both.
	BranchScope string
	// BlocksGate keeps the findings the project verdict counts as blocking:
	// the gate's blocked_by, judged the same way GET /gate judges it.
	BlocksGate bool
	// Sort is severity (default), first_seen, last_seen or title. Dir is asc
	// or desc; empty means desc, except for title where it means asc.
	Sort string
	Dir  string
}

// ListFindings returns one page of findings plus the total the same filter
// selects across every page. Callers serve the total as X-Total-Count so a
// client can render "n of m" and page counts without walking the pages, and
// both numbers come from one resolved project so the filters cannot drift.
func (u *Usecases) ListFindings(ctx context.Context, projectSlug string, filter FindingFilter, limit, offset int32) ([]FindingResponse, int64, error) {
	project, err := u.deps.Stores.Projects.GetBySlug(ctx, projectSlug)
	if err != nil {
		return nil, 0, fmt.Errorf(errLookupProjectFormat, projectSlug, err)
	}
	if err := u.requireProjectMember(ctx, project.ID); err != nil {
		return nil, 0, err
	}

	query, err := filter.normalize()
	if err != nil {
		return nil, 0, err
	}
	scope := port.ListFindingsParams{
		Severities:     filter.Severities,
		States:         filter.States,
		Kinds:          filter.Kinds,
		Environments:   filter.Environments,
		Targets:        filter.Targets,
		AnalysisStates: filter.AnalysisStates,
		Search:         query.search,
		BranchScope:    filter.BranchScope,
		AssigneeID:     query.assigneeID,
		Scanners:       query.scanners,
		SortKey:        query.sortKey,
		SortDir:        query.sortDir,
	}
	if filter.BlocksGate {
		decision, _, err := u.evaluateBranchGate(ctx, project, 0, "", "")
		if err != nil {
			return nil, 0, fmt.Errorf("evaluate gate for the list: %w", err)
		}
		scope.OnlyIDs = true
		scope.IDs = decision.BlockedBy
	}
	page := scope
	page.Limit = limit
	page.Offset = offset

	findings, err := u.deps.Stores.Findings.ListByProject(ctx, project.ID, page)
	if err != nil {
		return nil, 0, fmt.Errorf("list findings: %w", err)
	}
	total, err := u.deps.Stores.Findings.CountByProject(ctx, project.ID, scope)
	if err != nil {
		return nil, 0, fmt.Errorf("count findings: %w", err)
	}

	resp := make([]FindingResponse, len(findings))
	for i, f := range findings {
		resp[i] = toFinding(f)
	}
	if err := u.attachLocations(ctx, resp); err != nil {
		return nil, 0, err
	}
	if err := u.attachChangeBranches(ctx, resp); err != nil {
		return nil, 0, err
	}
	if err := u.attachAssignees(ctx, resp); err != nil {
		return nil, 0, err
	}
	if err := u.attachScanners(ctx, resp); err != nil {
		return nil, 0, err
	}
	return resp, total, nil
}

// attachScanners names the scanners whose reports observed each finding, in
// one query for the page. A finding no scanner reported, such as a watcher
// finding, gets an empty list.
func (u *Usecases) attachScanners(ctx context.Context, findings []FindingResponse) error {
	if len(findings) == 0 {
		return nil
	}
	ids := make([]string, len(findings))
	for i := range findings {
		ids[i] = findings[i].ID
	}
	scanners, err := u.deps.Stores.Findings.ListScanners(ctx, ids)
	if err != nil {
		return fmt.Errorf("list finding scanners: %w", err)
	}
	for i := range findings {
		findings[i].Scanners = scanners[findings[i].ID]
		if findings[i].Scanners == nil {
			findings[i].Scanners = []string{}
		}
	}
	return nil
}

// attachAssignees names who owns each finding, in one query for the page.
func (u *Usecases) attachAssignees(ctx context.Context, findings []FindingResponse) error {
	if len(findings) == 0 {
		return nil
	}
	ids := make([]string, len(findings))
	for i := range findings {
		ids[i] = findings[i].ID
	}
	assignees, err := u.deps.Stores.Findings.ListAssignees(ctx, ids)
	if err != nil {
		return fmt.Errorf("list finding assignees: %w", err)
	}
	// The name is the display name or the email address. An API key gets neither, as from the
	// member list and peopleLabels.
	ident := auth.ContextIdentity(ctx)
	named := ident != nil && !ident.IsAPIKey
	for i := range findings {
		if a, ok := assignees[findings[i].ID]; ok {
			findings[i].Assignee = &AssigneeResponse{UserID: a.UserID}
			if named {
				findings[i].Assignee.Name = a.Name
			}
		}
	}
	return nil
}

// attachChangeBranches names the change branches of each finding seen only
// there, in one query for the page.
func (u *Usecases) attachChangeBranches(ctx context.Context, findings []FindingResponse) error {
	if len(findings) == 0 {
		return nil
	}
	ids := make([]string, len(findings))
	for i := range findings {
		ids[i] = findings[i].ID
	}
	branches, err := u.deps.Stores.Findings.ListChangeBranches(ctx, ids)
	if err != nil {
		return fmt.Errorf("list finding change branches: %w", err)
	}
	for i := range findings {
		findings[i].OnlyOnBranches = branches[findings[i].ID]
	}
	return nil
}

// attachLocations fills each finding's location from its latest observation,
// in one query for the page.
func (u *Usecases) attachLocations(ctx context.Context, findings []FindingResponse) error {
	if len(findings) == 0 {
		return nil
	}
	ids := make([]string, len(findings))
	for i := range findings {
		ids[i] = findings[i].ID
	}
	contexts, err := u.deps.Stores.Findings.ListFindingDisplayContextsByIDs(ctx, ids)
	if err != nil {
		return fmt.Errorf("list finding locations: %w", err)
	}
	byID := make(map[string]port.FindingDisplayContext, len(contexts))
	for _, dc := range contexts {
		byID[dc.FindingID] = dc
	}
	for i := range findings {
		if dc, ok := byID[findings[i].ID]; ok {
			findings[i].Location = locationFromDisplay(dc.LocationSummary, dc.Metadata)
			continue
		}
		if findings[i].FindingKind != findingKindWatcher {
			continue
		}
		dims, err := u.deps.Stores.Findings.ListDimensions(ctx, findings[i].ID)
		if err != nil {
			return fmt.Errorf("list watcher finding dimensions: %w", err)
		}
		findings[i].Location = watcherLocation(dims)
	}
	return nil
}

// findingKindWatcher is a finding the CVE watcher filed from an advisory. Its
// observation belongs to no report, so it has no display context: its package URL
// and fixed versions are in its dimensions.
const findingKindWatcher = "cve_watcher"

// watcherLocation names the package a watcher finding is about, or nil when its
// package URL does not say.
func watcherLocation(dims []port.FindingDimension) *LocationResponse {
	name, version := domain.PackageFromPURL(dimensionValues(dims)[domain.DimPURL])
	if name == "" {
		return nil
	}
	return &LocationResponse{Summary: strings.TrimSpace(name + " " + version)}
}

// attachWatcherDetails fills what GetFinding would read from a scan's display
// context, from the dimensions the watcher recorded.
func (u *Usecases) attachWatcherDetails(ctx context.Context, f port.Finding, resp *FindingResponse) error {
	dims, err := u.deps.Stores.Findings.ListDimensions(ctx, f.ID)
	if err != nil {
		return fmt.Errorf("get finding dimensions: %w", err)
	}
	const source = "CVE watcher"
	resp.Location = watcherLocation(dims)
	resp.Suggestion = suggestionFromEvidence(f, dims, source, nil)
	resp.Remediation = &RemediationResponse{Summary: fixFallback("sca"), Source: source, Fallback: true}
	if !resp.Suggestion.Fallback {
		resp.Remediation = &RemediationResponse{Summary: resp.Suggestion.Detail, Source: source}
	}
	u.attachIntel(ctx, dims, resp)
	return nil
}

func (u *Usecases) GetFinding(ctx context.Context, findingID string) (*FindingResponse, error) {
	id, err := uuid.Parse(findingID)
	if err != nil {
		return nil, fmt.Errorf("invalid finding id: %w", err)
	}
	f, err := u.deps.Stores.Findings.GetByID(ctx, id.String())
	if err != nil {
		if errors.Is(err, port.ErrNotFound) {
			return nil, fmt.Errorf("get finding: %w", ErrFindingNotFound)
		}
		return nil, fmt.Errorf("get finding: %w", err)
	}
	if err := u.checkFindingVisibility(ctx, f.ProjectID); err != nil {
		return nil, err
	}
	resp := toFinding(f)
	branches, err := u.deps.Stores.Findings.ListChangeBranches(ctx, []string{id.String()})
	if err != nil {
		return nil, fmt.Errorf("get finding change branches: %w", err)
	}
	resp.OnlyOnBranches = branches[id.String()]
	one := []FindingResponse{resp}
	if err := u.attachAssignees(ctx, one); err != nil {
		return nil, err
	}
	resp = one[0]
	dc, err := u.deps.Stores.Findings.GetFindingDisplayContext(ctx, id.String())
	if err != nil && !errors.Is(err, port.ErrNotFound) {
		return nil, fmt.Errorf("get finding context: %w", err)
	}
	notExpired := false
	resp.RawDataExpired = &notExpired
	if err == nil {
		resp.Context = &FindingContextResponse{
			TargetName:      dc.TargetName,
			TargetKind:      dc.TargetKind,
			TargetOwner:     dc.TargetOwner,
			EnvironmentName: dc.EnvironmentName,
			Branch:          dc.Branch,
			CommitSha:       dc.CommitSha,
		}
		resp.Scanner = u.findingScanner(ctx, f.ProjectID, dc.ToolName)
		resp.RawDataExpired = &dc.RawDataExpired
		resp.RawDataExpiresAt = rawExpiresAt(dc.ReportCreatedAt, dc.RawDataExpired, u.deps.RawRetentionDays)
		dims, err := u.deps.Stores.Findings.ListDimensions(ctx, id.String())
		if err != nil {
			return nil, fmt.Errorf("get finding dimensions: %w", err)
		}
		resp.Remediation = remediationFromMetadata(dc.Metadata, dc.ToolName, f.FindingKind, dims)
		resp.Location = locationFromDisplay(dc.LocationSummary, dc.Metadata)
		// derive source provenance link from provider:// owner URI.
		if ref, err := domain.ParseRepoRef(dc.TargetOwner); err == nil && ref.Provider != "" {
			var filePath string
			if resp.Location != nil {
				filePath = resp.Location.File
			}
			resp.Context.SourceLink = ref.SourceLink(dc.CommitSha, filePath)
		}
		resp.Suggestion = suggestionFromEvidence(f, dims, dc.ToolName, resp.Remediation)
		u.attachIntel(ctx, dims, &resp)
	} else if f.FindingKind == findingKindWatcher {
		if err := u.attachWatcherDetails(ctx, f, &resp); err != nil {
			return nil, err
		}
	}
	return &resp, nil
}

// findingScanner describes the registered scanner called name, or nil when
// there is none.
func (u *Usecases) findingScanner(ctx context.Context, projectID, name string) *FindingScannerResponse {
	if u.deps.Registry == nil || name == "" {
		return nil
	}
	sc, err := u.deps.Registry.Get(name)
	if err != nil {
		return nil
	}
	closes := scanner.SupportsAutoClose(sc)
	if closes {
		project, err := u.deps.Stores.Projects.GetByID(ctx, projectID)
		closes = err == nil && !u.closesByHand(ctx, project, name)
	}
	return &FindingScannerResponse{
		Name:              name,
		DisplayName:       sc.Descriptor().ShownName(),
		SupportsAutoClose: closes,
	}
}

// attachIntel resolves the finding's CVE through the intel store on the read
// path. It never waits on a feed: the response carries whatever is cached
// right now, and a miss or a TTL-stale entry schedules a background refresh
// that lands on a later read. The CVE is picked like the CVE detail picks it:
// the vulnerability_id when it is a CVE, else a CVE alias. Findings with
// neither carry no intel at all.
func (u *Usecases) attachIntel(ctx context.Context, dims []port.FindingDimension, resp *FindingResponse) {
	if u.deps.Intel == nil {
		return
	}
	cve := findingCVE(dims, intel.IsCVE)
	if cve == "" {
		return
	}
	rec, stale, ok := u.deps.Intel.Lookup(cve)
	if !ok || stale {
		u.intelRefresh.schedule(ctx, u.deps.Intel, cve)
	}
	if ok {
		resp.Intel = &rec
	}
}

// spechtMetadata is the canonical namespace of an occurrence metadata
// document (see buildOccurrenceDocument).
type spechtMetadata struct {
	Specht struct {
		Fix struct {
			Summary     string `json:"Summary"`
			Description string `json:"Description"`
			URL         string `json:"URL"`
			Diff        string `json:"Diff"`
		} `json:"fix"`
		CodeLocation struct {
			File        string `json:"File"`
			StartLine   int    `json:"StartLine"`
			EndLine     int    `json:"EndLine"`
			StartColumn int    `json:"StartColumn"`
			EndColumn   int    `json:"EndColumn"`
		} `json:"code_location"`
		Resource string `json:"resource"`
	} `json:"specht"`
}

// remediationFromMetadata builds the fix guidance section from the latest
// occurrence metadata and the finding's canonical dimensions. Source
// guidance wins; otherwise a known fixed version supplies the upgrade path,
// and a kind-level label marks the remaining gap explicitly instead of
// inventing a fix.
//
// The URL is the scanner's page for the rule or policy (a SARIF helpUri, a
// Checkov guideline). It is not a fix, so a URL without fix text keeps the
// kind-level label as the summary, with Fallback set, and the URL next to it.
func remediationFromMetadata(metadata json.RawMessage, tool, kind string, dims []port.FindingDimension) *RemediationResponse {
	var doc spechtMetadata
	if len(metadata) > 0 {
		_ = json.Unmarshal(metadata, &doc)
	}
	link := webLink(doc.Specht.Fix.URL)
	if doc.Specht.Fix.Summary != "" {
		return &RemediationResponse{Summary: doc.Specht.Fix.Summary, URL: link, Source: tool}
	}
	if kind == "sca" {
		if summary, ok := scaRemediation(dims); ok {
			return &RemediationResponse{Summary: summary, URL: link, Source: tool}
		}
	}
	return &RemediationResponse{Summary: fixFallback(kind), URL: link, Source: tool, Fallback: true}
}

// webLink returns raw when it is an absolute http or https URL, and "" for
// anything else. Ingest already drops other links; this also covers rows
// stored before it did, since the URL reaches an href, a pull request
// annotation and notifications.
func webLink(raw string) string {
	u, err := urlpkg.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

// scaRemediation derives an upgrade instruction from the fixed version
// dimension when the scanner supplied no fix text of its own.
func scaRemediation(dims []port.FindingDimension) (string, bool) {
	values := dimensionValues(dims)
	fixed := values[domain.DimFixedVersion]
	if fixed == "" {
		return "", false
	}
	pkg := values[domain.DimPackageName]
	if pkg == "" {
		return fmt.Sprintf("Upgrade to %s.", fixed), true
	}
	if installed := values[domain.DimInstalledVer]; installed != "" {
		return fmt.Sprintf("Upgrade %s from %s to %s.", pkg, installed, fixed), true
	}
	return fmt.Sprintf("Upgrade %s to %s.", pkg, fixed), true
}

// dimensionValues indexes canonical dimensions by key, keeping the first
// value seen for each key.
func dimensionValues(dims []port.FindingDimension) map[string]string {
	values := make(map[string]string, len(dims))
	for _, d := range dims {
		if _, ok := values[d.Key]; !ok {
			values[d.Key] = d.Value
		}
	}
	return values
}

// locationFromDisplay points at the affected subject from the latest
// observation summary and code location. Nil when neither exists.
func locationFromDisplay(summary string, metadata json.RawMessage) *LocationResponse {
	var doc spechtMetadata
	if len(metadata) > 0 {
		_ = json.Unmarshal(metadata, &doc)
	}
	loc := &LocationResponse{Summary: summary}
	if doc.Specht.CodeLocation.File != "" {
		loc.File = doc.Specht.CodeLocation.File
		loc.StartLine = doc.Specht.CodeLocation.StartLine
		loc.EndLine = doc.Specht.CodeLocation.EndLine
	}
	if doc.Specht.Resource != "" {
		loc.Resource = doc.Specht.Resource
	}
	if loc.File == "" && loc.Resource == "" && loc.Summary == "" {
		return nil
	}
	return loc
}

// fixFallback labels missing remediation data per kind. These are pointers
// to where guidance lives, never fixes themselves.
func fixFallback(kind string) string {
	switch kind {
	case "sca":
		return "No fixed version reported by the scanner — check the advisory references for upgrade guidance."
	case "sast":
		return "No fix description reported — follow the rule documentation for the secure coding pattern."
	case "iac":
		return "No remediation reported — see the policy guideline for the required configuration."
	case "secret":
		return "Rotate the exposed credential with its provider, revoke the old value, and purge it from history."
	case "dast":
		return "No remediation reported — reproduce against the observed URL and follow the linked references."
	default:
		return "No remediation reported by the scanner for this finding."
	}
}

// ReportFilter narrows the report list to one branch or one commit. Empty
// fields match every report.
type ReportFilter struct {
	Branch       string
	CommitSha    string
	CommitPrefix bool
}

// ListReports returns the project's reports, newest first.
func (u *Usecases) ListReports(ctx context.Context, projectSlug string, filter ReportFilter, limit, offset int32) ([]ReportResponse, error) {
	project, err := u.deps.Stores.Projects.GetBySlug(ctx, projectSlug)
	if err != nil {
		return nil, fmt.Errorf(errLookupProjectFormat, projectSlug, err)
	}
	if err := u.requireProjectMember(ctx, project.ID); err != nil {
		return nil, err
	}

	reports, err := u.deps.Stores.Reports.ListByProject(ctx, project.ID, port.ReportFilter{
		Branch:       filter.Branch,
		CommitSha:    filter.CommitSha,
		CommitPrefix: filter.CommitPrefix,
	}, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list reports: %w", err)
	}

	resp := make([]ReportResponse, len(reports))
	for i, r := range reports {
		resp[i] = toReport(r, u.deps.RawRetentionDays)
	}
	return resp, nil
}

func (u *Usecases) GetReport(ctx context.Context, reportID string) (*ReportResponse, error) {
	r, err := u.deps.Stores.Reports.GetByID(ctx, reportID)
	if err != nil {
		return nil, fmt.Errorf("get report: %w", err)
	}
	if err := u.checkFindingProjectIDAccess(ctx, r.ProjectID); err != nil {
		return nil, err
	}
	resp := toReport(r, u.deps.RawRetentionDays)
	return &resp, nil
}

// EnvironmentResponse is the API representation of a deployment environment.
type EnvironmentResponse struct {
	ID              string `json:"id"`
	ProjectID       string `json:"project_id"`
	Name            string `json:"name"`
	Tier            string `json:"tier"`
	InternetFacing  bool   `json:"internet_facing"`
	DataSensitivity string `json:"data_sensitivity"`
	CreatedAt       string `json:"created_at"`
}

// TargetResponse is the API representation of a scan target.
type TargetResponse struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Locator   string `json:"locator,omitempty"`
	CreatedAt string `json:"created_at"`
}

// ArtifactResponse is the API representation of an artifact.
type ArtifactResponse struct {
	ID           string `json:"id"`
	ProjectID    string `json:"project_id"`
	TargetID     string `json:"target_id,omitempty"`
	ArtifactType string `json:"artifact_type"`
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	Digest       string `json:"digest,omitempty"`
	Locator      string `json:"locator,omitempty"`
	CreatedAt    string `json:"created_at"`
}

func toEnvironment(e port.Environment) EnvironmentResponse {
	return EnvironmentResponse{
		ID:              uuidStr(e.ID),
		ProjectID:       uuidStr(e.ProjectID),
		Name:            e.Name,
		Tier:            e.Tier,
		InternetFacing:  e.InternetFacing,
		DataSensitivity: e.DataSensitivity,
		CreatedAt:       e.CreatedAt.Format(time.RFC3339),
	}
}

func toTarget(t port.Target) TargetResponse {
	var locator string
	if t.Locator != nil {
		locator = *t.Locator
	}
	return TargetResponse{
		ID:        uuidStr(t.ID),
		ProjectID: uuidStr(t.ProjectID),
		Name:      t.Name,
		Kind:      t.Kind,
		Locator:   locator,
		CreatedAt: t.CreatedAt.Format(time.RFC3339),
	}
}

func toArtifact(a port.Artifact) ArtifactResponse {
	var version string
	if a.Version != nil {
		version = *a.Version
	}
	return ArtifactResponse{
		ID:           uuidStr(a.ID),
		ProjectID:    uuidStr(a.ProjectID),
		TargetID:     uuidStr(a.TargetID),
		ArtifactType: a.ArtifactType,
		Name:         a.Name,
		Version:      version,
		CreatedAt:    a.CreatedAt.Format(time.RFC3339),
	}
}

func (u *Usecases) ListEnvironments(ctx context.Context, projectSlug string) ([]EnvironmentResponse, error) {
	project, err := u.deps.Stores.Projects.GetBySlug(ctx, projectSlug)
	if err != nil {
		return nil, fmt.Errorf(errLookupProjectFormat, projectSlug, err)
	}
	if err := u.requireProjectMember(ctx, project.ID); err != nil {
		return nil, err
	}
	envs, err := u.deps.Stores.Environments.List(ctx, project.ID)
	if err != nil {
		return nil, fmt.Errorf("list environments: %w", err)
	}
	resp := make([]EnvironmentResponse, len(envs))
	for i, e := range envs {
		resp[i] = toEnvironment(e)
	}
	return resp, nil
}

func (u *Usecases) ListTargets(ctx context.Context, projectSlug string) ([]TargetResponse, error) {
	project, err := u.deps.Stores.Projects.GetBySlug(ctx, projectSlug)
	if err != nil {
		return nil, fmt.Errorf(errLookupProjectFormat, projectSlug, err)
	}
	if err := u.requireProjectMember(ctx, project.ID); err != nil {
		return nil, err
	}
	targets, err := u.deps.Stores.Targets.List(ctx, project.ID)
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	resp := make([]TargetResponse, len(targets))
	for i, t := range targets {
		resp[i] = toTarget(t)
	}
	return resp, nil
}

func (u *Usecases) ListArtifacts(ctx context.Context, projectSlug string) ([]ArtifactResponse, error) {
	project, err := u.deps.Stores.Projects.GetBySlug(ctx, projectSlug)
	if err != nil {
		return nil, fmt.Errorf(errLookupProjectFormat, projectSlug, err)
	}
	if err := u.requireProjectMember(ctx, project.ID); err != nil {
		return nil, err
	}
	artifacts, err := u.deps.Stores.Artifacts.List(ctx, project.ID)
	if err != nil {
		return nil, fmt.Errorf("list artifacts: %w", err)
	}
	resp := make([]ArtifactResponse, len(artifacts))
	for i, a := range artifacts {
		resp[i] = toArtifact(a)
	}
	return resp, nil
}
