// Package port defines the neutral application contracts between the core
// (use cases, lifecycle, watcher) and persistence/auth providers. Ports use
// domain DTOs, string IDs (validated at the adapter boundary), time.Time,
// json.RawMessage, and primitive slices only — no sqlc, pgtype, or
// *pgxpool.Pool leaks across this seam. internal/repo implements these ports
// over PostgreSQL; an in-memory fake exercises the same contracts in unit
// tests.
//
// The port set deliberately mirrors the current repository capabilities.
// Atomic multi-row operations live in purpose-specific methods (waiver
// create/update with child rows, watcher finding persistence) rather than a
// generic WithTx(func(*sqlc.Queries)) handle.
package port

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ErrNotFound is returned by port methods when a row does not exist. The
// Postgres adapter maps pgx.ErrNoRows to it at the boundary.
var ErrNotFound = errors.New("not found")

// ErrAnalysisConflict is returned when an analysis write is refused because
// the finding no longer matches the state the caller based it on.
var ErrAnalysisConflict = errors.New("analysis state changed")

// ErrFindingStillObserved means a verification basis is stale or another scope
// still observes the finding. No fixed event is recorded.
var ErrFindingStillObserved = errors.New("finding is still observed")

// ErrWaiverRequestExists is returned when a pending waiver request is created
// for a finding another pending request of the project already names.
var ErrWaiverRequestExists = errors.New("a pending waiver request already names one of the findings")

// ErrWaiverNotPending is returned when a waiver decision targets a waiver
// that already has a final status.
var ErrWaiverNotPending = errors.New("waiver is not pending")

// ErrWaiverNotApproved is returned when a revoke, restore or toggle targets a
// waiver that is not approved, so it has nothing to switch on or off.
var ErrWaiverNotApproved = errors.New("only an approved waiver can be revoked or restored")

// ErrWaiverChanged is returned when a conditional revoke or restore finds the
// waiver changed since the caller loaded it.
var ErrWaiverChanged = errors.New("the waiver changed since you loaded it")

// ErrWaiverLapsed is returned when a waiver would be switched on after its
// expiry has passed.
var ErrWaiverLapsed = errors.New("the waiver has expired; extend its expiry first")

// ErrLastAdmin is returned when a membership write would remove or demote the
// only remaining admin of a project. The Postgres adapter enforces it under a
// per-project lock so concurrent writes cannot both pass the check.
var ErrLastAdmin = errors.New("last project admin")

// ErrSetupClosed is returned when first-run setup is attempted after an
// admin exists.
var ErrSetupClosed = errors.New("setup is closed")

// ErrInviteEmailMismatch is returned when an invite is bound to another address.
var ErrInviteEmailMismatch = errors.New("invite is for another email address")

// ErrReportNotProcessing is returned by a report status update when no
// processing report matches: it was settled meanwhile, for example failed by
// the stale report sweep, and a late write must not resurrect it.
var ErrReportNotProcessing = errors.New("report is no longer processing")

// ErrReportProcessing is returned when a report cannot be deleted because a
// scan is still writing it.
var ErrReportProcessing = errors.New("report is still processing")

// ErrEmailTaken is returned when a new account's email already belongs to one.
var ErrEmailTaken = errors.New("email already registered")

// Values of User.AdminSource.
const (
	AdminSourceManual = "manual"
	AdminSourceSSO    = "sso"
)

// ErrLastGlobalAdmin is returned when a role change or deactivation would
// leave the instance without an active global admin.
var ErrLastGlobalAdmin = errors.New("last global admin")

// ErrLoginStale is returned when the account changed between the password check
// of a login and the moment its session would be stored: it was deactivated, its
// password was replaced or removed, or it started a new token generation (an SSO
// link does). The login gets no session.
var ErrLoginStale = errors.New("account changed during login")

// ErrSessionStale is returned when an account changed between the moment a
// refresh read it and the moment the rotated token would be stored: it was
// deactivated or started a new token generation (a password change, a reset and
// an SSO link all do). The refresh stores nothing.
var ErrSessionStale = errors.New("account changed during refresh")

// ErrPasswordStale is returned by ChangePasswordAndRevoke when the account no
// longer holds the password hash the caller verified: another change, a reset
// or an SSO link replaced or cleared it first. Nothing was written.
var ErrPasswordStale = errors.New("password changed since it was verified")

// ErrAccountDeactivated is returned when an SSO link finds the account
// deactivated under its row lock, so it neither links nor proves the address.
var ErrAccountDeactivated = errors.New("account is deactivated")

// SoleProjectAdminError is returned when a deactivation would leave projects
// without an admin who can sign in, and the caller did not confirm it.
type SoleProjectAdminError struct {
	// Projects holds the slugs of the affected projects, in name order.
	Projects []string
}

func (e *SoleProjectAdminError) Error() string {
	return "the account is the only active admin of " + strings.Join(e.Projects, ", ")
}

// ErrRetry marks a failure that left nothing behind and is likely to succeed
// when the request is repeated: the database chose this transaction as the
// victim of a deadlock or a serialization conflict. The adapter wraps the
// original error with it, so it still unwraps to the database error.
var ErrRetry = errors.New("the request collided with another change and can be repeated")

// ErrIngestCallerInactive is returned when the key or session an ingest
// authenticated with is no longer live before the write it started could
// commit: the key was revoked or expired, or the account deactivated.
var ErrIngestCallerInactive = errors.New("api key or session is no longer live")

// ErrCreatorInactive is returned when an API key would be created by an account
// that is deactivated or does not exist.
var ErrCreatorInactive = errors.New("key creator is not an active account")

// ErrDuplicateReport is returned when a report with the same raw-content
// hash has already been ingested for the project.
var ErrDuplicateReport = errors.New("duplicate report")

// ErrSlugTaken is returned when a project slug already exists. The
// Postgres adapter maps the unique-violation at the boundary.
var ErrSlugTaken = errors.New("slug already taken")

// ErrFindingSuppressed is returned by the watcher finding persist path when
// the finding fingerprint already exists (a re-poll hit) and no row changed.
var ErrFindingSuppressed = errors.New("finding already exists")

// IngestTransaction serializes report ingests for one project and commits
// finding, occurrence, inventory, audit and completion writes together. The
// callback receives transaction-bound stores. Processing report rows are
// created separately so a rolled-back attempt can still be recorded as failed.
//
// A caller that authenticated with an API key passes the key's hash, and one
// that authenticated with a session passes the account's id. Run then locks the
// key and its creator's account row, or the account row, for the transaction
// and returns ErrIngestCallerInactive when the key was revoked or expired, or
// the account deactivated, after the request authenticated. A deactivation
// therefore cannot interleave with a write the caller started earlier. An empty
// IngestCaller skips the check.
type IngestTransaction interface {
	Run(ctx context.Context, projectID string, caller IngestCaller, fn func(*Stores) error) error
}

// IngestCaller names who an ingest transaction writes for.
type IngestCaller struct {
	// KeyHash is the SHA-256 of the API key the request authenticated with.
	KeyHash string
	// UserID is the account of a session the request authenticated with.
	UserID string
	// TokenVersion is the token generation that session carried. When set, the
	// account's current generation must still equal it, so a password change or
	// a deactivation and reactivation that ended the session also stops its
	// upload.
	TokenVersion *int32
}

// ---------- Projects ----------

// Project is the neutral project row.
type Project struct {
	ID                     string
	Slug                   string
	Name                   string
	Description            *string
	DeploymentThreshold    string
	CveWatcherEnabled      bool
	CveWatcherIntervalSecs int32
	// Settings carries namespaced project configuration; the "policy"
	// object holds per-key policy overrides.
	Settings         json.RawMessage
	PolicyTemplateID *string
	// DefaultBranch is the branch a project manager named as the trunk; nil
	// when unset.
	DefaultBranch *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// CreateProjectInput carries the create-project fields.
type CreateProjectInput struct {
	Slug                string
	Name                string
	Description         string
	DeploymentThreshold string
	Settings            json.RawMessage
	// DefaultBranch is stored in the same INSERT as the project; nil leaves
	// it unset.
	DefaultBranch *string
	// AdminID, when set, is the account that becomes the project's first
	// admin in the same transaction. The store share-locks that account
	// before it inserts anything and refuses a deactivated one with
	// ErrAccountDeactivated, or a missing one with ErrNotFound, so a project
	// never starts with an admin who cannot sign in.
	AdminID string
}

// ProjectStore is the consumer-facing project persistence contract.
// ProjectMember binds a user to a project with a project-scoped role.
// Membership is the tenant-isolation boundary: session principals must
// hold a membership row for every project they access.
type ProjectMember struct {
	ProjectID string
	UserID    string
	Role      string
	CreatedAt time.Time
	// Email and DisplayName name the person. Only ListMembers fills them.
	Email       string
	DisplayName string
}

// MemberCheck decides whether a membership write may go ahead, from the user's
// direct row as read under the store's membership lock (nil for no row). It
// lets a rule that depends on another person's current role, such as a manager
// not touching an admin, be judged on the row the write will replace.
type MemberCheck func(existing *ProjectMember) error

// ProjectUpdate names the project fields an update changes. A nil Name leaves
// the name alone. Description and DefaultBranch are written only when their
// Set flag is true, and then a nil value clears the field.
type ProjectUpdate struct {
	Name             *string
	SetDescription   bool
	Description      *string
	SetDefaultBranch bool
	DefaultBranch    *string
}

type ProjectStore interface {
	Create(ctx context.Context, input CreateProjectInput) (Project, error)
	List(ctx context.Context) ([]Project, error)
	ListByIDs(ctx context.Context, ids []string) ([]Project, error)
	GetBySlug(ctx context.Context, slug string) (Project, error)
	GetByID(ctx context.Context, id string) (Project, error)
	// Update writes the fields change names and leaves the others as the
	// database holds them at that moment, so two updates of different fields
	// do not overwrite each other.
	Update(ctx context.Context, slug string, change ProjectUpdate) (Project, error)
	Delete(ctx context.Context, slug string) (Project, error)
	// UpdateSettings replaces the namespaced project configuration
	// document (policy overrides live under "policy").
	UpdateSettings(ctx context.Context, projectID string, settings json.RawMessage) (Project, error)
	UpsertMember(ctx context.Context, projectID, userID, role string) (ProjectMember, error)
	// UpsertMemberChecked is UpsertMember with a check that runs inside the
	// store's membership lock, on the row as it is once the lock is held. The
	// check gets the user's current direct row, or nil when they have none; an
	// error it returns aborts the write and comes back unchanged.
	UpsertMemberChecked(ctx context.Context, projectID, userID, role string, check MemberCheck) (ProjectMember, error)
	GetMember(ctx context.Context, projectID, userID string) (ProjectMember, error)
	DeleteMember(ctx context.Context, projectID, userID string) error
	// DeleteMemberChecked is DeleteMember with a check under the membership
	// lock, as for UpsertMemberChecked. The check runs when the user has no
	// row too (with nil), so the caller can answer that case itself.
	DeleteMemberChecked(ctx context.Context, projectID, userID string, check MemberCheck) error
	// CountAdmins returns the number of admins who can sign in. A deactivated
	// account keeps its row but does not count.
	CountAdmins(ctx context.Context, projectID string) (int, error)
	// CountOtherWaiverDeciders returns how many people besides userID can
	// decide the project's waiver requests: active accounts that reach the
	// project directly or through a team with manager or admin rights there, or
	// that reach it at all while holding the global admin role.
	CountOtherWaiverDeciders(ctx context.Context, projectID, userID string) (int, error)
	// ListSoleAdminProjects returns the slugs of the projects where the user
	// is the only admin who can sign in.
	ListSoleAdminProjects(ctx context.Context, userID string) ([]string, error)
	ListMembers(ctx context.Context, projectID string) ([]ProjectMember, error)
	IsMember(ctx context.Context, projectID, userID string) (bool, error)
	// ListMemberProjectIDs returns the IDs of all projects a user belongs
	// to in a single query (batch alternative to per-project IsMember).
	ListMemberProjectIDs(ctx context.Context, userID string) ([]string, error)
	// IsMemberEffective reports direct OR team-conferred membership: the
	// single choke point for session-user project access.
	IsMemberEffective(ctx context.Context, projectID, userID string) (bool, error)
	// ListAccessibleProjectIDs returns every project a user reaches
	// directly or through a team, for the batched list path.
	ListAccessibleProjectIDs(ctx context.Context, userID string) ([]string, error)
	// EffectiveRole returns the strongest role a user holds on a project
	// across direct membership and team links (admin > editor > viewer),
	// or ErrNotFound when the user has no access at all.
	EffectiveRole(ctx context.Context, projectID, userID string) (string, error)
}

// ---------- Users ----------

// User is the neutral user row.
type User struct {
	ID           string
	Email        string
	DisplayName  *string
	PasswordHash string
	Role         string
	// AdminSource says who granted the admin role: AdminSourceSSO when
	// SSO_ADMIN_GROUPS did, AdminSourceManual for every other grant. It only
	// matters while Role is admin.
	AdminSource string
	// DisabledAt is set while the account is deactivated: it keeps its
	// history and memberships but cannot sign in.
	DisabledAt *time.Time
	// EmailProven is true when the account proved it owns its address: it
	// was created by first-run setup, or it signed in through SSO while the
	// provider vouched for the email. A password registration proves nothing.
	EmailProven bool
	// TokenVersion is the account's access-token generation when the row was
	// read.
	TokenVersion int32
	CreatedAt    time.Time
}

// RevokedAPIKey names an API key that was revoked as a side effect of another
// change, such as its creator's account being deactivated.
type RevokedAPIKey struct {
	ID          string
	ProjectSlug string
	Name        string
}

// UserStore persists user accounts.
type UserStore interface {
	Create(ctx context.Context, email string, displayName, passwordHash *string) (User, error)
	GetByEmail(ctx context.Context, email string) (User, error)
	GetByID(ctx context.Context, id string) (User, error)
	// List returns accounts ordered by email. filter matches a
	// case-insensitive substring of the email; empty lists every account.
	List(ctx context.Context, filter string, limit, offset int32) ([]User, error)
	// Count returns the number of accounts.
	Count(ctx context.Context) (int64, error)
	// CountAdmins returns the number of active global admins.
	CountAdmins(ctx context.Context) (int64, error)
	// CreateFirstAdmin creates the first account as a global admin. It returns
	// ErrSetupClosed when an active admin already exists, including when
	// another request created it a moment earlier, and ErrEmailTaken when the
	// address already belongs to an account. Accounts that are not admins do
	// not close it.
	CreateFirstAdmin(ctx context.Context, email string, displayName *string, passwordHash string) (User, error)
	// SetRole changes a user's global role. Role must be a valid users.role value.
	SetRole(ctx context.Context, userID, role string) (User, error)
	// ChangeRole changes a user's global role, starts a new token generation
	// so open sessions pick the role up, and refuses to remove the last
	// active admin with ErrLastGlobalAdmin.
	ChangeRole(ctx context.Context, userID, role string) (User, error)
	// SyncSSOAdmin applies SSO_ADMIN_GROUPS to an account at an SSO login.
	// With admin set, a member becomes an admin granted by SSO and an admin
	// keeps the role and its source. Without it, an admin granted by SSO
	// becomes a member and a manual admin is left as is. A role change starts
	// a new token generation. A demotion that would leave no active admin is
	// refused with ErrLastGlobalAdmin and the account read under the lock; a
	// deactivated account is refused with ErrAccountDeactivated.
	SyncSSOAdmin(ctx context.Context, userID string, admin bool) (User, error)
	// SetDisabled deactivates or reactivates an account. Deactivating starts a
	// new token generation and refuses to remove the last active admin with
	// ErrLastGlobalAdmin.
	SetDisabled(ctx context.Context, userID string, disabled bool) (User, error)
	// Deactivate is SetDisabled(true) that also reports the API keys it
	// revoked. Deactivating revokes every key the account created, in the
	// same transaction, so a refused deactivation (the last active admin)
	// revokes nothing. Reactivating does not bring the keys back. Unless
	// force is set, the projects where the account is the only admin who can
	// sign in are checked in the same transaction, under their membership
	// locks, and a *SoleProjectAdminError names them.
	Deactivate(ctx context.Context, userID string, force bool) (User, []RevokedAPIKey, error)
	// ClearPassword removes the account's password hash so it can no longer
	// sign in with a password. It is idempotent.
	ClearPassword(ctx context.Context, userID string) error
	// ListByIDs returns the accounts with the given ids in one query. Ids that
	// are malformed or unknown are skipped.
	ListByIDs(ctx context.Context, ids []string) ([]User, error)
	// SetPassword replaces the account's password hash, starts a new token
	// generation and revokes every refresh token of the account in one
	// transaction, so every open access token and every session stops working
	// and no refresh that started earlier can store a successor.
	SetPassword(ctx context.Context, userID, passwordHash string) error
	// ChangePasswordAndRevoke replaces the account's password hash, starts a
	// new token generation, revokes every refresh token and every pending reset
	// link, all in one transaction that holds the account row lock
	// (FOR NO KEY UPDATE) from the first statement. A password login stores its
	// session under a share lock on the same row, so a login that started
	// earlier either stored its token before this call, and the revoke ends it,
	// or reads the new row afterwards and is refused. When verifiedHash is not
	// empty the row must still hold it, or the call writes nothing and returns
	// ErrPasswordStale; an empty verifiedHash skips the check (the host-side
	// recovery path, which has no password to verify). It returns the token
	// generation the change started, so the caller's own session can be stored
	// against it with CreateForLogin and refused if the account changed again.
	ChangePasswordAndRevoke(ctx context.Context, userID, passwordHash, verifiedHash string) (int32, error)
	// TokenVersion returns the account's current access-token generation.
	TokenVersion(ctx context.Context, userID string) (int32, error)
	// BumpTokenVersion invalidates every access token issued before the call.
	BumpTokenVersion(ctx context.Context, userID string) error
	// UpdateDisplayName changes a user's display name. A nil displayName
	// clears it.
	UpdateDisplayName(ctx context.Context, userID string, displayName *string) (User, error)
	// SuggestMembers returns up to limit active accounts, ordered by email, whose
	// email or any display-name word starts with prefix (case-insensitive, taken
	// literally). The system account and direct members of projectID are left out.
	SuggestMembers(ctx context.Context, projectID, prefix string, limit int32) ([]User, error)
}

// ---------- External identities ----------

// ErrIdentityLinked is returned when linking would break the one-to-one rule:
// the provider subject already belongs to an account, or the account already
// has an identity at that provider.
var ErrIdentityLinked = errors.New("identity already linked")

// UserIdentity links an account to its identity at an external provider. The
// pair (Issuer, Subject) is the stable identifier of a person at that
// provider; an email claim is not.
type UserIdentity struct {
	ID        string
	UserID    string
	Issuer    string
	Subject   string
	CreatedAt time.Time
}

// IdentityStore persists the links between accounts and provider identities.
type IdentityStore interface {
	// GetBySubject returns the identity for a provider subject, or ErrNotFound.
	GetBySubject(ctx context.Context, issuer, subject string) (UserIdentity, error)
	// GetForUser returns the identity an account has at issuer, or ErrNotFound.
	GetForUser(ctx context.Context, userID, issuer string) (UserIdentity, error)
	// Link attaches a provider identity to an account. It fails with
	// ErrIdentityLinked when either side is already linked at that provider.
	// When emailVerified is true the provider vouched for the account's email,
	// and the same write marks the account's email as proven.
	Link(ctx context.Context, userID, issuer, subject string, emailVerified bool) (UserIdentity, error)
	// LinkRevokingKeys is Link for an account that existed before its owner
	// signed in through the provider. In the same transaction it clears the
	// password hash, starts a new token generation, revokes the refresh tokens
	// and pending reset links, and revokes every API key the account created
	// before the link, returning the keys. It locks the account row first and
	// returns ErrAccountDeactivated when the account is deactivated, so a
	// deactivation that committed after the caller's read is not overwritten
	// by a proven address. A refused or failed link changes nothing.
	LinkRevokingKeys(ctx context.Context, userID, issuer, subject string, emailVerified bool) (UserIdentity, []RevokedAPIKey, error)
}

// ---------- SSO exchange codes ----------

// SSOCode is a short-lived authorization code minted after successful OIDC login
// and consumed by the SPA in exchange for session and refresh tokens.
// BrowserBinding identifies the browser that started the login.
type SSOCode struct {
	CodeHash       string
	UserID         string
	BrowserBinding string
	ExpiresAt      time.Time
}

// SSOCodeStore persists single-use SSO exchange codes.
type SSOCodeStore interface {
	Create(ctx context.Context, codeHash, userID, browserBinding string, expiresAt time.Time) error
	// Lookup returns an unexpired code without consuming it.
	Lookup(ctx context.Context, codeHash string, now time.Time) (SSOCode, error)
	Consume(ctx context.Context, codeHash string, now time.Time) (SSOCode, error)
}

// ---------- Refresh tokens ----------

// RevokeReason is why a refresh token stopped working. It is written with
// RevokedAt, and a refresh that presents a revoked token reads it to tell a
// replay from a revocation the person caused themselves.
type RevokeReason string

const (
	// RevokeRotated is a refresh that spent the token and stored its successor.
	RevokeRotated RevokeReason = "rotated"
	// RevokeLogout is a sign-out of the token's sign-in.
	RevokeLogout RevokeReason = "logout"
	// RevokeReuse is a spent token presented again: its sign-in chain was revoked.
	RevokeReuse RevokeReason = "reuse"
	// RevokePasswordChanged is a new password: a change, a reset link or the
	// host-side recovery.
	RevokePasswordChanged RevokeReason = "password_changed"
	// RevokeSSOLinked is an SSO login that linked the account and removed its
	// password.
	RevokeSSOLinked RevokeReason = "sso_linked"
	// RevokeDeactivated is an admin deactivating the account.
	RevokeDeactivated RevokeReason = "deactivated"
)

// RefreshToken is a persisted refresh-token row.
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
	RevokedAt *time.Time
	// RevokedReason is empty for a live token and for one revoked before the
	// reason was recorded.
	RevokedReason RevokeReason
	// FamilyID names the sign-in this token descends from; rotation keeps it.
	// FamilyStartedAt is the time of that original sign-in, also kept by
	// rotation, and bounds the session's absolute lifetime.
	FamilyID        string
	FamilyStartedAt time.Time
}

// NewRefreshToken is a refresh token to persist. A new sign-in starts a family
// (fresh FamilyID, FamilyStartedAt now); a rotation copies both from the token
// it replaces.
type NewRefreshToken struct {
	UserID          string
	TokenHash       string
	ExpiresAt       time.Time
	FamilyID        string
	FamilyStartedAt time.Time
}

// LoginGuard is what a password login saw on the account before it ran the slow
// password check: the hash it verified against and the token generation it read.
type LoginGuard struct {
	PasswordHash string
	TokenVersion int32
}

// RefreshTokenStore persists refresh tokens.
type RefreshTokenStore interface {
	Create(ctx context.Context, in NewRefreshToken) (RefreshToken, error)
	// CreateInChain adds a token to the sign-in chain anchorID belongs to, without
	// spending anchorID, for a new tab of the same browser. It locks the account the
	// way a rotation does, so a revocation of the chain either commits first, and
	// the live anchor check refuses with ErrSessionStale, or waits and then revokes
	// the new token too. A password is not required: an SSO account has none.
	CreateInChain(ctx context.Context, anchorID string, in NewRefreshToken, tokenVersion int32) error
	// CreateForLogin stores the refresh token of a password login. It locks the
	// account row first and returns ErrLoginStale, storing nothing, unless the
	// account is still active, still holds the verified password hash and still
	// has the token generation the login read. An SSO link, a password change
	// and a deactivation update the same row, so each one lands either before
	// this call (the login is refused) or after it (the change ends the token).
	// It returns the token generation read under the lock, which the login
	// issues its access token for.
	CreateForLogin(ctx context.Context, in NewRefreshToken, guard LoginGuard) (int32, error)
	// Rotate spends the refresh token oldID and stores its successor in one
	// transaction, under a share lock on the account row. It returns
	// ErrSessionStale, changing nothing, when the account is deactivated or its
	// token generation is no longer tokenVersion, the generation the refresh
	// read before it started. It returns ErrNotFound when another request
	// spent oldID first. A password change, a reset and an SSO link bump the
	// generation and revoke the account's refresh tokens in one transaction, so
	// each lands either before this call (the refresh is refused) or after it
	// (the change revokes the successor with the rest).
	Rotate(ctx context.Context, oldID string, in NewRefreshToken, tokenVersion int32) error
	GetByHash(ctx context.Context, tokenHash string) (RefreshToken, error)
	// Revoke, RevokeAllForUser and RevokeFamily record reason on every token
	// they revoke. Rotate records RevokeRotated on the token it spends.
	Revoke(ctx context.Context, id string, reason RevokeReason) (RefreshToken, error)
	RevokeAllForUser(ctx context.Context, userID string, reason RevokeReason) error
	// RevokeFamily revokes every unrevoked token of one sign-in chain and
	// leaves the user's other sign-ins alone.
	RevokeFamily(ctx context.Context, familyID string, reason RevokeReason) error
	// Prune deletes up to limit rows that expired before expiredBefore or
	// were revoked before revokedBefore, and returns how many it deleted.
	Prune(ctx context.Context, expiredBefore, revokedBefore time.Time, limit int) (int64, error)
}

// ---------- API keys ----------

// APIKey is a project-scoped API key row.
type APIKey struct {
	ID         string
	ProjectID  string
	Name       string
	KeyPrefix  string
	LastFour   *string
	CreatedBy  *string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	// CreatorIsMember is filled by ListByProject only: it is false when the
	// account that created the key is no longer a direct or team member of
	// the key's project. The key keeps working either way.
	CreatorIsMember bool
}

// CreateAPIKeyInput carries create fields (hash is only ever stored).
type CreateAPIKeyInput struct {
	ProjectID string
	Name      string
	KeyPrefix string
	KeyHash   string
	LastFour  string
	Scopes    json.RawMessage
	CreatedBy string
	ExpiresAt *time.Time
	// CreatorTokenVersion is the token generation the creating session
	// authenticated with. When set, the store refuses the key if the creator's
	// current generation differs, which an SSO link, a password change or a
	// deactivation that committed after authentication causes. Nil skips the
	// check.
	CreatorTokenVersion *int32
}

// APIKeyStore persists project API keys.
type APIKeyStore interface {
	// Create stores a key under a lock on its creator's account row, which a
	// deactivation also takes. It returns ErrCreatorInactive when the creator
	// is deactivated or missing, or when input.CreatorTokenVersion no longer
	// matches the creator's generation, so no key is stored after a
	// deactivation or an SSO link revoked the account's keys.
	Create(ctx context.Context, input CreateAPIKeyInput) (APIKey, error)
	ListByProject(ctx context.Context, projectID string) ([]APIKey, error)
	GetByHash(ctx context.Context, keyHash string) (APIKey, error)
	Revoke(ctx context.Context, id, projectID string) (APIKey, error)
	// TouchLastUsed stamps last_used_at on an active (unrevoked) key.
	TouchLastUsed(ctx context.Context, id string) error
}

// ---------- Environments ----------

// Environment is a deployment environment row.
type Environment struct {
	ID              string
	ProjectID       string
	Name            string
	Tier            string
	InternetFacing  bool
	DataSensitivity string
	CreatedAt       time.Time
}

// EnvironmentStore persists deployment environments.
type EnvironmentStore interface {
	// Ensure creates the environment with these defaults, or returns the
	// stored row unchanged. It never overwrites, so a scan that names an
	// environment cannot undo an edit.
	Ensure(ctx context.Context, projectID, name, tier string, internetFacing bool, dataSensitivity string) (Environment, error)
	List(ctx context.Context, projectID string) ([]Environment, error)
	GetByID(ctx context.Context, id, projectID string) (Environment, error)
	// Update replaces the three settings of one environment. A missing id,
	// or one that belongs to another project, is ErrNotFound.
	Update(ctx context.Context, id, projectID, tier string, internetFacing bool, dataSensitivity string) (Environment, error)
	Delete(ctx context.Context, id, projectID string) (Environment, error)
}

// ---------- Targets ----------

// Target is a scan target row.
type Target struct {
	ID        string
	ProjectID string
	Name      string
	Kind      string
	Locator   *string
	// Owner is the repository owner identity in provider://owner/repo URI
	// format. nil when no owner was supplied. last supplied wins.
	Owner *string

	CreatedAt time.Time
}

type TargetStore interface {
	// Upsert inserts or updates a target. An empty owner preserves the
	// stored value; a non-empty owner overwrites it (last supplied wins).
	// Owner is expected in provider://owner/repo URI format.
	Upsert(ctx context.Context, projectID, name, kind, locator, owner string) (Target, error)
	List(ctx context.Context, projectID string) ([]Target, error)
	GetByID(ctx context.Context, id, projectID string) (Target, error)
	Delete(ctx context.Context, id, projectID string) (Target, error)
}

// ---------- Artifacts ----------

// Artifact is an artifact row of a scan target.
type Artifact struct {
	ID           string
	ProjectID    string
	TargetID     string
	ArtifactType string
	Name         string
	Version      *string
	Digest       *string
	Locator      *string
	Metadata     json.RawMessage
	CreatedAt    time.Time
}

// ArtifactStore persists artifacts of scan targets.
type ArtifactStore interface {
	Upsert(ctx context.Context, input ArtifactInput) (Artifact, error)
	List(ctx context.Context, projectID string) ([]Artifact, error)
	ListByTarget(ctx context.Context, targetID string) ([]Artifact, error)
	GetByID(ctx context.Context, id, projectID string) (Artifact, error)
	Delete(ctx context.Context, id, projectID string) (Artifact, error)
}

// ArtifactInput carries artifact upsert fields.
type ArtifactInput struct {
	ProjectID    string
	TargetID     string
	ArtifactType string
	Name         string
	Version      *string
	Digest       *string
	Locator      *string
	Metadata     json.RawMessage
}

// ---------- Waivers ----------

// Waiver is a waiver policy row.
type Waiver struct {
	ID          string
	ProjectID   string
	Name        string
	Description string
	Enabled     bool
	// Status is the review state: pending, approved, rejected or withdrawn.
	// Only approved waivers count in the gate.
	Status string
	// ScopeAll marks a waiver that covers every finding of the project. A
	// waiver without contexts, targets or conditions covers nothing unless
	// this is set.
	ScopeAll bool
	// ExpiresAt bounds an auto-disabled waiver; nil means it never expires.
	ExpiresAt *time.Time
	// Reason is the requester's justification. RequestedBy and RequestedAt
	// are nil for waivers created directly or before the review lifecycle.
	Reason      string
	RequestedBy *string
	RequestedAt *time.Time
	// DecidedBy, DecidedAt and DecisionNote record the review outcome.
	DecidedBy    *string
	DecidedAt    *time.Time
	DecisionNote string
	// DecisionReason is "expired" when the lifecycle sweep rejected the request
	// because it outlived its expiry, and nil for a reviewer's decision.
	DecisionReason *string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// WaiverCondition is one waiver predicate.
type WaiverCondition struct {
	ID       string
	WaiverID string
	Field    string
	Operator string
	Value    string
}

// WaiverContext is one waiver scope. Empty IDs are wildcards.
type WaiverContext struct {
	ID            string
	WaiverID      string
	EnvironmentID string
	TargetID      string
	ArtifactID    string
}

// WaiverFindingTarget pins a waiver to a finding.
type WaiverFindingTarget struct {
	ID        string
	WaiverID  string
	FindingID string
}

// WaiverEvent is a waiver audit event.
type WaiverEvent struct {
	ID        string
	WaiverID  string
	EventType string
	ActorID   string
	Metadata  json.RawMessage
	CreatedAt time.Time
}

// WaiverChildInput describes the condition/context/target children to write.
type WaiverChildInput struct {
	Condition WaiverCondition
	Context   WaiverContext
	Target    WaiverFindingTarget
}

// WaiverEventInput carries the audit event for unit-of-work methods.
// WaiverExpiry is the tri-state expiry input for waiver updates: At sets a
// new expiry, Clear writes NULL, and a nil *WaiverExpiry leaves the stored
// value untouched.
type WaiverExpiry struct {
	At    *time.Time
	Clear bool
}

type WaiverEventInput struct {
	EventType string
	ActorID   *string
	Metadata  json.RawMessage
}

// WaiverEnabledChange asks for a waiver to be switched on or off. Unlike a
// toggle it names the wanted state, so repeating it changes nothing.
type WaiverEnabledChange struct {
	Enabled bool
	// ExpectedUpdatedAt, when set, makes the change conditional on the
	// waiver still carrying that updated_at, to the microsecond.
	ExpectedUpdatedAt *time.Time
	// Event is appended in the same transaction, only when the state
	// actually changes.
	Event WaiverEventInput
}

// CreateWaiverInput carries a waiver and its children plus the audit event
// written in the same transaction.
type CreateWaiverInput struct {
	ProjectID   string
	Name        string
	Description string
	Enabled     bool
	// ExpiresAt optionally bounds the waiver; nil creates a permanent one.
	ExpiresAt *time.Time
	// Status is the initial review state; empty means approved.
	Status      string
	Reason      string
	RequestedBy *string
	RequestedAt *time.Time
	Conditions  []WaiverCondition
	Contexts    []WaiverContext
	Targets     []WaiverFindingTarget
	Event       WaiverEventInput
}

// WaiverDecision moves a pending waiver to a final status.
type WaiverDecision struct {
	// Status is the target: approved, rejected or withdrawn.
	Status string
	// ActorID is the user id of the decider.
	ActorID string
	// Note is the decision note (required for a rejection).
	Note  string
	Event WaiverEventInput
}

// WaiverStore persists waivers and their children/events atomically.
type WaiverStore interface {
	// Decide moves a pending waiver to a final status and appends the audit
	// event in one transaction. It returns ErrNotFound when the waiver does
	// not exist in the project and ErrWaiverNotPending when it already has
	// a final status.
	Decide(ctx context.Context, id, projectID string, decision WaiverDecision) (Waiver, error)
	CreateWithDetails(ctx context.Context, input CreateWaiverInput) (Waiver, error)
	List(ctx context.Context, projectID string) ([]Waiver, error)
	GetByID(ctx context.Context, id, projectID string) (Waiver, error)
	UpdateWithDetails(ctx context.Context, waiver Waiver, expiry *WaiverExpiry, conditions *[]WaiverCondition, contexts *[]WaiverContext, targets *[]WaiverFindingTarget, event WaiverEventInput) (Waiver, error)
	// Delete removes a waiver. The waiver, its scope and its events are copied
	// into an append-only record first, with actorID as the deleter.
	Delete(ctx context.Context, id, projectID, actorID string) error
	// ToggleWithEvent flips an approved waiver and records the event. It is
	// deprecated in favour of SetEnabled and returns ErrWaiverNotApproved or
	// ErrWaiverLapsed when the flip is refused.
	ToggleWithEvent(ctx context.Context, id, projectID, actorID string) (Waiver, error)
	// SetEnabled switches an approved waiver on or off. It returns the waiver
	// unchanged, and writes no event, when it already has the wanted state.
	// It returns ErrNotFound, ErrWaiverNotApproved, ErrWaiverChanged or
	// ErrWaiverLapsed when the change is refused.
	SetEnabled(ctx context.Context, id, projectID string, change WaiverEnabledChange) (Waiver, error)
	ListActive(ctx context.Context, projectID string) ([]Waiver, error)
	ListConditions(ctx context.Context, waiverID string) ([]WaiverCondition, error)
	ListConditionsByWaiverIDs(ctx context.Context, waiverIDs []string) ([]WaiverCondition, error)
	ListContexts(ctx context.Context, waiverID string) ([]WaiverContext, error)
	ListContextsByWaiverIDs(ctx context.Context, waiverIDs []string) ([]WaiverContext, error)
	ListFindingTargets(ctx context.Context, waiverID string) ([]WaiverFindingTarget, error)
	ListFindingTargetsByWaiverIDs(ctx context.Context, waiverIDs []string) ([]WaiverFindingTarget, error)
	ListEvents(ctx context.Context, waiverID string) ([]WaiverEvent, error)
}

// ---------- Findings ----------

// Finding is the neutral finding row.
type Finding struct {
	ID                  string
	ProjectID           string
	FindingKind         string
	Fingerprint         string
	CurrentTitle        string
	CurrentSeverity     string
	CurrentSeverityRank int16
	CurrentScore        *float64
	State               string
	TriageStatus        string
	AnalysisState       string
	GateEffect          string
	AnalysisExpiresAt   *time.Time
	AnalysisReason      *string
	AnalysisSource      string
	ManualOverride      bool
	ReviewRequired      bool
	FingerprintVersion  int32
	FirstSeenAt         time.Time
	LastSeenAt          time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	// IntroducedByReportID is the report that first observed the finding;
	// nil means unattributed (e.g. watcher rows with no linked scan).
	// IntroducedCommitSha is the revision that report scanned. Attribution
	// is set at creation and refreshed only with improved evidence.
	IntroducedByReportID *string
	IntroducedCommitSha  *string
}

// Occurrence is one finding occurrence row.
type Occurrence struct {
	ID           string
	FindingID    string
	ReportID     *string
	Title        string
	Severity     string
	SeverityRank int16
	ToolName     string
	ObservedAt   time.Time
}

// OccurrenceInput carries occurrence create fields.
type OccurrenceInput struct {
	FindingID       string
	ReportID        *string
	Title           string
	Description     *string
	Severity        string
	SeverityRank    int16
	Score           float64
	ToolName        string
	ToolVersion     *string
	ParserVersion   *string
	LocationSummary *string
	SubjectSummary  *string
	Remediation     *string
	Display         json.RawMessage
	Metadata        json.RawMessage
	ObservedAt      time.Time
}

// DimensionInput is one finding dimension row.
type DimensionInput struct {
	FindingID string
	Key       string
	Value     string
	Source    *string
}

// FindingDimension is one persisted dimension of a finding.
type FindingDimension struct {
	Key   string
	Value string
}

// FindingEvent is one finding audit event.
type FindingEvent struct {
	ID        string
	FindingID string
	UserID    *string
	EventType string
	OldValue  *string
	NewValue  *string
	Comment   *string
	Changes   json.RawMessage
	CreatedAt time.Time
}

// FindingEventInput carries audit-event create fields.
type FindingEventInput struct {
	FindingID string
	UserID    *string
	EventType string
	OldValue  *string
	NewValue  *string
	Comment   *string
	Changes   json.RawMessage
	// ChangesFor builds a finding's own changes from the finding as it stood before
	// the write. Bulk triage uses it; other writes use Changes.
	ChangesFor func(Finding) json.RawMessage
}

// BulkTriagedFinding is one finding a bulk triage changed and the event it wrote.
type BulkTriagedFinding struct {
	Finding
	EventID string
}

// FindingScopeSeverity is the severity one scan scope last reported for a
// finding. ScopeHash is the scan-scope hash of the reports in that scope.
type FindingScopeSeverity struct {
	FindingID    string
	ScopeHash    string
	Severity     string
	SeverityRank int16
	ObservedAt   time.Time
}

// FindingScopeSeverityInput records the severity a scan scope reported for a
// finding, and the report that reported it.
type FindingScopeSeverityInput struct {
	FindingID    string
	ScopeHash    string
	Severity     string
	SeverityRank int16
	ReportID     string
	ObservedAt   time.Time
}

// UpdateAnalysisInput carries the analysis-state update fields.
type UpdateAnalysisInput struct {
	ID                string
	AnalysisState     string
	GateEffect        string
	AnalysisExpiresAt *time.Time
	AnalysisReason    *string
	AnalysisSource    string
	ManualOverride    bool
	ReviewRequired    bool
	AnalysisUpdatedBy *string
	// ExpectedState, when set, is a precondition: the write applies only
	// while the finding's analysis_state still equals it, otherwise the
	// store returns ErrAnalysisConflict.
	ExpectedState *string
}

// AnalysisUndoDecider decides an analysis undo while the finding is locked.
// current is the finding as it stands now and newest is its newest analysis
// event (nil when it has none). It returns the analysis write and the event
// to record, or an error that aborts the undo and rolls everything back.
type AnalysisUndoDecider func(current Finding, newest *FindingEvent) (UpdateAnalysisInput, FindingEventInput, error)

// UpsertFindingInput carries the fields of one finding upsert.
type UpsertFindingInput struct {
	// Scope, when set, is persisted with the finding under the same row lock.
	// The returned severity is the maximum of persisted scopes. FindingID is
	// filled by the store, including for a finding first seen by this upsert.
	Scope        *FindingScopeSeverityInput
	ProjectID    string
	FindingKind  string
	Fingerprint  string
	Title        string
	Severity     string
	SeverityRank int16
	Score        float64
	FirstSeen    time.Time
	LastSeen     time.Time
}

// ListFindingsParams filters and pages the project finding list. Empty
// slices mean no filter.
type ListFindingsParams struct {
	Severities   []string
	States       []string
	Kinds        []string
	Environments []string
	Targets      []string
	// AnalysisStates filters on the analysis state; "unanalyzed" also
	// matches findings whose state was never written.
	AnalysisStates []string
	// Search is a LIKE pattern, already escaped, matched against the title
	// and the fingerprint. Empty means no text filter.
	Search string
	// AssigneeID keeps the findings assigned to this person. Empty keeps everyone's.
	AssigneeID string
	// Scanners keeps the findings a report of one of these scanners observed.
	Scanners []string
	// OnlyIDs keeps the findings whose id is in IDs, so an empty IDs keeps
	// none. False ignores IDs.
	OnlyIDs bool
	IDs     []string
	// BranchScope is "default" for findings that count toward the verdict,
	// "change" for those seen only on change branches, empty for both.
	BranchScope string
	// SortKey is severity, first_seen, last_seen or title; SortDir is asc or
	// desc. Empty values give the default order: severity, most severe first.
	SortKey string
	SortDir string
	Limit   int32
	Offset  int32
}

// FindingStore persists findings, occurrences, dimensions, events, and the
// watcher finding unit-of-work.
type FindingStore interface {
	Upsert(ctx context.Context, input UpsertFindingInput) (Finding, error)
	GetByID(ctx context.Context, id string) (Finding, error)
	GetByFingerprint(ctx context.Context, projectID, findingKind, fingerprint string) (Finding, error)
	ListByIDs(ctx context.Context, ids []string) ([]Finding, error)
	ListByProject(ctx context.Context, projectID string, params ListFindingsParams) ([]Finding, error)
	// CountByProject counts the findings the same filters select, ignoring
	// the page window. It backs the list's X-Total-Count header.
	CountByProject(ctx context.Context, projectID string, params ListFindingsParams) (int64, error)
	UpdateAnalysis(ctx context.Context, input UpdateAnalysisInput) (Finding, error)
	// UpdateAnalysisWithEvent atomically updates analysis state and records
	// its audit event, returning the updated finding and the stored event.
	UpdateAnalysisWithEvent(ctx context.Context, input UpdateAnalysisInput, event FindingEventInput) (Finding, FindingEvent, error)
	// UndoAnalysis runs decide in one transaction that holds the finding's
	// row lock, then applies the analysis write and event it returns. Nothing
	// else can change the finding between the decision and the write.
	// ErrNotFound means the finding does not exist.
	UndoAnalysis(ctx context.Context, findingID string, decide AnalysisUndoDecider) (Finding, FindingEvent, error)
	BulkUpdateAnalysis(ctx context.Context, input UpdateAnalysisInput, ids []string) ([]Finding, error)
	BulkTriage(ctx context.Context, input UpdateAnalysisInput, ids []string, event FindingEventInput) ([]BulkTriagedFinding, error)
	CreateEvent(ctx context.Context, input FindingEventInput) (FindingEvent, error)
	ListEvents(ctx context.Context, findingID string, eventTypes []string, limit, offset int32) ([]FindingEvent, error)
	// ListDimensions returns every persisted dimension of a finding,
	// ordered by key for determinism.
	ListDimensions(ctx context.Context, findingID string) ([]FindingDimension, error)
	// HasOccurrence reports whether a finding was observed in a report.
	HasOccurrence(ctx context.Context, findingID, reportID string) (bool, error)
	// MarkFixed moves a finding to the scan-derived fixed state. Triage
	// never sets it: VerifyFix is the analyst-facing path, backed by a
	// rescan that no longer observes the finding.
	MarkFixed(ctx context.Context, findingID string) (Finding, error)
	// MarkFixedWithEvent retires the verifying report's scope and only marks
	// the finding fixed when no active scopes remain. The basis is rechecked
	// under the finding lock. Other active evidence returns ErrFindingStillObserved.
	MarkFixedWithEvent(ctx context.Context, findingID, reportID string, event FindingEventInput) (Finding, error)
	// MarkAbsentFindingsFixed is the ingest-time auto-fix writer: it closes
	// open or reopened findings that reportID proves it looked for (its
	// covered kinds or examined keys), that an equivalent scan (same project
	// and scope hash) observed, that no scope still observes after this
	// scope's superseded rows are retired, and that reportID does not
	// observe, returning the closed findings. Callers gate it to full scans.
	MarkAbsentFindingsFixed(ctx context.Context, projectID, scopeHash, reportID string) ([]Finding, error)
	// BulkCreateEvents records one event shape for many findings in a
	// single statement, keeping large closures (the auto-fix writer)
	// O(1) in queries instead of O(findings).
	BulkCreateEvents(ctx context.Context, findingIDs []string, input FindingEventInput) error
	// ListScopeSeverities returns the severity each scan scope last reported
	// for the findings, one row per (finding, scope).
	ListScopeSeverities(ctx context.Context, findingIDs []string) ([]FindingScopeSeverity, error)
	// UpsertScopeSeverity records the severity one scan scope reported for a
	// finding. A repeat from the same scope replaces the earlier row.
	UpsertScopeSeverity(ctx context.Context, input FindingScopeSeverityInput) error
	// SetFindingIntroducedBy materializes introduced-by-change attribution.
	SetFindingIntroducedBy(ctx context.Context, findingID, reportID string, commitSha *string) (Finding, error)
	// ListIntroducedByReport returns the findings one report recorded as
	// introduced (report_introduced_findings), the set its introduced-only
	// gate evaluates.
	ListIntroducedByReport(ctx context.Context, projectID, reportID string) ([]Finding, error)
	HasDimension(ctx context.Context, findingID, key string) (bool, error)
	CreateOccurrence(ctx context.Context, input OccurrenceInput) (Occurrence, error)
	UpsertDimension(ctx context.Context, input DimensionInput) error
	GetFindingContext(ctx context.Context, findingID string) (FindingContext, error)
	// GetFindingDisplayContext returns the latest observed deployment
	// context of a finding for detail views: target, environment, branch,
	// and commit names. Every field is empty when the context is missing —
	// missing context is explicit, never a placeholder string.
	GetFindingDisplayContext(ctx context.Context, findingID string) (FindingDisplayContext, error)
	ListFindingDisplayContextsByIDs(ctx context.Context, findingIDs []string) ([]FindingDisplayContext, error)
	ListBlockingFindings(ctx context.Context, projectID string, minSeverityRank int16) ([]Finding, error)
	// ListGateCandidates loads every gate candidate with its context and
	// latest reachability in one batch (kills the per-finding N+1 context
	// lookups). Reachability is empty when no assessment exists.
	ListGateCandidates(ctx context.Context, projectID string, minSeverityRank int16) ([]GateCandidate, error)
	// SetAssignee assigns a finding to a person, or to nobody with an empty id.
	SetAssignee(ctx context.Context, findingID, userID string) error
	// ListAssignees maps each given finding that has an assignee to that person.
	ListAssignees(ctx context.Context, findingIDs []string) (map[string]FindingAssignee, error)
	// ListChangeBranches maps each given finding seen only on change branches
	// to those branches. A finding that counts toward the verdict has no entry.
	ListChangeBranches(ctx context.Context, findingIDs []string) (map[string][]string, error)
	// ListScanners maps each given finding to the scanners whose reports
	// observed it, in name order.
	ListScanners(ctx context.Context, findingIDs []string) (map[string][]string, error)
	// ListIntroducedGateCandidates returns the findings one report introduced,
	// filtered by the report's project so a foreign report id can never pull
	// another tenant's rows into a gate evaluation.
	ListIntroducedGateCandidates(ctx context.Context, projectID, reportID string, minSeverityRank int16) ([]GateCandidate, error)
	ListFindingsByFingerprints(ctx context.Context, projectID, findingKind string, fingerprints []string) ([]Finding, error)
	// ListBaselineEvidence maps each of findingIDs that the baseline report,
	// or failing that an earlier full report on its branch, can speak for to
	// whether that report observed it. A report filtered by severity or
	// fixability cannot speak for a finding its filter may have hidden. Findings
	// nothing speaks for are absent from the map.
	ListBaselineEvidence(ctx context.Context, baselineID string, findingIDs []string) (map[string]bool, error)
	// ListFindingIDsOnTrunk returns the findingIDs the project's trunk still
	// has in some scan scope. defaultBranch is the project's default branch,
	// nil when unset (see the query for the trunk rule then).
	ListFindingIDsOnTrunk(ctx context.Context, projectID string, defaultBranch *string, findingIDs []string) (map[string]bool, error)
	RecordReportIntroducedFindings(ctx context.Context, reportID string, baselineReportID *string, entries []IntroducedFindingEntry) error
	// ListReportIntroducedChangeTypes maps each of findingIDs that the report
	// recorded as introduced to its change type. Others are absent.
	ListReportIntroducedChangeTypes(ctx context.Context, reportID string, findingIDs []string) (map[string]string, error)
	ListFindingsIntroducedByCommit(ctx context.Context, projectID, commitSha string) ([]Finding, error)
	FindScaFindingIDForPurlAndCve(ctx context.Context, projectID, purlName string, candidateIDs []string) (string, error)

	// Watcher unit-of-work: insert the finding and its dependent rows
	// atomically. Returns ErrFindingSuppressed when the fingerprint already
	// exists (re-poll hit).
	PersistWatcherFinding(ctx context.Context, input PersistWatcherFindingInput) (Finding, error)
	// PersistWatcherSkipEvent appends an audit event to the suppressing
	// finding.
	PersistWatcherSkipEvent(ctx context.Context, findingID string, event FindingEventInput) error
}

// FindingIngestBatchStore is an optional bulk-write capability for report
// ingestion. Stores that implement it can persist independent occurrences and
// dimensions in set-based queries without changing the FindingStore contract.
type FindingIngestBatchStore interface {
	BulkCreateOccurrences(ctx context.Context, occurrences []OccurrenceInput) error
	BulkUpsertDimensions(ctx context.Context, source string, dimensions []DimensionInput) error
	// BulkUpsertScopeSeverities writes the scope rows of one ingest in one
	// statement. A later row for the same finding replaces an earlier one.
	BulkUpsertScopeSeverities(ctx context.Context, rows []FindingScopeSeverityInput) error
}

// IntroducedFindingEntry associates a finding with a report that introduced or regressed it.
type IntroducedFindingEntry struct {
	FindingID  string
	ChangeType string // "new" | "regression"
}

// FindingContext is the environment/target/artifact context of a finding's
// newest scan, with "" for a column the scan left empty.
type FindingContext struct {
	EnvironmentID string
	TargetID      string
	ArtifactID    string
	// Observed lists every distinct context whose reports observed the
	// finding. A context-scoped waiver has to cover all of them.
	Observed []ObservedContext
}

// ObservedContext is the environment/target/artifact of reports that
// observed a finding, with "" for a column the report left empty.
type ObservedContext struct {
	EnvironmentID string
	TargetID      string
	ArtifactID    string
}

// FindingDisplayContext is the human-readable deployment context of a
// finding's latest observation, for detail views and routing.
type FindingDisplayContext struct {
	FindingID       string
	TargetName      string
	TargetKind      string
	TargetOwner     string
	EnvironmentName string
	Branch          string
	CommitSha       string
	// ToolName is the scanner that produced the latest observation.
	ToolName string
	// RawDataExpired and ReportCreatedAt describe the report of that observation: whether the
	// retention sweep cleared its raw_data, and when the report was created.
	RawDataExpired  bool
	ReportCreatedAt time.Time
	// LocationSummary is the latest observed location string.
	LocationSummary string
	// Metadata is the latest occurrence metadata document (specht
	// namespace carries fix, code location, resource).
	Metadata json.RawMessage
}

// GateCandidate is a finding that may block a project's gate together with
// its deployment context and latest reachability assessment, loaded in one
// batch. The SQL candidate query is a performance prefilter only;
// gate.Gate.Evaluate is authoritative.
type GateCandidate struct {
	Finding
	Aliases      []string
	Context      FindingContext
	Reachability string
	// ChangeBranches names the branches the finding was seen on when it was
	// seen only on change branches. Empty means it counts toward the verdict.
	ChangeBranches []string
	// Scanners names every scanner whose reports observed the finding.
	Scanners []string
}

// FindingAssignee is the person a finding is assigned to.
type FindingAssignee struct {
	UserID string
	Name   string
}

// PersistWatcherFindingInput carries one watcher finding unit-of-work.
type PersistWatcherFindingInput struct {
	Finding    Finding
	Dimensions []DimensionInput
	Occurrence OccurrenceInput
	Event      *FindingEventInput
	Evidence   *EvidenceInput
}

// ---------- Evidence ----------

// Evidence is an evidence artifact row.
type Evidence struct {
	ID          string
	FindingID   string
	Type        string
	URL         string
	Description string
	UploadedBy  *string
	CreatedAt   time.Time
}

// EvidenceInput carries evidence create fields.
type EvidenceInput struct {
	FindingID   string
	Type        string
	URL         string
	Description string
	UploadedBy  *string
}

// EvidenceStore persists evidence artifacts.
type EvidenceStore interface {
	Create(ctx context.Context, input EvidenceInput) (Evidence, error)
	ListByFinding(ctx context.Context, findingID string) ([]Evidence, error)
	GetByID(ctx context.Context, id string) (Evidence, error)
	Delete(ctx context.Context, id string) error
}

// ---------- Reachability ----------

// ReachabilityAssessment is one assessment row.
type ReachabilityAssessment struct {
	ID         string
	FindingID  string
	State      string
	Evidence   string
	AssessedBy string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ReachabilityStore persists reachability assessments.
type ReachabilityStore interface {
	Upsert(ctx context.Context, findingID, state, evidence, assessedBy string) (ReachabilityAssessment, error)
	ListByFinding(ctx context.Context, findingID string) ([]ReachabilityAssessment, error)
	GetByID(ctx context.Context, id string) (ReachabilityAssessment, error)
	LatestByFinding(ctx context.Context, findingID string) (ReachabilityAssessment, error)
	LatestByFindings(ctx context.Context, findingIDs []string) ([]ReachabilityAssessment, error)
}

// ---------- Signoffs ----------

// Signoff is a signoff record.
type Signoff struct {
	ID         string
	FindingID  string
	Status     string
	ReviewedBy string
	Comment    string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// SignoffStore persists finding signoffs.
type SignoffStore interface {
	Upsert(ctx context.Context, findingID, status, reviewedBy, comment string) (Signoff, error)
	GetByFinding(ctx context.Context, findingID string) (Signoff, error)
}

// ---------- Reports ----------

// ReportFilter narrows a report listing. Empty fields match every report.
type ReportFilter struct {
	// Branch is an exact branch name.
	Branch string
	// CommitSha is an exact commit id unless CommitPrefix is set.
	CommitSha string
	// CommitPrefix matches a case-insensitive commit prefix.
	CommitPrefix bool
}

// Report is an ingested scan report row.
type Report struct {
	ID            string
	ProjectID     string
	ToolName      string
	ToolVersion   *string
	ScanType      string
	ScanTarget    *string
	Status        string
	TotalFindings *int32
	Branch        *string
	CommitSha     *string
	// BaseRevision is the revision an incremental scan was compared against
	// (empty for full scans). ChangedFiles lists paths the scan covered.
	// ScanMode is "full" or "incremental" as requested at ingest.
	BaseRevision *string
	ChangedFiles json.RawMessage
	ScanMode     string
	// ScanCompleteness is the stored completeness: complete, partial or unknown.
	ScanCompleteness string
	// ErrorMessage is the sanitized reason a failed report failed. It is
	// never the raw store error.
	ErrorMessage *string
	// RawDataExpired is true once the retention sweep has cleared the raw_data
	// payload (RAW_RETENTION_DAYS). A report stored before raw_data existed
	// reads false: its payload was never kept, so there is nothing to expire.
	RawDataExpired bool
	CreatedAt      time.Time
	CompletedAt    *time.Time
	// FilterSeverities and FilterFixableOnly are the scan filter the uploader
	// declared for this report. Both zero means an unfiltered scan.
	FilterSeverities  []string
	FilterFixableOnly bool
	// ProducerName names the tools the file says wrote it, for display.
	ProducerName *string
	// RepositoryURL, PullRequestNumber, PullRequestTitle and CIRunURL say
	// where the report came from, for links back to the code. Display only.
	RepositoryURL     *string
	PullRequestNumber *int32
	PullRequestTitle  *string
	CIRunURL          *string
}

// CreateReportInput carries report create fields.
type CreateReportInput struct {
	ProjectID        string
	ToolName         string
	ToolVersion      *string
	ScanType         string
	ScanTarget       *string
	TargetID         string
	ArtifactID       string
	EnvironmentID    string
	ScanScope        json.RawMessage
	ScanScopeHash    string
	Branch           *string
	CommitSha        *string
	BaseRevision     *string
	ChangedFiles     json.RawMessage
	ScanMode         string
	RawData          json.RawMessage
	RawReportHash    string
	ParserVersion    *string
	ScanCompleteness string
	// CoveredFindingKinds are the finding kinds the parser says the report
	// examined. Empty means it vouches for no kind.
	CoveredFindingKinds []string
	// ExaminedKeys prove, finding by finding, what the report looked for.
	ExaminedKeys []string
	// FilterSeverities and FilterFixableOnly are the scan filter the uploader
	// declared. Empty severities store NULL: no severity filter.
	FilterSeverities  []string
	FilterFixableOnly bool
	Status            string
	// ProducerName names the tools the file says wrote it. Nil stores NULL.
	ProducerName *string
	// RepositoryURL, PullRequestNumber, PullRequestTitle and CIRunURL say
	// where the report came from, for links back to the code. Display only; nil stores NULL.
	RepositoryURL     *string
	PullRequestNumber *int32
	PullRequestTitle  *string
	CIRunURL          *string
}

// ReportStore persists scan reports.
type ReportStore interface {
	Create(ctx context.Context, input CreateReportInput) (Report, error)
	GetByID(ctx context.Context, id string) (Report, error)
	ListByProject(ctx context.Context, projectID string, filter ReportFilter, limit, offset int32) ([]Report, error)
	// UpdateStatus settles a processing report as completed or failed. It
	// returns ErrReportNotProcessing when the report is no longer processing.
	UpdateStatus(ctx context.Context, id, projectID string, status string, totalFindings int32, errorMessage *string) (Report, error)
	// LatestCompletedByScanner returns the newest completed report from
	// one scanner, or ErrNotFound when the scanner never completed.
	LatestCompletedByScanner(ctx context.Context, projectID, scanner string) (CompletedReport, error)
	// GetCompletedByCommit resolves the incremental-analysis baseline: the
	// newest completed same-scanner report for an exact revision, or
	// ErrNotFound when no baseline exists (caller falls back to full).
	GetCompletedByCommit(ctx context.Context, projectID, scanner, commit string) (CompletedReport, error)
	// HasCompletedForCommit reports whether any scanner completed a scan of the
	// exact revision. A PR check refuses to pass without such a scan.
	HasCompletedForCommit(ctx context.Context, projectID, commit string) (bool, error)

	// GetLatestFullByBranch returns the newest completed full report from
	// one scanner on a branch, or ErrNotFound. It is the baseline fallback
	// when base_revision names a branch instead of a commit.
	GetLatestFullByBranch(ctx context.Context, projectID, scanner, branch string) (CompletedReport, error)
	// GetCompletedByCommitInScope and GetLatestFullByBranchInScope are the
	// two baseline lookups limited to one scan scope, or ErrNotFound.
	GetCompletedByCommitInScope(ctx context.Context, projectID, scanner, commit, scopeHash string) (CompletedReport, error)
	GetLatestFullByBranchInScope(ctx context.Context, projectID, scanner, branch, scopeHash string) (CompletedReport, error)
	// PreviousCompletedInScope returns the id of the newest completed report
	// created before reportID in the same scan scope (scanner, target,
	// artifact, branch, environment), or ErrNotFound.
	PreviousCompletedInScope(ctx context.Context, projectID, reportID string) (string, error)
	// BranchHasChangeReport reports whether any report on the branch was
	// sent with a base revision other than the branch itself.
	BranchHasChangeReport(ctx context.Context, projectID, branch string) (bool, error)
	// HasSiblingAtCommit reports whether another completed full report of
	// reportID's scan scope carries the same commit and declared scan filter
	// with different content, as two CI jobs of one scanner without an
	// artifact name do. A report without a commit has none.
	HasSiblingAtCommit(ctx context.Context, projectID, reportID string) (bool, error)
	// LatestCompletedInFindingScope returns the newest completed full report
	// that shares the scan scope of the report that most recently observed
	// findingID, or ErrNotFound when no such report exists. Completeness is
	// left to the caller.
	LatestCompletedInFindingScope(ctx context.Context, projectID, findingID string) (CompletedReport, error)
	// CountStaleReports counts settled (completed/failed) reports older
	// than the cutoff. Processing reports are never counted.
	CountStaleReports(ctx context.Context, cutoff time.Time) (int64, error)
	// FailStale settles reports that have been processing for longer than
	// olderThan as failed, with the reason as their error message, and returns
	// how many it changed. The age is measured on the database clock. It also settles the findings each one left half written (see
	// SettleFailedReport). It is the recovery for an ingest the server stopped
	// under.
	FailStale(ctx context.Context, olderThan time.Duration, reason string) (int64, error)
	// SettleFailedReport cleans up the findings an ingest left when it stopped
	// before writing their occurrences: findings the failed report created and
	// nothing supports are deleted, and ones it only brought back or that were
	// triaged are archived. Findings with an occurrence are never touched, and
	// a report that is not failed is ignored. It is safe to call twice.
	SettleFailedReport(ctx context.Context, reportID, projectID string) error
	// DeleteStaleReports deletes settled reports older than the cutoff,
	// returning their ids. Each goes through DeleteReportAndSettle, so a
	// retention purge and an explicit delete leave the same state behind.
	DeleteStaleReports(ctx context.Context, cutoff time.Time, limit int) ([]string, error)
	// ClearRawData clears the raw_data payload of up to batchSize settled
	// reports created before the cutoff and returns how many it cleared. The
	// report rows and their findings are untouched.
	ClearRawData(ctx context.Context, cutoff time.Time, batchSize int32) (int64, error)
	// DeleteReportAndSettle deletes one report in a transaction and settles
	// the findings it was evidence for: open findings with no occurrence left
	// become archived (with a report_deleted event naming actorID, nil for the
	// system), and findings the report introduced are attributed to the
	// earliest report that still shows them. Returns ErrNotFound for a report
	// that is not in the project and ErrReportProcessing while a scan is
	// writing it.
	DeleteReportAndSettle(ctx context.Context, id, projectID string, actorID *string) (ReportDeletion, error)
	// ReportDeletionImpact reads what DeleteReportAndSettle would settle,
	// without changing anything. Returns ErrNotFound for a report outside the
	// project and ErrReportProcessing while a scan is still writing it.
	ReportDeletionImpact(ctx context.Context, id, projectID string) (ReportDeletionImpact, error)
	// FindCompletedByReplayKey returns a completed report's id for identical
	// raw content at the same commit and scan scope, or ErrNotFound. The replay
	// guard: a NULL commit_sha or scan_scope_hash and an empty one compare
	// equal.
	FindCompletedByReplayKey(ctx context.Context, projectID, rawHash, commit, scopeHash string) (string, error)
	// DeleteReport removes one report row (duplicate-cleanup path).
	DeleteReport(ctx context.Context, id, projectID string) error
	// DeleteDuplicateReport removes a race loser's processing row and moves the
	// finding attribution it introduced to the winning report in one
	// transaction, so deleting the loser cannot null that attribution.
	DeleteDuplicateReport(ctx context.Context, id, projectID, winnerID string) error
}

// CompletedReport is the verification basis: the newest completed scan
// from one scanner with its revision and scope completeness.
type CompletedReport struct {
	ID           string
	ToolName     string
	Branch       *string
	CommitSha    *string
	BaseRevision *string
	ScanMode     string
	Completeness string
	CreatedAt    time.Time
	// ExaminedFinding is set only by LatestCompletedInFindingScope: the report
	// proves it looked for that finding (a complete report covering its kind,
	// or examined keys that name it).
	ExaminedFinding bool
	// Filtered is set only by LatestCompletedInFindingScope: the uploader
	// declared a severity or fixable-only filter, so Completeness alone does
	// not show the report looked at every finding.
	Filtered bool
}

// ---------- Inventory ----------

// PackageRef is one inventory row.
type PackageRef struct {
	PURL         string
	Ecosystem    *string
	Name         *string
	Version      *string
	ManifestPath *string
}

// InventoryPackage is a distinct inventory row for the watcher's package view.
type InventoryPackage struct {
	PURL      string
	Name      string
	Version   string
	Ecosystem string
	Manifest  string
}

// InventoryStore persists report package inventory.
type InventoryStore interface {
	UpsertReportPackages(ctx context.Context, reportID string, packages []PackageRef) error
	DistinctInventory(ctx context.Context, projectID string, since time.Duration) ([]InventoryPackage, error)
	DeleteReportPackages(ctx context.Context, reportID string) error
}

// ---------- Stats ----------

// SeverityStat is one severity bucket of project stats.
type SeverityStat struct {
	Severity string
	// Rank is the severity's rank, which the gate's per-rank blocking counts
	// are keyed by.
	Rank  int16
	Count int32
}

// WeeklyCount is the number of findings first seen in one week.
type WeeklyCount struct {
	// WeekStart is the Monday of the week, as 2006-01-02 (UTC).
	WeekStart string
	Count     int32
}

// ReportDeletionImpact is the preview of a report delete: how many findings
// cite the report and how many would be archived because this report is their
// only remaining evidence.
type ReportDeletionImpact struct {
	AffectedFindings int
	ArchivedFindings int
}

// ReportDeletion reports what deleting a report changed.
type ReportDeletion struct {
	// ArchivedFindings is the number of findings archived because the report
	// was their only evidence.
	ArchivedFindings int
}

// MaxAgingRows caps the open findings the aging report evaluates.
const MaxAgingRows = 10000

// AnalysisStateStat is one analysis-state bucket of project stats.
type AnalysisStateStat struct {
	State string
	Count int32
}

// StatsStore serves aggregate project statistics.
type StatsStore interface {
	GetProjectStats(ctx context.Context, projectID string) ([]SeverityStat, error)
	GetProjectAnalysisStateCounts(ctx context.Context, projectID string) ([]AnalysisStateStat, error)
	GetProjectWaiverCount(ctx context.Context, projectID string) (int32, error)
	GetProjectPendingWaiverCount(ctx context.Context, projectID string) (int32, error)
	// CountExpiringWaivers counts approved waivers that end before the given time.
	CountExpiringWaivers(ctx context.Context, projectID string, endingBefore time.Time) (int32, error)
	// CountFindingsOnlyOnChangeBranches counts open findings left out of the
	// project verdict because they were seen only on change branches.
	CountFindingsOnlyOnChangeBranches(ctx context.Context, projectID string) (int32, error)
	// CountOpenUnratedFindings counts open findings with no severity that count
	// toward the project verdict.
	CountOpenUnratedFindings(ctx context.Context, projectID string) (int32, error)
	GetProjectReportCount(ctx context.Context, projectID string) (int32, error)
	GetProjectLatestReport(ctx context.Context, projectID string) (Report, error)
	// GetProjectLatestCompletedReport returns the most recently completed
	// report, even when newer attempts failed or are still processing.
	GetProjectLatestCompletedReport(ctx context.Context, projectID string) (Report, error)
	// GetAgingRows loads the aging input of a project's open findings, oldest
	// first, up to MaxAgingRows. truncated is true when the project has more.
	GetAgingRows(ctx context.Context, projectID string) (rows []AgingRow, truncated bool, err error)
	// GetNewFindingCounts counts the findings first seen since a time, per
	// week, whatever state they are in now.
	GetNewFindingCounts(ctx context.Context, projectID string, since time.Time) ([]WeeklyCount, error)
}

// AgingRow is one finding's aging input: identity, severity, first
// observation, lifecycle state, and whether it ever reopened.
type AgingRow struct {
	ID           string
	Title        string
	Severity     string
	SeverityRank int
	FirstSeen    time.Time
	State        string
	Reopened     bool
}

// ---------- Watcher ----------

// WatcherState is the global watcher health row.
type WatcherState struct {
	LastSuccessfulPollAt *time.Time
	LastPollAttemptAt    *time.Time
	LastError            *string
	ConsecutiveFailures  int32
}

// WatcherProjectState is a project's own watermark and failure state.
// ConsecutiveFailures counts this project's failed polls since its last
// success; LastError is the most recent failure's text.
type WatcherProjectState struct {
	ProjectID            string
	LastSuccessfulPollAt *time.Time
	ConsecutiveFailures  int32
	LastError            *string
}

// WatcherStore persists the watcher watermark/health rows.
type WatcherStore interface {
	GetState(ctx context.Context) (WatcherState, error)
	UpdateState(ctx context.Context, ts time.Time) error
	RecordAttempt(ctx context.Context, ts time.Time) error
	RecordFailure(ctx context.Context, errText string, ts time.Time) error
	ResetFailure(ctx context.Context) error
	GetProjectConfig(ctx context.Context, projectID string) (Project, error)
	// UpdateProjectConfig sets the per-project watcher switch and interval; a
	// nil argument leaves that setting unchanged. It returns ErrNotFound for
	// an unknown project.
	UpdateProjectConfig(ctx context.Context, projectID string, enabled *bool, intervalSeconds *int32) (Project, error)
	GetProjectState(ctx context.Context, projectID string) (WatcherProjectState, error)
	// UpsertProjectState advances a project's watermark and clears its
	// failure state.
	UpsertProjectState(ctx context.Context, projectID string, ts time.Time) error
	// RecordProjectFailure counts one failed poll of a project and stores
	// the error text, leaving the watermark unchanged.
	RecordProjectFailure(ctx context.Context, projectID, errText string) error
}

// ---------- Aggregate ----------

// Stores is the aggregate persistence handle the core depends on. It is the
// port counterpart of repo.Repos.
type Stores struct {
	Ingest          IngestTransaction
	Projects        ProjectStore
	Users           UserStore
	RefreshTokens   RefreshTokenStore
	APIKeys         APIKeyStore
	Environments    EnvironmentStore
	Targets         TargetStore
	Artifacts       ArtifactStore
	Waivers         WaiverStore
	Findings        FindingStore
	Evidence        EvidenceStore
	Reachability    ReachabilityStore
	Signoffs        SignoffStore
	Reports         ReportStore
	Inventory       InventoryStore
	Stats           StatsStore
	Watcher         WatcherStore
	Admin           AdminStore
	Policy          PolicyStore
	Teams           TeamStore
	Identities      IdentityStore
	SSOCodes        SSOCodeStore
	Invites         InviteStore
	PasswordReset   PasswordResetStore
	InstanceSecrets InstanceSecretStore
	NeedsYou        NeedsYouStore
}

// Team is a named group of users that projects link for access.
type Team struct {
	ID          string
	Name        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TeamMember binds a user to a team as admin (manages the team) or member.
type TeamMember struct {
	TeamID      string
	UserID      string
	UserEmail   string
	DisplayName string
	Role        string
	CreatedAt   time.Time
}

// ProjectTeam links a team to a project, conferring the link role on
// every team member.
type ProjectTeam struct {
	ProjectID string
	TeamID    string
	TeamName  string
	Role      string
	CreatedAt time.Time
}

// TeamStore persists teams, their memberships, and project links.
type TeamStore interface {
	CreateTeam(ctx context.Context, name, description string) (Team, error)
	GetTeamByID(ctx context.Context, id string) (Team, error)
	GetTeamByName(ctx context.Context, name string) (Team, error)
	ListTeams(ctx context.Context) ([]Team, error)
	// ListTeamsVisibleTo returns the teams a user belongs to and the teams
	// linked to a project the user reaches directly or through a team.
	ListTeamsVisibleTo(ctx context.Context, userID string) ([]Team, error)
	// IsTeamVisibleTo reports whether ListTeamsVisibleTo would list the team.
	IsTeamVisibleTo(ctx context.Context, teamID, userID string) (bool, error)
	DeleteTeam(ctx context.Context, id string) error
	UpsertTeamMember(ctx context.Context, teamID, userID, role string) (TeamMember, error)
	ListTeamMembers(ctx context.Context, teamID string) ([]TeamMember, error)
	RemoveTeamMember(ctx context.Context, teamID, userID string) error
	IsTeamMember(ctx context.Context, teamID, userID string) (bool, error)
	IsTeamAdmin(ctx context.Context, teamID, userID string) (bool, error)
	LinkProjectTeam(ctx context.Context, projectID, teamID, role string) (ProjectTeam, error)
	UnlinkProjectTeam(ctx context.Context, projectID, teamID string) error
	ListProjectTeams(ctx context.Context, projectID string) ([]ProjectTeam, error)
	// ListTeamProjectLinks returns every project a team is linked to,
	// with the role each link confers on the team's members.
	ListTeamProjectLinks(ctx context.Context, teamID string) ([]ProjectTeam, error)
}

// PolicyTemplate is a reusable organization-wide policy baseline.
type PolicyTemplate struct {
	ID          string
	Name        string
	Description string
	Definition  json.RawMessage
	Version     int32
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// PolicyTemplateInput carries template create/update fields.
type PolicyTemplateInput struct {
	Name        string
	Description string
	Definition  json.RawMessage
}

// PolicyStore persists policy templates and project assignments.
type PolicyStore interface {
	CreateTemplate(ctx context.Context, input PolicyTemplateInput) (PolicyTemplate, error)
	GetTemplateByID(ctx context.Context, id string) (PolicyTemplate, error)
	GetTemplateByName(ctx context.Context, name string) (PolicyTemplate, error)
	ListTemplates(ctx context.Context) ([]PolicyTemplate, error)
	UpdateTemplate(ctx context.Context, id string, input PolicyTemplateInput) (PolicyTemplate, error)
	DeleteTemplate(ctx context.Context, id string) error
	SetProjectTemplate(ctx context.Context, projectID string, templateID *string) (Project, error)
}

// AdminOverview is one row of platform-wide counts for the admin status
// surface.
type AdminOverview struct {
	ProjectCount          int64
	UserCount             int64
	OpenFindingCount      int64
	ReportCount           int64
	OldestSettledReportAt *time.Time
}

// AdminStore serves platform observability aggregates.
type AdminStore interface {
	Overview(ctx context.Context) (AdminOverview, error)
}

// AnalysisExpiryStore is the persistence surface for the analysis-expiry
// sweep: find expired findings and reset them to unanalyzed/block inside the
// same transaction the caller drives through Do.
type AnalysisExpiryStore interface {
	// ExpireExpired finds findings whose analysis window expired, resets
	// each to unanalyzed/block, logs the analysis_changed event, and reports
	// the findings it reset. It works in short batches and skips rows another
	// transaction holds; those are reset by the next call.
	ExpireExpired(ctx context.Context) ([]Finding, error)
}

// WaiverExpiryStore is the persistence surface for the waiver-expiry sweep.
type WaiverExpiryStore interface {
	// ExpireExpired runs one transaction that disables expired waivers and
	// logs their auto_disabled events, returning the disabled waivers.
	ExpireExpired(ctx context.Context) ([]Waiver, error)
	// ClaimExpiring returns the approved waivers ending before the given time that
	// nobody has announced, and marks them announced.
	ClaimExpiring(ctx context.Context, endingBefore time.Time) ([]Waiver, error)
}

// Invite is a single-use link that brings a person into one project.
type Invite struct {
	ID             string
	ProjectID      string
	Role           string
	Email          *string
	CreatedBy      *string
	CreatedByEmail *string
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

// NewInvite is the data to store for a new invite. TokenHash is the SHA-256 of
// the link's token; the token itself is never stored.
type NewInvite struct {
	TokenHash string
	ProjectID string
	Role      string
	Email     *string
	CreatedBy string
	ExpiresAt time.Time
}

// InviteView is what the accept page may show to whoever holds the link.
type InviteView struct {
	ProjectName string
	Role        string
	Email       *string
}

// InviteeAccount is the account an invite creates when the person has none.
type InviteeAccount struct {
	Email        string
	DisplayName  *string
	PasswordHash string
}

// AcceptedInvite reports what accepting an invite did.
type AcceptedInvite struct {
	User        User
	ProjectID   string
	ProjectSlug string
	// Role is the project role the person holds now; a stronger role they
	// already had is kept.
	Role     string
	InviteID string
}

// InviteStore persists invite links. Pending means not used, not revoked and
// not expired.
type InviteStore interface {
	Create(ctx context.Context, in NewInvite) (Invite, error)
	CountPending(ctx context.Context, projectID string) (int64, error)
	ListPending(ctx context.Context, projectID string) ([]Invite, error)
	// GetPending and Revoke return ErrNotFound for an invite that is not pending.
	GetPending(ctx context.Context, projectID, id string) (Invite, error)
	Revoke(ctx context.Context, projectID, id string) (Invite, error)
	// Lookup returns ErrNotFound for a token that is unknown, used, revoked or expired.
	Lookup(ctx context.Context, tokenHash string) (InviteView, error)
	// AcceptWithNewAccount marks the invite used, creates the account and adds
	// it to the project in one transaction. Errors: ErrNotFound (not pending),
	// ErrInviteEmailMismatch, ErrEmailTaken. A failure leaves the invite pending.
	AcceptWithNewAccount(ctx context.Context, tokenHash string, account InviteeAccount) (AcceptedInvite, error)
	// AcceptAsUser does the same for an existing account.
	AcceptAsUser(ctx context.Context, tokenHash, userID string) (AcceptedInvite, error)
}

// NewPasswordReset is the data to store for a reset link. TokenHash is the
// SHA-256 of the token; the token itself is never stored.
type NewPasswordReset struct {
	TokenHash string
	UserID    string
	CreatedBy string
	ExpiresAt time.Time
}

// PasswordResetStore persists password reset links.
type PasswordResetStore interface {
	// Create stores a link and retires every earlier unused link for the same
	// account, in one transaction. It locks the account first and returns
	// ErrNotFound when the account is deactivated or has no local password, so
	// a link is never stored after the event that should have retired it.
	Create(ctx context.Context, in NewPasswordReset) error
	// Redeem marks the link used, ends every session of its account and sets the
	// new password hash, in one transaction. It returns the account id. A link
	// that is unknown, used, retired or expired, or whose account is deactivated
	// or has no local password, returns ErrNotFound and changes nothing.
	Redeem(ctx context.Context, tokenHash, passwordHash string) (string, error)
}

// InstanceSecretStore keeps values that belong to one installation, such as the
// key finding identities for secrets are hashed with.
type InstanceSecretStore interface {
	// Ensure stores value under name when the name is new and returns whatever
	// is stored. Callers racing on first use all receive the same value.
	Ensure(ctx context.Context, name string, value []byte) ([]byte, error)
}

// NeedsYouWaiver is a waiver request or waiver on the "Needs you" page, with the project it
// belongs to.
type NeedsYouWaiver struct {
	ID          string
	ProjectID   string
	ProjectSlug string
	ProjectName string
	Name        string
	Reason      string
	// RequestedBy is empty for a waiver nobody requested, such as one created directly.
	RequestedBy  string
	Status       string
	DecisionNote string
	// DecisionReason is "expired" when a request lapsed unanswered, empty for a reviewer's decision.
	DecisionReason string
	// Enabled and ExpiresAt say whether an approved request still lets findings through. Only
	// ListDecidedWaiverRequests sets them. A nil ExpiresAt means the waiver does not end.
	Enabled   bool
	ExpiresAt *time.Time
	// At is when the request was made, decided or will end, by the query that returned it.
	At time.Time
}

// NeedsYouFinding is an open finding assigned to the caller, with its project.
type NeedsYouFinding struct {
	ID          string
	ProjectID   string
	ProjectSlug string
	ProjectName string
	Title       string
	Severity    string
	LastSeenAt  time.Time
}

// NeedsYouWaivers is up to a limit of waivers and how many matched in all.
type NeedsYouWaivers struct {
	Items []NeedsYouWaiver
	// Total counts every match, so it can exceed len(Items).
	Total int
	// Fresh counts the matches decided since the given time. Only ListDecidedWaiverRequests sets it.
	Fresh int
}

// NeedsYouFindings is up to a limit of findings and how many matched in all.
type NeedsYouFindings struct {
	Items []NeedsYouFinding
	// Total counts every match, so it can exceed len(Items).
	Total int
}

// NeedsYouStore reads what is waiting on one person across projects. Each list takes the project
// ids the caller can reach, so a project they cannot see never contributes a row.
type NeedsYouStore interface {
	// ListManagedProjectIDs returns the projects where the user holds manager rights or above,
	// directly or through a team.
	ListManagedProjectIDs(ctx context.Context, userID string) ([]string, error)
	// ListProjectsWithOwnPendingRequests returns the projects among projectIDs where the user has
	// a pending request of their own.
	ListProjectsWithOwnPendingRequests(ctx context.Context, userID string, projectIDs []string) ([]string, error)
	// ListPendingWaiverRequests returns pending requests, oldest first, without the caller's own
	// requests in the projects of hideOwnIn.
	ListPendingWaiverRequests(ctx context.Context, callerID string, projectIDs, hideOwnIn []string, limit int32) (NeedsYouWaivers, error)
	// ListDecidedWaiverRequests returns the user's requests approved or rejected since a time,
	// newest first, and counts those decided since freshSince. A request the user decided
	// themselves is left out.
	ListDecidedWaiverRequests(ctx context.Context, userID string, projectIDs []string, since, freshSince time.Time, limit int32) (NeedsYouWaivers, error)
	// ListWaiversEnding returns approved waivers that end after one time and by another, soonest first.
	ListWaiversEnding(ctx context.Context, projectIDs []string, after, until time.Time, limit int32) (NeedsYouWaivers, error)
	// ListOpenFindingsAssignedTo returns the user's open findings, most severe first.
	ListOpenFindingsAssignedTo(ctx context.Context, userID string, projectIDs []string, limit int32) (NeedsYouFindings, error)
}
