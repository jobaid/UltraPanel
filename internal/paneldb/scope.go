package paneldb

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Scope limits a query to the accounts a caller may see. The zero value matches
// nothing, so forgetting to set a scope fails closed: admin code passes AllAccounts,
// customer code passes OnlyAccount(their account).
type Scope struct {
	all      bool
	account  string
	reseller string
}

// AllAccounts is the administrator's view.
var AllAccounts = Scope{all: true}

// OnlyAccount limits a query to one account.
func OnlyAccount(accountID string) Scope { return Scope{account: accountID} }

// OnlyReseller limits a query to the accounts a reseller manages.
func OnlyReseller(resellerID string) Scope { return Scope{reseller: resellerID} }

// Narrow limits the scope further to one account: the account, if this scope may see it.
func (sc Scope) Narrow(accountID string) Scope {
	return Scope{account: accountID, reseller: sc.reseller}
}

// Reseller is the reseller this scope is limited to ("" if none).
func (sc Scope) Reseller() string { return sc.reseller }

// where is the predicate for an account id column, with parameters $first, $first+1 and
// $first+2; callers append sc.args() to their arguments. An account limit and a reseller
// limit both apply; with neither (and not all) nothing matches.
func (sc Scope) where(col string, first int) string {
	return fmt.Sprintf(`($%[1]d::boolean OR (($%[2]d <> '' OR $%[3]d <> '')
		AND ($%[2]d = '' OR %[4]s = NULLIF($%[2]d, '')::uuid)
		AND ($%[3]d = '' OR %[4]s IN (SELECT ra.id FROM accounts ra WHERE ra.reseller_id = NULLIF($%[3]d, '')::uuid))))`,
		first, first+1, first+2, col)
}

func (sc Scope) args() []any { return []any{sc.all, sc.account, sc.reseller} }

// CustomerAccount is what a signed-in customer sees about their own account.
type CustomerAccount struct {
	ID, Username, Email, Status, SuspendedReason, Plan, Node string
	// SuspendedBy: "provider" or "reseller" while suspended.
	SuspendedBy string
	// Reseller: the username of the reseller who manages the account ("" if none).
	Reseller                                   string
	PlanID, PrincipalID                        string
	CreatedAt                                  time.Time
	UID                                        int
	NodeRoles, Features, PHPVersions           []string
	DiskMB, Inodes                             int64
	CPUMillicores, MemoryMB                    int
	MaxDomains, MaxDatabases, MaxDBConnections int
	MaxBackupDestinations, BackupRetentionDays int
	Sites, Databases, DatabaseUsers            int
	Desired, Observed                          int64
}

// Has reports whether the account's plan includes a feature (from its feature set).
func (a *CustomerAccount) Has(feature string) bool { return slices.Contains(a.Features, feature) }

// HasDBRole reports whether the account's node runs customer databases.
func (a *CustomerAccount) HasDBRole() bool { return slices.Contains(a.NodeRoles, "db") }

// Writable reports whether the customer may change things. A suspended, moving or
// terminating account is read-only.
func (a *CustomerAccount) Writable() bool { return a.Status == "active" || a.Status == "provisioning" }

// AccountOfPrincipal returns the (not deleted) account a customer principal owns.
func (db *DB) AccountOfPrincipal(ctx context.Context, principalID string) (CustomerAccount, error) {
	return db.account(ctx, "a.principal_id = $1", principalID)
}

// AccountByID returns a (not deleted) account the scope may see.
func (db *DB) AccountByID(ctx context.Context, sc Scope, id string) (CustomerAccount, error) {
	if !reUUID.MatchString(id) {
		return CustomerAccount{}, ErrNotFound
	}
	return db.account(ctx, "a.id = $1 AND "+sc.where("a.id", 2), append([]any{id}, sc.args()...)...)
}

func (db *DB) account(ctx context.Context, where string, args ...any) (CustomerAccount, error) {
	var a CustomerAccount
	err := db.Pool.QueryRow(ctx, `
		SELECT a.id::text, p.username, p.email, a.status, coalesce(a.suspended_reason, ''), pl.name, n.hostname,
		       coalesce(a.suspended_by, ''), coalesce((SELECT r.username FROM principals r WHERE r.id = a.reseller_id), ''),
		       pl.id::text, p.id::text, a.created_at,
		       a.unix_uid, n.roles, fs.features, pl.php_versions,
		       pl.disk_mb, pl.inodes, pl.cpu_millicores, pl.memory_mb,
		       pl.max_domains, pl.max_databases, pl.max_db_connections, pl.max_backup_destinations, pl.backup_retention_days,
		       (SELECT count(*) FROM domains d WHERE d.account_id = a.id AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL),
		       (SELECT count(*) FROM databases d WHERE d.account_id = a.id AND d.deleted_at IS NULL),
		       (SELECT count(*) FROM database_users u WHERE u.account_id = a.id AND u.deleted_at IS NULL),
		       a.desired_generation, a.observed_generation
		  FROM accounts a
		  JOIN principals p ON p.id = a.principal_id
		  JOIN plans pl ON pl.id = a.plan_id
		  JOIN feature_sets fs ON fs.id = pl.feature_set_id
		  JOIN nodes n ON n.id = a.node_id
		 WHERE `+where+` AND a.deleted_at IS NULL`, args...).
		Scan(&a.ID, &a.Username, &a.Email, &a.Status, &a.SuspendedReason, &a.Plan, &a.Node, &a.SuspendedBy, &a.Reseller,
			&a.PlanID, &a.PrincipalID, &a.CreatedAt,
			&a.UID, &a.NodeRoles, &a.Features, &a.PHPVersions,
			&a.DiskMB, &a.Inodes, &a.CPUMillicores, &a.MemoryMB,
			&a.MaxDomains, &a.MaxDatabases, &a.MaxDBConnections, &a.MaxBackupDestinations, &a.BackupRetentionDays,
			&a.Sites, &a.Databases, &a.DatabaseUsers, &a.Desired, &a.Observed)
	if err == pgx.ErrNoRows {
		return a, ErrNotFound
	}
	return a, err
}
