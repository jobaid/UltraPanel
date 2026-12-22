package paneldb

// Resellers (Phase 3, slice 4). A reseller is a principal of kind 'reseller' with a
// package: how many accounts they may have, which plans they may sell, and how much
// disk (the sum of their accounts' plan disk) they may hand out. They manage only the
// accounts whose reseller_id is theirs (OnlyReseller). Limits are checked in the
// transaction that creates an account or changes its plan, with the reseller's row
// locked, so two requests at once can't both take the last place.

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrPlanNotAllowed: the reseller's package doesn't include the plan.
	ErrPlanNotAllowed = errors.New("paneldb: plan not in the reseller's package")
	// ErrResellerAccounts: the reseller already has as many accounts as the package allows.
	ErrResellerAccounts = errors.New("paneldb: reseller account limit reached")
	// ErrResellerDisk: the plan's disk doesn't fit in what the package has left to hand out.
	ErrResellerDisk = errors.New("paneldb: reseller disk allowance used up")
	// ErrResellerOff: the reseller is turned off, so they can't add accounts.
	ErrResellerOff = errors.New("paneldb: reseller is turned off")
	// ErrProviderSuspended: a reseller tried to change an account the provider suspended.
	ErrProviderSuspended = errors.New("paneldb: suspended by the provider")
	// ErrMoving: the account is moving to another node; nobody can change it meanwhile.
	ErrMoving = errors.New("paneldb: the account is moving to another node")
)

// ───────────────────────────── packages

type ResellerPackage struct {
	ID, Name, Description string
	MaxAccounts           int   // 0 = no limit
	MaxDiskMB             int64 // 0 = no limit
	PlanIDs               []string
	Plans                 []string // names of PlanIDs, by name
	Resellers             int64
	CreatedAt             time.Time
}

type ResellerPackageInput struct {
	Name, Description string
	MaxAccounts       int
	MaxDiskMB         int64
	PlanIDs           []string
}

const packageCols = `rp.id::text, rp.name, rp.description, rp.max_accounts, rp.max_disk_mb, rp.allowed_plan_ids::text[],
	coalesce((SELECT array_agg(pl.name ORDER BY pl.name) FROM plans pl WHERE pl.id = ANY(rp.allowed_plan_ids)), '{}'),
	(SELECT count(*) FROM principals p WHERE p.reseller_package_id = rp.id), rp.created_at`

func scanPackage(row pgx.Row) (ResellerPackage, error) {
	var p ResellerPackage
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.MaxAccounts, &p.MaxDiskMB, &p.PlanIDs, &p.Plans, &p.Resellers, &p.CreatedAt)
	if err == pgx.ErrNoRows {
		return p, ErrNotFound
	}
	return p, err
}

func (db *DB) ListResellerPackages(ctx context.Context) ([]ResellerPackage, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+packageCols+` FROM reseller_packages rp ORDER BY rp.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ResellerPackage, error) { return scanPackage(r) })
}

func (db *DB) ResellerPackageByID(ctx context.Context, id string) (ResellerPackage, error) {
	if !reUUID.MatchString(id) {
		return ResellerPackage{}, ErrNotFound
	}
	return scanPackage(db.Pool.QueryRow(ctx, `SELECT `+packageCols+` FROM reseller_packages rp WHERE rp.id = $1`, id))
}

// checkPlans makes sure every plan id exists (ErrNoSuchPlan otherwise).
func checkPlans(ctx context.Context, q queryRower, ids []string) error {
	for _, id := range ids {
		if !reUUID.MatchString(id) {
			return ErrNoSuchPlan
		}
	}
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM plans WHERE id = ANY($1::uuid[])`, ids).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return ErrNoSuchPlan
	}
	return nil
}

func (db *DB) CreateResellerPackage(ctx context.Context, in ResellerPackageInput) (string, error) {
	in.PlanIDs = nonNil(in.PlanIDs)
	if err := checkPlans(ctx, db.Pool, in.PlanIDs); err != nil {
		return "", err
	}
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO reseller_packages (name, description, max_accounts, max_disk_mb, allowed_plan_ids)
		VALUES ($1, $2, $3, $4, $5::uuid[]) RETURNING id::text`,
		in.Name, in.Description, in.MaxAccounts, in.MaxDiskMB, in.PlanIDs).Scan(&id)
	return id, mapConflict(err)
}

// UpdateResellerPackage changes a package. Resellers already above the new limits keep
// their accounts; they just can't add more (or move accounts to plans no longer in it).
func (db *DB) UpdateResellerPackage(ctx context.Context, id string, in ResellerPackageInput) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	in.PlanIDs = nonNil(in.PlanIDs)
	if err := checkPlans(ctx, db.Pool, in.PlanIDs); err != nil {
		return err
	}
	tag, err := db.Pool.Exec(ctx, `
		UPDATE reseller_packages SET name = $2, description = $3, max_accounts = $4, max_disk_mb = $5,
		       allowed_plan_ids = $6::uuid[]
		 WHERE id = $1`, id, in.Name, in.Description, in.MaxAccounts, in.MaxDiskMB, in.PlanIDs)
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ───────────────────────────── resellers

type Reseller struct {
	ID, Username, Email, Status string
	PackageID, Package          string
	MaxAccounts                 int
	MaxDiskMB                   int64
	PlanIDs                     []string
	Accounts                    int   // live accounts
	DiskMB                      int64 // the sum of their live accounts' plan disk
	CreatedAt                   time.Time
}

// AllowsPlan reports whether the reseller's package includes the plan.
func (r *Reseller) AllowsPlan(planID string) bool { return slices.Contains(r.PlanIDs, planID) }

// AccountsLeft is how many more accounts the package allows (-1 = no limit).
func (r *Reseller) AccountsLeft() int {
	if r.MaxAccounts == 0 {
		return -1
	}
	return max(r.MaxAccounts-r.Accounts, 0)
}

const resellerCols = `p.id::text, p.username, p.email, p.status, rp.id::text, rp.name, rp.max_accounts, rp.max_disk_mb,
	rp.allowed_plan_ids::text[],
	(SELECT count(*) FROM accounts a WHERE a.reseller_id = p.id AND a.deleted_at IS NULL),
	(SELECT coalesce(sum(pl.disk_mb), 0) FROM accounts a JOIN plans pl ON pl.id = a.plan_id
	  WHERE a.reseller_id = p.id AND a.deleted_at IS NULL),
	p.created_at`

const resellerFrom = ` FROM principals p JOIN reseller_packages rp ON rp.id = p.reseller_package_id WHERE p.kind = 'reseller'`

func scanReseller(row pgx.Row) (Reseller, error) {
	var r Reseller
	err := row.Scan(&r.ID, &r.Username, &r.Email, &r.Status, &r.PackageID, &r.Package, &r.MaxAccounts, &r.MaxDiskMB,
		&r.PlanIDs, &r.Accounts, &r.DiskMB, &r.CreatedAt)
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

func (db *DB) ListResellers(ctx context.Context) ([]Reseller, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+resellerCols+resellerFrom+` ORDER BY lower(p.username)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Reseller, error) { return scanReseller(r) })
}

// ResellerByID returns a reseller (any status).
func (db *DB) ResellerByID(ctx context.Context, id string) (Reseller, error) {
	if !reUUID.MatchString(id) {
		return Reseller{}, ErrNotFound
	}
	return scanReseller(db.Pool.QueryRow(ctx, `SELECT `+resellerCols+resellerFrom+` AND p.id = $1`, id))
}

// CreateReseller adds a reseller principal with a package.
func (db *DB) CreateReseller(ctx context.Context, username, email, passwordHash, packageID string) (string, error) {
	if !reUUID.MatchString(packageID) {
		return "", ErrNoRef
	}
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO principals (kind, username, email, password_hash, reseller_package_id)
		VALUES ('reseller', $1, $2, $3, $4) RETURNING id::text`, username, email, passwordHash, packageID).Scan(&id)
	return id, mapConflict(err)
}

// SetResellerPackage moves a reseller to another package.
func (db *DB) SetResellerPackage(ctx context.Context, id, packageID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	if !reUUID.MatchString(packageID) {
		return ErrNoRef
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE principals SET reseller_package_id = $2 WHERE id = $1 AND kind = 'reseller'`, id, packageID)
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetResellerEnabled turns a reseller's sign-in on or off. Turning it off ends their
// sessions (their API tokens stop working because the principal isn't active). Their
// customers' accounts are not touched.
func (db *DB) SetResellerEnabled(ctx context.Context, id string, enabled bool) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	status := "disabled"
	if enabled {
		status = "active"
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE principals SET status = $2 WHERE id = $1 AND kind = 'reseller'`, id, status)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if !enabled {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, id)
		}
		return err
	})
}

// ResetResellerPassword sets a new password for a reseller and signs them out everywhere.
func (db *DB) ResetResellerPassword(ctx context.Context, id, hash string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE principals SET password_hash = $2, password_changed_at = now()
			WHERE id = $1 AND kind = 'reseller'`, id, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, id)
		return err
	})
}

// notFrozen refuses any change to an account that is moving to another node (ErrMoving),
// and a reseller's change to an account the provider suspended: it stays as it is (its
// data may be evidence) until the provider lifts the suspension. account is the SQL of
// the account id in terms of $1, id. An account that doesn't exist passes, for the caller
// to report as not found. The share lock makes a
// suspension at the same moment wait, or this change see it.
func notFrozen(ctx context.Context, tx pgx.Tx, sc Scope, account, id string) error {
	var moving, frozen bool
	err := tx.QueryRow(ctx, `
		SELECT a.status = 'moving',
		       coalesce($2 <> '' AND a.reseller_id::text = $2 AND a.status = 'suspended'
		                AND coalesce(a.suspended_by, 'provider') = 'provider', false)
		  FROM accounts a WHERE a.id = `+account+` FOR SHARE`, id, sc.reseller).Scan(&moving, &frozen)
	switch {
	case err == pgx.ErrNoRows:
		return nil
	case err != nil:
		return err
	case moving:
		return ErrMoving
	case frozen:
		return ErrProviderSuspended
	}
	return nil
}

// resellerRoom checks, in tx, that the reseller may put an account on planID: the
// reseller is active, the plan is in their package, the account cap isn't reached (for a
// new account, exceptAccount == "") and the plan's disk fits in what is left to hand out
// (not counting exceptAccount's current plan). Moving exceptAccount to a plan with no more
// disk than it has now always fits, so a reseller over a lowered allowance can still
// downgrade. It locks the reseller's row until tx ends.
func resellerRoom(ctx context.Context, tx pgx.Tx, resellerID, planID, exceptAccount string) error {
	if !reUUID.MatchString(planID) {
		return ErrNoSuchPlan
	}
	var status string
	var maxAccounts int
	var maxDisk int64
	var plans []string
	err := tx.QueryRow(ctx, `
		SELECT p.status, rp.max_accounts, rp.max_disk_mb, rp.allowed_plan_ids::text[]
		  FROM principals p JOIN reseller_packages rp ON rp.id = p.reseller_package_id
		 WHERE p.id = $1 AND p.kind = 'reseller'
		   FOR UPDATE OF p`, resellerID).Scan(&status, &maxAccounts, &maxDisk, &plans)
	if err == pgx.ErrNoRows {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrResellerOff
	}
	if !slices.Contains(plans, planID) {
		return ErrPlanNotAllowed
	}
	var accounts int
	var usedDisk, planDisk, curDisk int64
	err = tx.QueryRow(ctx, `
		SELECT count(*), coalesce(sum(pl.disk_mb), 0),
		       coalesce((SELECT disk_mb FROM plans WHERE id = $2), -1),
		       coalesce((SELECT cp.disk_mb FROM accounts ca JOIN plans cp ON cp.id = ca.plan_id WHERE ca.id::text = $3), -1)
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.reseller_id = $1 AND a.deleted_at IS NULL AND a.id::text <> $3`,
		resellerID, planID, exceptAccount).Scan(&accounts, &usedDisk, &planDisk, &curDisk)
	if err != nil {
		return err
	}
	if planDisk < 0 {
		return ErrNoSuchPlan
	}
	if exceptAccount == "" && maxAccounts > 0 && accounts >= maxAccounts {
		return ErrResellerAccounts
	}
	// A plan without a disk limit (0) never fits a package that has one.
	shrinks := exceptAccount != "" && planDisk > 0 && (curDisk == 0 || planDisk <= curDisk)
	if maxDisk > 0 && !shrinks && (planDisk == 0 || usedDisk+planDisk > maxDisk) {
		return ErrResellerDisk
	}
	return nil
}
