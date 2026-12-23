package paneldb

// Account lifecycle: suspend, unsuspend, change plan, reset the owner's password,
// terminate. Each runs in one transaction that locks the account row, changes it and
// queues the resulting desired state for the account's node (tenant, sites, database
// users) through the outbox.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jobaid/UltraPanel/internal/mailcfg"
)

var (
	// ErrState: the action isn't possible in the resource's current state
	// (suspending a suspended account, for example).
	ErrState = errors.New("paneldb: not allowed in the current state")
	// ErrNoSuchPlan: the plan to move to doesn't exist.
	ErrNoSuchPlan = errors.New("paneldb: no such plan")
)

// PHPInUseError: a plan change would remove PHP versions that sites still use.
// errors.Is(err, ErrNotInPlan) is true for it.
type PHPInUseError struct{ Versions []string }

func (e *PHPInUseError) Error() string {
	return "paneldb: sites use PHP " + strings.Join(e.Versions, ", ") + ", which the plan doesn't include"
}
func (e *PHPInUseError) Is(target error) bool { return target == ErrNotInPlan }

// lockAccount locks a live (not deleted) account the scope may change (a reseller can't
// change one the provider suspended).
func lockAccount(ctx context.Context, tx pgx.Tx, sc Scope, id string) (status, principalID string, err error) {
	if !reUUID.MatchString(id) {
		return "", "", ErrNotFound
	}
	err = tx.QueryRow(ctx, `
		SELECT status, principal_id::text FROM accounts
		 WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("id", 2)+`
		   FOR UPDATE`, id, sc.all, sc.account, sc.reseller).Scan(&status, &principalID)
	if err == pgx.ErrNoRows {
		return "", "", ErrNotFound
	}
	if err == nil {
		err = notFrozen(ctx, tx, sc, "$1", id)
	}
	return status, principalID, err
}

// tenantPayload is the account's tenant spec as it should be now (plan limits, status).
func tenantPayload(ctx context.Context, tx pgx.Tx, accountID string) (TenantPayload, string, error) {
	var p TenantPayload
	var nodeID, status string
	var diskMB, inodes int64
	var cpu, memMB, tasks, port, dbConns int
	err := tx.QueryRow(ctx, `
		SELECT a.unix_uid, a.node_id::text, a.status, pl.disk_mb, pl.inodes, pl.cpu_millicores, pl.memory_mb,
		       pl.tasks_max, pl.port_speed_mbps, pl.max_db_connections, pl.php_versions,
		       a.web_server, a.varnish_enabled, a.varnish_preset, a.varnish_ttl_seconds, a.varnish_bypass_paths, a.varnish_bypass_cookies,
		       a.redis_enabled, least(a.redis_memory_mb, pl.redis_max_mb), pl.php_max_children, pl.max_upload_mb
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.id = $1`, accountID).
		Scan(&p.UnixUID, &nodeID, &status, &diskMB, &inodes, &cpu, &memMB, &tasks, &port, &dbConns, &p.PHPVersions,
			&p.WebServer, &p.Varnish.Enabled, &p.Varnish.Preset, &p.Varnish.TTL, &p.Varnish.BypassPaths, &p.Varnish.BypassCookies,
			&p.Redis.Enabled, &p.Redis.MemoryMB, &p.PHP.MaxChildren, &p.PHP.UploadMB)
	if err == pgx.ErrNoRows {
		return p, "", ErrNotFound
	}
	if err != nil {
		return p, "", err
	}
	p.Username = fmt.Sprintf("t%d", p.UnixUID)
	p.Suspended = status == "suspended" || status == "moving" // a move freezes the old node
	p.Limits = map[string]any{
		"cpu_millicores": cpu, "memory_bytes": int64(memMB) << 20, "tasks_max": tasks,
		"disk_bytes": diskMB << 20, "inodes": inodes, "port_speed_mbps": port, "max_db_connections": dbConns,
	}
	p.PHPVersions = nonNil(p.PHPVersions)
	err = tx.QueryRow(ctx, `
		SELECT coalesce((SELECT n.hostname FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
		                  WHERE m.account_id = a.id AND m.deleted_at IS NULL ORDER BY m.created_at, m.id LIMIT 1), '')
		  FROM accounts a WHERE a.id = $1 AND a.mail_relay_hash IS NOT NULL`, accountID).Scan(&p.MailRelayHost)
	if err != nil && err != pgx.ErrNoRows {
		return p, "", err
	}
	if p.MailRelayHost != "" {
		p.MailRelayUser = mailcfg.RelayUser(p.UnixUID)
	}
	return p, nodeID, nil
}

func pushTenant(ctx context.Context, tx pgx.Tx, accountID string) error {
	p, nodeID, err := tenantPayload(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if _, err = Bump(ctx, tx, Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: p}); err != nil {
		return err
	}
	// Mail follows the same suspension and plan.
	return pushMailDomains(ctx, tx, accountID)
}

// pushSites queues every live site of the account again: with the account's current
// suspension state, or as deletions (remove).
func pushSites(ctx context.Context, tx pgx.Tx, accountID string, remove bool) error {
	return pushSite(ctx, tx, accountID, "", remove)
}

// pushSite is pushSites for one of the account's sites ("" = all).
func pushSite(ctx context.Context, tx pgx.Tx, accountID, siteID string, remove bool) error {
	type site struct {
		id, nodeID string
		p          DomainPayload
	}
	rows, err := tx.Query(ctx, `
		SELECT d.id::text, a.node_id::text, d.name, d.docroot, coalesce(d.php_version, ''), d.hsts,
		       d.varnish_enabled, coalesce(d.redirect_to, ''), a.unix_uid, a.status IN ('suspended', 'moving'),
		       d.waf_mode, d.waf_exceptions, d.nginx_rules,
		       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
		                  WHERE x.parent_domain_id = d.id AND x.deleted_at IS NULL), '{}')
		  FROM domains d JOIN accounts a ON a.id = d.account_id
		 WHERE d.account_id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL
		   AND ($2 = '' OR d.id::text = $2)
		 ORDER BY d.created_at, d.id`, accountID, siteID)
	if err != nil {
		return err
	}
	sites, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (site, error) {
		var s site
		err := r.Scan(&s.id, &s.nodeID, &s.p.Name, &s.p.Docroot, &s.p.PHPVersion, &s.p.HSTS,
			&s.p.Varnish, &s.p.RedirectTo, &s.p.UnixUID, &s.p.Suspended, &s.p.WAF, &s.p.WAFExceptions, &s.p.NginxRules, &s.p.Aliases)
		return s, err
	})
	if err != nil {
		return err
	}
	for _, s := range sites {
		s.p.TenantResourceID, s.p.TLS = accountID, "TLS_MODE_ACME_HTTP01"
		c := Change{Kind: KindDomain, ID: s.id, NodeID: s.nodeID}
		if remove {
			s.p.Deleted = true
			c.Payload = s.p
			if _, err := tx.Exec(ctx, `UPDATE domains SET deleted_at = now() WHERE parent_domain_id = $1 AND deleted_at IS NULL`, s.id); err != nil {
				return err
			}
			if _, err := MarkDeleted(ctx, tx, c); err != nil {
				return err
			}
			continue
		}
		c.Payload = s.p
		if _, err := Bump(ctx, tx, c); err != nil {
			return err
		}
	}
	return nil
}

// pushDatabaseUsers queues the account's live database users again (after a change of
// the plan's per-user connection limit).
func pushDatabaseUsers(ctx context.Context, tx pgx.Tx, accountID string) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM database_users WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, accountID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := bumpUser(ctx, tx, id, "", nil); err != nil {
			return err
		}
	}
	return nil
}

// SuspendAccount stops an active account: its sites serve the suspended page, the
// Linux user can't log in (SFTP, cron), and its owner can't change anything in the panel.
// It records who suspended it: the account's reseller (a reseller scope) or the provider.
func (db *DB) SuspendAccount(ctx context.Context, sc Scope, id, reason string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if status != "active" && status != "provisioning" {
			return ErrState
		}
		by := "provider"
		if sc.reseller != "" {
			by = "reseller"
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET status = 'suspended', suspended_reason = NULLIF($2, ''), suspended_by = $3
			WHERE id = $1`, id, reason, by); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, id); err != nil {
			return err
		}
		return pushSites(ctx, tx, id, false)
	})
}

// UnsuspendAccount lifts a suspension. An account its node has never converged goes back
// to 'provisioning' (and becomes active when the node reports it ready). A reseller can
// lift only a suspension a reseller made (ErrProviderSuspended).
func (db *DB) UnsuspendAccount(ctx context.Context, sc Scope, id string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if status != "suspended" {
			return ErrState
		}
		if _, err := tx.Exec(ctx, `
			UPDATE accounts SET suspended_reason = NULL, suspended_by = NULL,
			       status = CASE WHEN observed_generation > 0 THEN 'active' ELSE 'provisioning' END
			 WHERE id = $1`, id); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, id); err != nil {
			return err
		}
		return pushSites(ctx, tx, id, false)
	})
}

// phpInUse lists the PHP versions that live sites of the selected accounts use and
// that aren't in allowed. accountsWhere selects accounts by $1.
func phpInUse(ctx context.Context, tx pgx.Tx, accountsWhere string, arg any, allowed []string) error {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT d.php_version FROM domains d
		 WHERE d.account_id IN (SELECT id FROM accounts WHERE `+accountsWhere+` AND deleted_at IS NULL)
		   AND d.deleted_at IS NULL AND d.php_version IS NOT NULL AND NOT (d.php_version = ANY($2))
		 ORDER BY 1`, arg, nonNil(allowed))
	if err != nil {
		return err
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(used) > 0 {
		return &PHPInUseError{Versions: used}
	}
	return nil
}

// ChangeAccountPlan moves an account to another plan and sends the new limits to its
// node. Existing sites and databases stay even above the new plan's counts (only new
// ones are refused), but a plan that lacks a PHP version a site uses is refused. Through
// a reseller scope the plan must be in the reseller's package and its disk must fit.
func (db *DB) ChangeAccountPlan(ctx context.Context, sc Scope, id, planID string) (oldPlan, newPlan string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, id); err != nil {
			return err
		}
		if !reUUID.MatchString(planID) {
			return ErrNoSuchPlan
		}
		var php []string
		var oldConns, newConns int
		var oldID string
		err := tx.QueryRow(ctx, `
			SELECT np.name, np.php_versions, np.max_db_connections, op.name, op.max_db_connections, op.id::text
			  FROM plans np, accounts a JOIN plans op ON op.id = a.plan_id
			 WHERE np.id = $1 AND a.id = $2`, planID, id).Scan(&newPlan, &php, &newConns, &oldPlan, &oldConns, &oldID)
		if err == pgx.ErrNoRows {
			return ErrNoSuchPlan
		}
		if err != nil {
			return err
		}
		if oldID == planID {
			return nil
		}
		if sc.reseller != "" {
			if err := resellerRoom(ctx, tx, sc.reseller, planID, id); err != nil {
				return err
			}
		}
		if err := phpInUse(ctx, tx, "id = $1", id, php); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET plan_id = $2 WHERE id = $1`, id, planID); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, id); err != nil {
			return err
		}
		if oldConns != newConns {
			return pushDatabaseUsers(ctx, tx, id)
		}
		return nil
	})
	return oldPlan, newPlan, err
}

// ResetAccountPassword sets a new password for the account's owner and signs them out
// everywhere. It also turns password sign-in back on if they had turned it off.
func (db *DB) ResetAccountPassword(ctx context.Context, sc Scope, id, hash string) (username string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		_, principalID, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			UPDATE principals SET password_hash = $2, password_changed_at = now()
			 WHERE id = $1 RETURNING username`, principalID, hash).Scan(&username); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
		return err
	})
	return username, err
}

// TerminateAccount removes an account: its sites, DNS zones, databases and database users are
// deleted on the node (database data is dropped; files in the home folder are kept for
// backups and retention), the Linux user is locked, and the owner is signed out and can't
// sign in again. The username stays taken.
func (db *DB) TerminateAccount(ctx context.Context, sc Scope, id string) (username string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		_, principalID, err := lockAccount(ctx, tx, sc, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET status = 'terminating' WHERE id = $1`, id); err != nil {
			return err
		}
		if err := pushSites(ctx, tx, id, true); err != nil {
			return err
		}
		if err := removeMailDomains(ctx, tx, id, ""); err != nil {
			return err
		}
		if err := removeZones(ctx, tx, id, ""); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT id::text FROM database_users WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, id)
		if err != nil {
			return err
		}
		users, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, u := range users {
			p, nodeID, err := userPayload(ctx, tx, u)
			if err != nil {
				return err
			}
			p.Deleted, p.Grants = true, []GrantPayload{}
			if _, err := MarkDeleted(ctx, tx, Change{Kind: KindDatabaseUser, ID: u, NodeID: nodeID, Payload: p}); err != nil {
				return err
			}
		}

		type dbRow struct {
			id, nodeID string
			p          DatabasePayload
		}
		rows, err = tx.Query(ctx, `
			SELECT d.id::text, a.node_id::text, d.name, d.charset, d.collation_name, a.unix_uid
			  FROM databases d JOIN accounts a ON a.id = d.account_id
			 WHERE d.account_id = $1 AND d.deleted_at IS NULL ORDER BY d.id`, id)
		if err != nil {
			return err
		}
		dbs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (dbRow, error) {
			var d dbRow
			return d, r.Scan(&d.id, &d.nodeID, &d.p.Name, &d.p.Charset, &d.p.Collation, &d.p.UnixUID)
		})
		if err != nil {
			return err
		}
		for _, d := range dbs {
			d.p.Deleted = true
			if _, err := MarkDeleted(ctx, tx, Change{Kind: KindDatabase, ID: d.id, NodeID: d.nodeID, Payload: d.p}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM database_grants WHERE database_id IN (SELECT id FROM databases WHERE account_id = $1)`, id); err != nil {
			return err
		}

		p, nodeID, err := tenantPayload(ctx, tx, id)
		if err != nil {
			return err
		}
		p.Deleted = true
		if _, err := MarkDeleted(ctx, tx, Change{Kind: KindTenant, ID: id, NodeID: nodeID, Payload: p}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE principals SET status = 'disabled' WHERE id = $1 RETURNING username`, principalID).Scan(&username); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
		return err
	})
	return username, err
}

// ───────────────────────────── plans and feature sets

// Features are the feature-set entries the panel knows, in display order.
var Features = []string{"domains", "ssl", "dns", "mail", "php", "databases", "filemanager", "sftp", "cron",
	"backups", "account", "sessions", "passkeys", "api", "varnish", "waf", "redis"}

// CleanFeatures returns the known features among in, in canonical order, and whether
// in had nothing else.
func CleanFeatures(in []string) ([]string, bool) {
	out := []string{}
	for _, f := range Features {
		if slices.Contains(in, f) {
			out = append(out, f)
		}
	}
	for _, f := range in {
		if !slices.Contains(Features, f) {
			return out, false
		}
	}
	return out, true
}

func (db *DB) FeatureSetByID(ctx context.Context, id string) (FeatureSet, error) {
	var f FeatureSet
	if !reUUID.MatchString(id) {
		return f, ErrNotFound
	}
	err := db.Pool.QueryRow(ctx, `
		SELECT f.id::text, f.name, f.features, (SELECT count(*) FROM plans p WHERE p.feature_set_id = f.id)
		  FROM feature_sets f WHERE f.id = $1`, id).Scan(&f.ID, &f.Name, &f.Features, &f.Plans)
	if err == pgx.ErrNoRows {
		return f, ErrNotFound
	}
	return f, err
}

func (db *DB) CreateFeatureSet(ctx context.Context, name string, features []string) (string, error) {
	var id string
	err := db.Pool.QueryRow(ctx, `INSERT INTO feature_sets (name, features) VALUES ($1, $2) RETURNING id::text`,
		name, nonNil(features)).Scan(&id)
	return id, mapConflict(err)
}

// UpdateFeatureSet renames a feature set and replaces its features. Customers on plans
// that use it see the change on their next page load.
func (db *DB) UpdateFeatureSet(ctx context.Context, id, name string, features []string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE feature_sets SET name = $2, features = $3 WHERE id = $1`, id, name, nonNil(features))
	if err != nil {
		return mapConflict(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (db *DB) PlanByID(ctx context.Context, id string) (Plan, error) {
	if !reUUID.MatchString(id) {
		return Plan{}, ErrNotFound
	}
	plans, err := db.listPlans(ctx, "p.id = $1", id)
	if err != nil {
		return Plan{}, err
	}
	if len(plans) == 0 {
		return Plan{}, ErrNotFound
	}
	return plans[0], nil
}

// UpdatePlan changes a plan and sends the new limits to the node of every account on it.
// Removing a PHP version that sites on the plan still use is refused.
func (db *DB) UpdatePlan(ctx context.Context, id string, in PlanInput) (accounts int, err error) {
	if !reUUID.MatchString(id) {
		return 0, ErrNotFound
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var oldConns int
		if err := tx.QueryRow(ctx, `SELECT max_db_connections FROM plans WHERE id = $1 FOR UPDATE`, id).Scan(&oldConns); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if in.PHPVersions != nil {
			if err := phpInUse(ctx, tx, "plan_id = $1", id, in.PHPVersions); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE plans SET name = $2, description = $3, feature_set_id = $4, disk_mb = $5, inodes = $6,
			       cpu_millicores = $7, memory_mb = $8, max_domains = $9, max_databases = $10, max_mailboxes = $11,
			       php_versions = coalesce($12::text[], php_versions), max_db_connections = $13, mailbox_quota_mb = $14,
			       max_hourly_email = $15, max_backup_destinations = $16, backup_retention_days = coalesce(NULLIF($17, 0), 14),
			       php_max_children = coalesce(NULLIF($18, 0), 10), max_upload_mb = coalesce(NULLIF($19, 0), 64),
			       redis_max_mb = coalesce(NULLIF($20, 0), 128)
			 WHERE id = $1`,
			id, in.Name, in.Description, in.FeatureSetID, in.DiskMB, in.Inodes, in.CPUMillicores, in.MemoryMB,
			in.MaxDomains, in.MaxDatabases, in.MaxMailboxes, in.PHPVersions, in.MaxDBConnections, in.MailboxQuotaMB, in.MaxHourlyEmail,
			in.MaxBackupDestinations, in.BackupRetentionDays, in.PHPMaxChildren, in.MaxUploadMB, in.RedisMaxMB); err != nil {
			return mapConflict(err)
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM accounts WHERE plan_id = $1 AND deleted_at IS NULL ORDER BY id FOR UPDATE`, id)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, a := range ids {
			if err := pushTenant(ctx, tx, a); err != nil {
				return err
			}
			if oldConns != in.MaxDBConnections {
				if err := pushDatabaseUsers(ctx, tx, a); err != nil {
					return err
				}
			}
		}
		accounts = len(ids)
		return nil
	})
	return accounts, err
}

// ───────────────────────────── audit log

// AuditFilter selects audit log rows. Empty fields match everything.
type AuditFilter struct {
	Actor    string // username (case-insensitive)
	Action   string // prefix, e.g. "account." or "login.failed"
	TargetID string // UUID of the target
	Before   int64  // only rows with a smaller id (paging)
	Limit    int
}

// AuditEvent is one audit log row in full.
type AuditEvent struct {
	ID                                    int64
	At                                    time.Time
	Actor, Impersonator, Via, IP          string
	Action, TargetKind, TargetID, Details string
}

func (db *DB) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	if f.TargetID != "" && !reUUID.MatchString(f.TargetID) {
		return nil, nil
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT l.id, l.at, coalesce(p.username, 'system'), coalesce(i.username, ''), l.via, coalesce(host(l.ip), ''),
		       l.action, coalesce(l.target_kind, ''), coalesce(l.target_id::text, ''), l.details::text
		  FROM audit_log l
		  LEFT JOIN principals p ON p.id = l.actor_id
		  LEFT JOIN principals i ON i.id = l.impersonator_id
		 WHERE ($1 = '' OR lower(p.username) = lower($1))
		   AND ($2 = '' OR starts_with(l.action, $2))
		   AND ($3 = '' OR l.target_id = NULLIF($3, '')::uuid)
		   AND ($4::bigint = 0 OR l.id < $4)
		 ORDER BY l.id DESC LIMIT $5`, f.Actor, f.Action, f.TargetID, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditEvent, error) {
		var e AuditEvent
		return e, r.Scan(&e.ID, &e.At, &e.Actor, &e.Impersonator, &e.Via, &e.IP,
			&e.Action, &e.TargetKind, &e.TargetID, &e.Details)
	})
}
