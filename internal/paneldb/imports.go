package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jobaid/UltraPanel/internal/cpbackup"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

// ErrNotEmpty is returned when an import's account already has sites or databases.
var ErrNotEmpty = errors.New("paneldb: the account isn't empty")

// ImportItemError says which site or database stopped an import.
type ImportItemError struct {
	Site, Database string
	Err            error
}

func (e *ImportItemError) Error() string { return e.Site + e.Database + ": " + e.Err.Error() }
func (e *ImportItemError) Unwrap() error { return e.Err }

// mustBeEmpty returns ErrNotEmpty for an account with sites, databases or their users.
func mustBeEmpty(ctx context.Context, tx pgx.Tx, accountID string) error {
	var used bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM domains WHERE account_id = $1 AND deleted_at IS NULL)
		    OR EXISTS (SELECT FROM databases WHERE account_id = $1 AND deleted_at IS NULL)
		    OR EXISTS (SELECT FROM database_users WHERE account_id = $1 AND deleted_at IS NULL)`, accountID).Scan(&used)
	if err == nil && used {
		err = ErrNotEmpty
	}
	return err
}

// Import is one import of a backup into an account (ADR-031).
type Import struct {
	ID, File, State, Error string
	Summary                *cpbackup.Summary // nil until the node has read the backup
	Plan                   *ImportPlan       // nil until confirmed
	Created                time.Time
	Finished               *time.Time
}

// Open reports whether the import is still under way or waiting for the admin.
func (i Import) Open() bool { return i.State == "inspect" || i.State == "ready" || i.State == "load" }

// Label is the state in words.
func (i Import) Label() string {
	return map[string]string{"inspect": "Reading the backup", "ready": "Waiting for your review", "load": "Importing",
		"done": "Done", "failed": "Failed", "discarded": "Discarded"}[i.State]
}

// Retryable: it failed after its sites and databases were made.
func (i Import) Retryable() bool { return i.State == "failed" && i.Plan != nil }

// ImportPlan is what the node's import job needs. Databases maps names in the backup to
// names here.
type ImportPlan struct {
	Docroots  []string          `json:"docroots"`
	Databases map[string]string `json:"databases"`
	User      string            `json:"user,omitempty"`
}

// ImportSecretAAD is the context an import's database password is sealed for.
func ImportSecretAAD(id string) []byte { return []byte("import:" + id) }

// StartImport has the account's node read a backup (admins only). The account must be new:
// an import never overwrites a customer's work.
func (db *DB) StartImport(ctx context.Context, accountID, file, by string) (id string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, AllAccounts, accountID)
		if err != nil {
			return err
		}
		if status != "active" && status != "provisioning" {
			return ErrState
		}
		if err := mustBeEmpty(ctx, tx, accountID); err != nil {
			return err
		}
		var moving bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM account_moves
			WHERE account_id = $1 AND state NOT IN ('done','failed'))`, accountID).Scan(&moving); err != nil {
			return err
		}
		if moving {
			return ErrState
		}
		err = tx.QueryRow(ctx, `INSERT INTO account_imports (account_id, file, requested_by)
			VALUES ($1, $2, NULLIF($3, '')::uuid) RETURNING id::text`, accountID, file, by).Scan(&id)
		if errors.Is(mapConflict(err), ErrConflict) {
			return ErrState // one is open already
		}
		return err
	})
	return id, err
}

// AccountImports lists the account's latest imports, newest first.
func (db *DB) AccountImports(ctx context.Context, accountID string) ([]Import, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, file, state, coalesce(error, ''), summary, plan, created_at, finished_at
		  FROM account_imports WHERE account_id = $1 ORDER BY created_at DESC LIMIT 5`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Import, error) {
		var i Import
		return i, r.Scan(&i.ID, &i.File, &i.State, &i.Error, &i.Summary, &i.Plan, &i.Created, &i.Finished)
	})
}

// ImportChoice is what the admin confirms: which of the found sites and databases to
// import, the sites' PHP version ("" = static), and a password for the database user.
type ImportChoice struct {
	Sites, Databases []string
	PHP, Password    string
}

// ConfirmImport makes the chosen sites and databases, one database user for all of the
// databases, and lets the node load the backup: one transaction, so a taken domain or a
// plan limit leaves nothing behind. It returns the user's name ("" without databases).
func (db *DB) ConfirmImport(ctx context.Context, accountID, id string, c ImportChoice, seal Sealer) (username string, err error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, AllAccounts, accountID); err != nil {
			return err
		}
		var s cpbackup.Summary
		err := tx.QueryRow(ctx, `SELECT summary FROM account_imports WHERE id = $1 AND account_id = $2 AND state = 'ready' FOR UPDATE`,
			id, accountID).Scan(&s)
		if err == pgx.ErrNoRows {
			return ErrState
		}
		if err != nil {
			return err
		}
		if err := mustBeEmpty(ctx, tx, accountID); err != nil { // the customer may have started meanwhile
			return err
		}
		plan := ImportPlan{Docroots: []string{}, Databases: map[string]string{}}
		taken := map[string]bool{}
		for _, x := range s.Sites { // names in the backup, so www isn't added over one of them
			taken[x.Name] = true
			for _, a := range x.Aliases {
				taken[a] = true
			}
		}
		for _, x := range s.Sites {
			if !slices.Contains(c.Sites, x.Name) {
				continue
			}
			// The node reported these, from an untrusted file: checked again here.
			for _, n := range append([]string{x.Name}, x.Aliases...) {
				if !webstack.ValidDomain(n) {
					return fmt.Errorf("import: bad domain %q", n)
				}
			}
			if !webstack.ValidDocroot(x.Docroot) {
				return fmt.Errorf("import: bad docroot %q", x.Docroot)
			}
			in := SiteInput{AccountID: accountID, Name: x.Name, Aliases: x.Aliases, Docroot: x.Docroot, PHPVersion: c.PHP}
			if www := "www." + x.Name; !strings.HasPrefix(x.Name, "www.") && !taken[www] && webstack.ValidDomain(www) {
				in.Aliases = append(in.Aliases, www)
			}
			if _, err := createSite(ctx, tx, AllAccounts, in); err != nil {
				return &ImportItemError{Site: x.Name, Err: err}
			}
			plan.Docroots = append(plan.Docroots, x.Docroot)
		}
		var dbIDs []string
		for _, d := range s.Databases {
			if !slices.Contains(c.Databases, d.Name) {
				continue
			}
			if d.Suffix != cpbackup.Suffix(d.Suffix, 48) || strings.ContainsAny(d.Name, ",=") {
				return fmt.Errorf("import: bad database %q", d.Name)
			}
			dbID, name, err := createDatabase(ctx, tx, AllAccounts, DatabaseInput{AccountID: accountID, Suffix: d.Suffix})
			if err != nil {
				return &ImportItemError{Database: d.Name, Err: err}
			}
			dbIDs, plan.Databases[d.Name] = append(dbIDs, dbID), name
		}
		var sealed []byte
		if len(dbIDs) > 0 {
			_, plan.User, err = createDatabaseUser(ctx, tx, AllAccounts, DatabaseUserInput{AccountID: accountID,
				Suffix: cpbackup.Suffix(s.User, 22), Password: c.Password, DatabaseIDs: dbIDs}, seal)
			if err != nil {
				return err
			}
			if sealed, err = seal([]byte(c.Password), ImportSecretAAD(id)); err != nil {
				return err
			}
		}
		username = plan.User
		b, _ := json.Marshal(plan)
		_, err = tx.Exec(ctx, `UPDATE account_imports SET state = 'load', plan = $2, secret_enc = $3, job_id = NULL WHERE id = $1`, id, b, sealed)
		return err
	})
	return username, err
}

// RetryImport runs a failed load again.
func (db *DB) RetryImport(ctx context.Context, accountID, id string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, AllAccounts, accountID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE account_imports i SET state = 'load', error = NULL, job_id = NULL, finished_at = NULL
			WHERE id::text = $1 AND account_id = $2 AND state = 'failed' AND plan IS NOT NULL
			  AND NOT EXISTS (SELECT FROM account_imports x WHERE x.account_id = $2 AND x.created_at > i.created_at)`, id, accountID)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrState
		}
		return err
	})
}

// DiscardImport drops an import nobody confirmed.
func (db *DB) DiscardImport(ctx context.Context, accountID, id string) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE account_imports SET state = 'discarded', finished_at = now()
		WHERE id::text = $1 AND account_id::text = $2 AND state = 'ready'`, id, accountID)
	if err == nil && tag.RowsAffected() != 1 {
		err = ErrState
	}
	return err
}

// ImportWork is an open import as the driver needs it.
type ImportWork struct {
	ID, NodeID, File, State, JobID string
	UID                            uint32
	Plan                           *ImportPlan
	SecretEnc                      []byte
	Set                            bool // load: the node has made the account's sites and databases
}

// OpenImports lists the imports a node has work for, oldest first.
func (db *DB) OpenImports(ctx context.Context) ([]ImportWork, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT i.id::text, a.node_id::text, i.file, i.state, coalesce(i.job_id::text, ''), a.unix_uid, i.plan, i.secret_enc,
		       a.observed_generation >= a.desired_generation
		   AND NOT EXISTS (SELECT FROM domains d WHERE d.account_id = a.id AND d.kind IN ('primary','addon')
		                      AND d.deleted_at IS NULL AND d.observed_generation < d.desired_generation)
		   AND NOT EXISTS (SELECT FROM databases d WHERE d.account_id = a.id
		                      AND d.deleted_at IS NULL AND d.observed_generation < d.desired_generation)
		   AND NOT EXISTS (SELECT FROM database_users u WHERE u.account_id = a.id
		                      AND u.deleted_at IS NULL AND u.observed_generation < u.desired_generation)
		  FROM account_imports i JOIN accounts a ON a.id = i.account_id
		 WHERE i.state IN ('inspect','load') AND a.deleted_at IS NULL ORDER BY i.created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImportWork, error) {
		var w ImportWork
		return w, r.Scan(&w.ID, &w.NodeID, &w.File, &w.State, &w.JobID, &w.UID, &w.Plan, &w.SecretEnc, &w.Set)
	})
}

// SetImportJob records the job an import's step runs.
func (db *DB) SetImportJob(ctx context.Context, id, state, jobID string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE account_imports SET job_id = $3 WHERE id = $1 AND state = $2`, id, state, jobID)
	return err
}

// ImportInspected stores what the node found; the import then waits for the admin.
func (db *DB) ImportInspected(ctx context.Context, id string, s *cpbackup.Summary) error {
	b, _ := json.Marshal(s)
	_, err := db.Pool.Exec(ctx, `UPDATE account_imports SET state = 'ready', summary = $2, job_id = NULL WHERE id = $1 AND state = 'inspect'`, id, b)
	return err
}

// FinishImport ends an import; msg is why it failed ("" = it's done, and the database
// password is erased).
func (db *DB) FinishImport(ctx context.Context, id, msg string) error {
	_, err := db.Pool.Exec(ctx, `
		UPDATE account_imports SET state = CASE WHEN $2 = '' THEN 'done' ELSE 'failed' END, error = NULLIF($2, ''), job_id = NULL,
		       finished_at = now(), secret_enc = CASE WHEN $2 = '' THEN NULL ELSE secret_enc END
		 WHERE id = $1 AND state IN ('inspect','load')`, id, msg)
	return err
}
