package paneldb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNoDBRole is returned when the account's node does not run Percona (no "db" role).
var ErrNoDBRole = errors.New("paneldb: the account's node has no database role")

// Sealer encrypts a secret for one context (secretbox.Box.Seal).
type Sealer func(plaintext, aad []byte) ([]byte, error)

// SecretAAD is the context a one-shot outbox secret is sealed for. The dispatcher opens
// it with the same value, so a sealed secret can't be moved to another row.
func SecretAAD(k Kind, id string, gen int64) []byte {
	return fmt.Appendf(nil, "outbox:%s:%s:%d", k, id, gen)
}

// DatabasePayload mirrors agent.proto DatabaseSpec.
type DatabasePayload struct {
	UnixUID   int    `json:"unix_uid"`
	Name      string `json:"name"`
	Charset   string `json:"charset"`
	Collation string `json:"collation"`
	Deleted   bool   `json:"deleted,omitempty"`
}

// GrantPayload mirrors DatabaseUserSpec.Grant.
type GrantPayload struct {
	Database   string   `json:"database"`
	Privileges []string `json:"privileges"`
}

// DatabaseUserPayload mirrors agent.proto DatabaseUserSpec. The password never goes in
// the payload: it travels sealed in outbox.secret_enc and is erased once delivered.
type DatabaseUserPayload struct {
	UnixUID            int            `json:"unix_uid"`
	Username           string         `json:"username"`
	HostPattern        string         `json:"host_pattern"`
	MaxUserConnections int            `json:"max_user_connections"`
	Grants             []GrantPayload `json:"grants"`
	Deleted            bool           `json:"deleted,omitempty"`
}

type dbAccount struct {
	uid, maxDatabases, maxConns int
	nodeID                      string
}

// lockDBAccount loads (and locks) what database operations need about an account.
func lockDBAccount(ctx context.Context, tx pgx.Tx, sc Scope, accountID string) (dbAccount, error) {
	var a dbAccount
	var hasDB bool
	if !reUUID.MatchString(accountID) {
		return a, ErrNotFound
	}
	err := tx.QueryRow(ctx, `
		SELECT a.unix_uid, a.node_id::text, pl.max_databases, pl.max_db_connections, 'db' = ANY(n.roles)
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id JOIN nodes n ON n.id = a.node_id
		 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2)+`
		   FOR UPDATE OF a`, append([]any{accountID}, sc.args()...)...).Scan(&a.uid, &a.nodeID, &a.maxDatabases, &a.maxConns, &hasDB)
	if err == pgx.ErrNoRows {
		return a, ErrNotFound
	}
	if err == nil && !hasDB {
		err = ErrNoDBRole
	}
	if err == nil {
		err = notFrozen(ctx, tx, sc, "$1", accountID)
	}
	return a, err
}

type DatabaseInput struct {
	AccountID, Suffix string
}

// CreateDatabase adds database t<uid>_<suffix> (utf8mb4) and queues it for the account's node.
func (db *DB) CreateDatabase(ctx context.Context, sc Scope, in DatabaseInput) (id, name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		id, name, err = createDatabase(ctx, tx, sc, in)
		return err
	})
	return id, name, err
}

func createDatabase(ctx context.Context, tx pgx.Tx, sc Scope, in DatabaseInput) (id, name string, err error) {
	a, err := lockDBAccount(ctx, tx, sc, in.AccountID)
	if err != nil {
		return id, name, err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM databases WHERE account_id = $1 AND deleted_at IS NULL`, in.AccountID).Scan(&count); err != nil {
		return id, name, err
	}
	if a.maxDatabases > 0 && count >= a.maxDatabases {
		return id, name, ErrPlanLimit
	}
	name = fmt.Sprintf("t%d_%s", a.uid, in.Suffix)
	p := DatabasePayload{UnixUID: a.uid, Name: name, Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}
	if err := tx.QueryRow(ctx, `
		INSERT INTO databases (account_id, name, charset, collation_name) VALUES ($1, $2, $3, $4)
		RETURNING id::text`, in.AccountID, name, p.Charset, p.Collation).Scan(&id); err != nil {
		return id, name, mapConflict(err)
	}
	return id, name, Enqueue(ctx, tx, Change{Kind: KindDatabase, ID: id, NodeID: a.nodeID, Payload: p}, 1)
}

type DatabaseUserInput struct {
	AccountID, Suffix, Password string
	DatabaseIDs                 []string // granted ALL; must belong to the same account
}

// CreateDatabaseUser adds user t<uid>_<suffix>@localhost with ALL on the chosen databases.
// The password is sealed for this outbox row only.
func (db *DB) CreateDatabaseUser(ctx context.Context, sc Scope, in DatabaseUserInput, seal Sealer) (id, username string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		id, username, err = createDatabaseUser(ctx, tx, sc, in, seal)
		return err
	})
	return id, username, err
}

func createDatabaseUser(ctx context.Context, tx pgx.Tx, sc Scope, in DatabaseUserInput, seal Sealer) (id, username string, err error) {
	a, err := lockDBAccount(ctx, tx, sc, in.AccountID)
	if err != nil {
		return id, username, err
	}
	username = fmt.Sprintf("t%d_%s", a.uid, in.Suffix)
	if err := tx.QueryRow(ctx, `
		INSERT INTO database_users (account_id, username) VALUES ($1, $2) RETURNING id::text`,
		in.AccountID, username).Scan(&id); err != nil {
		return id, username, mapConflict(err)
	}
	for _, dbID := range in.DatabaseIDs {
		tag, err := tx.Exec(ctx, `
			INSERT INTO database_grants (database_user_id, database_id)
			SELECT $1, d.id FROM databases d WHERE d.id = $2 AND d.account_id = $3 AND d.deleted_at IS NULL`,
			id, dbID, in.AccountID)
		if err != nil {
			return id, username, err
		}
		if tag.RowsAffected() != 1 {
			return id, username, fmt.Errorf("%w: database %s is not one of this account's databases", ErrNotFound, dbID)
		}
	}
	p, nodeID, err := userPayload(ctx, tx, id)
	if err != nil {
		return id, username, err
	}
	sealed, err := seal([]byte(in.Password), SecretAAD(KindDatabaseUser, id, 1))
	if err != nil {
		return id, username, err
	}
	return id, username, Enqueue(ctx, tx, Change{Kind: KindDatabaseUser, ID: id, NodeID: nodeID, Payload: p, SecretEnc: sealed}, 1)
}

// userPayload rebuilds a user's full desired state (grants included) from the database.
func userPayload(ctx context.Context, tx pgx.Tx, userID string) (DatabaseUserPayload, string, error) {
	var p DatabaseUserPayload
	var nodeID string
	err := tx.QueryRow(ctx, `
		SELECT u.username, u.host_pattern, a.unix_uid, a.node_id::text, pl.max_db_connections
		  FROM database_users u JOIN accounts a ON a.id = u.account_id JOIN plans pl ON pl.id = a.plan_id
		 WHERE u.id = $1`, userID).Scan(&p.Username, &p.HostPattern, &p.UnixUID, &nodeID, &p.MaxUserConnections)
	if err == pgx.ErrNoRows {
		return p, "", ErrNotFound
	}
	if err != nil {
		return p, "", err
	}
	rows, err := tx.Query(ctx, `
		SELECT d.name, g.privileges FROM database_grants g JOIN databases d ON d.id = g.database_id
		 WHERE g.database_user_id = $1 AND d.deleted_at IS NULL ORDER BY d.name`, userID)
	if err != nil {
		return p, "", err
	}
	p.Grants, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (GrantPayload, error) {
		var g GrantPayload
		return g, r.Scan(&g.Database, &g.Privileges)
	})
	if p.Grants == nil {
		p.Grants = []GrantPayload{}
	}
	return p, nodeID, err
}

// bumpUser moves a user to a new generation and queues its full state, optionally with
// a new sealed password.
func bumpUser(ctx context.Context, tx pgx.Tx, userID string, password string, seal Sealer) error {
	var gen int64
	err := tx.QueryRow(ctx, `
		UPDATE database_users SET desired_generation = desired_generation + 1
		 WHERE id = $1 AND deleted_at IS NULL RETURNING desired_generation`, userID).Scan(&gen)
	if err == pgx.ErrNoRows {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	p, nodeID, err := userPayload(ctx, tx, userID)
	if err != nil {
		return err
	}
	c := Change{Kind: KindDatabaseUser, ID: userID, NodeID: nodeID, Payload: p}
	if password != "" {
		if c.SecretEnc, err = seal([]byte(password), SecretAAD(KindDatabaseUser, userID, gen)); err != nil {
			return err
		}
	}
	return Enqueue(ctx, tx, c, gen)
}

const accountOfDBUser = `(SELECT account_id FROM database_users WHERE id = $1)`

// ResetDatabaseUserPassword queues a new password for the user.
func (db *DB) ResetDatabaseUserPassword(ctx context.Context, sc Scope, userID, password string, seal Sealer) (username string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if err := notFrozen(ctx, tx, sc, accountOfDBUser, userID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT username FROM database_users WHERE id = $1 AND deleted_at IS NULL
			AND `+sc.where("account_id", 2)+` FOR UPDATE`, userID, sc.all, sc.account, sc.reseller).
			Scan(&username); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return bumpUser(ctx, tx, userID, password, seal)
	})
	return username, err
}

// DeleteDatabase tombstones a database (the node drops it, with its data) and removes
// it from every user's grants.
func (db *DB) DeleteDatabase(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var p DatabasePayload
		var nodeID string
		if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM databases WHERE id = $1)", id); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			SELECT d.name, d.charset, d.collation_name, a.unix_uid, a.node_id::text
			  FROM databases d JOIN accounts a ON a.id = d.account_id
			 WHERE d.id = $1 AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2)+`
			   FOR UPDATE OF d`, id, sc.all, sc.account, sc.reseller).
			Scan(&p.Name, &p.Charset, &p.Collation, &p.UnixUID, &nodeID)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		name, p.Deleted = p.Name, true
		rows, err := tx.Query(ctx, `DELETE FROM database_grants WHERE database_id = $1 RETURNING database_user_id::text`, id)
		if err != nil {
			return err
		}
		users, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if _, err := MarkDeleted(ctx, tx, Change{Kind: KindDatabase, ID: id, NodeID: nodeID, Payload: p}); err != nil {
			return err
		}
		slices.Sort(users)
		for _, u := range users {
			if err := bumpUser(ctx, tx, u, "", nil); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return name, err
}

// DeleteDatabaseUser tombstones a user (the node drops it).
func (db *DB) DeleteDatabaseUser(ctx context.Context, sc Scope, id string) (username string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if err := notFrozen(ctx, tx, sc, accountOfDBUser, id); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT username FROM database_users WHERE id = $1 AND deleted_at IS NULL
			AND `+sc.where("account_id", 2)+` FOR UPDATE`, id, sc.all, sc.account, sc.reseller).
			Scan(&username); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		p, nodeID, err := userPayload(ctx, tx, id)
		if err != nil {
			return err
		}
		p.Deleted = true
		_, err = MarkDeleted(ctx, tx, Change{Kind: KindDatabaseUser, ID: id, NodeID: nodeID, Payload: p})
		return err
	})
	return username, err
}

// DatabaseRow is one row of a databases list.
type DatabaseRow struct {
	ID, Name, AccountID, Username, Node string
	Users                               []string
	Desired, Observed                   int64
	CreatedAt                           time.Time
}

func (db *DB) ListDatabases(ctx context.Context, sc Scope) ([]DatabaseRow, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT d.id::text, d.name, a.id::text, p.username, n.hostname,
		       coalesce((SELECT array_agg(u.username ORDER BY u.username) FROM database_grants g
		                   JOIN database_users u ON u.id = g.database_user_id
		                  WHERE g.database_id = d.id AND u.deleted_at IS NULL), '{}'),
		       d.desired_generation, d.observed_generation, d.created_at
		  FROM databases d JOIN accounts a ON a.id = d.account_id
		  JOIN principals p ON p.id = a.principal_id JOIN nodes n ON n.id = a.node_id
		 WHERE d.deleted_at IS NULL AND `+sc.where("d.account_id", 1)+`
		 ORDER BY d.name`, sc.all, sc.account, sc.reseller)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DatabaseRow, error) {
		var d DatabaseRow
		return d, r.Scan(&d.ID, &d.Name, &d.AccountID, &d.Username, &d.Node, &d.Users, &d.Desired, &d.Observed, &d.CreatedAt)
	})
}

// DatabaseUserRow is one row of a database users list.
type DatabaseUserRow struct {
	ID, Name, Host, AccountID, Username string
	Databases                           []string
	Desired, Observed                   int64
	CreatedAt                           time.Time
}

func (db *DB) ListDatabaseUsers(ctx context.Context, sc Scope) ([]DatabaseUserRow, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT u.id::text, u.username, u.host_pattern, a.id::text, p.username,
		       coalesce((SELECT array_agg(d.name ORDER BY d.name) FROM database_grants g
		                   JOIN databases d ON d.id = g.database_id
		                  WHERE g.database_user_id = u.id AND d.deleted_at IS NULL), '{}'),
		       u.desired_generation, u.observed_generation, u.created_at
		  FROM database_users u JOIN accounts a ON a.id = u.account_id JOIN principals p ON p.id = a.principal_id
		 WHERE u.deleted_at IS NULL AND `+sc.where("u.account_id", 1)+`
		 ORDER BY u.username`, sc.all, sc.account, sc.reseller)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DatabaseUserRow, error) {
		var u DatabaseUserRow
		return u, r.Scan(&u.ID, &u.Name, &u.Host, &u.AccountID, &u.Username, &u.Databases, &u.Desired, &u.Observed, &u.CreatedAt)
	})
}
