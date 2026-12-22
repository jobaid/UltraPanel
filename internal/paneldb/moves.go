package paneldb

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account moves (ADR-028): the panel's side. The nodes package drives the steps; these
// are the reads and the transactions between them.

// ErrNoMoveTarget: the node can't take the account (not ready, or without its roles).
var ErrNoMoveTarget = errors.New("paneldb: that node can't take this account")

// Move is one move, for the account page.
type Move struct {
	ID, State, Error, SourceHost, TargetHost string
	Created                                  time.Time
	FreezeStarted, FreezeEnded, Finished     *time.Time
}

// Freeze is how long the account's sites were frozen, once the freeze has ended.
func (m Move) Freeze() time.Duration {
	if m.FreezeStarted == nil || m.FreezeEnded == nil {
		return 0
	}
	return m.FreezeEnded.Sub(*m.FreezeStarted)
}

// Label says where the move is, for people.
func (m Move) Label() string {
	return map[string]string{
		"open": "Preparing", "copy": "Copying files (sites still live)", "freeze": "Freezing the sites",
		"stop": "Stopping the account", "final": "Copying what changed and the databases",
		"switch": "Switching", "converge": "Starting on the new node", "cleanup": "Waiting to clean up the old node",
		"close": "Cleaning up", "done": "Moved", "thaw": "Giving the account back to the old node", "failed": "Failed",
	}[m.State]
}

// Open reports whether the move is still under way.
func (m Move) Open() bool { return m.State != "done" && m.State != "failed" }

// NodeChoice is a node an account can move to.
type NodeChoice struct{ ID, Hostname string }

// moveTargets selects ready nodes, other than the account's, with the web role and, if the
// account's node has it, the db role. $1 is the account.
const moveTargets = `
	SELECT t.id::text, t.hostname FROM accounts a JOIN nodes s ON s.id = a.node_id
	  JOIN nodes t ON t.id <> s.id AND t.status = 'ready' AND t.cert_serial IS NOT NULL
	                AND 'web' = ANY(t.roles) AND (NOT 'db' = ANY(s.roles) OR 'db' = ANY(t.roles))
	 WHERE a.id = $1`

// MoveTargets lists the nodes the account can move to.
func (db *DB) MoveTargets(ctx context.Context, accountID string) ([]NodeChoice, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	rows, err := db.Pool.Query(ctx, moveTargets+` ORDER BY t.hostname`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (NodeChoice, error) {
		var n NodeChoice
		return n, r.Scan(&n.ID, &n.Hostname)
	})
}

// StartMove opens a move of the account to the target node (admins only).
func (db *DB) StartMove(ctx context.Context, accountID, targetID, by string) (id string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		status, _, err := lockAccount(ctx, tx, AllAccounts, accountID)
		if err != nil {
			return err
		}
		if status != "active" && status != "provisioning" && status != "suspended" {
			return ErrState
		}
		var importing bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM account_imports WHERE account_id = $1
			AND state IN ('inspect','ready','load'))`, accountID).Scan(&importing); err != nil {
			return err
		}
		if importing {
			return ErrState
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+moveTargets+` AND t.id::text = $2)`, accountID, targetID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrNoMoveTarget
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO account_moves (account_id, source_node_id, target_node_id, prev_status, requested_by)
			SELECT id, node_id, $2::uuid, status, NULLIF($3, '')::uuid FROM accounts WHERE id = $1
			RETURNING id::text`, accountID, targetID, by).Scan(&id)
		if err != nil {
			if errors.Is(mapConflict(err), ErrConflict) {
				return ErrState // a move is already under way
			}
			return err
		}
		return nil
	})
	return id, err
}

// AccountMoves lists the account's latest moves, newest first.
func (db *DB) AccountMoves(ctx context.Context, accountID string) ([]Move, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT m.id::text, m.state, coalesce(m.error, ''), s.hostname, t.hostname, m.created_at,
		       m.freeze_started_at, m.freeze_ended_at, m.finished_at
		  FROM account_moves m JOIN nodes s ON s.id = m.source_node_id JOIN nodes t ON t.id = m.target_node_id
		 WHERE m.account_id = $1 ORDER BY m.created_at DESC LIMIT 5`, accountID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Move, error) {
		var m Move
		return m, r.Scan(&m.ID, &m.State, &m.Error, &m.SourceHost, &m.TargetHost, &m.Created, &m.FreezeStarted, &m.FreezeEnded, &m.Finished)
	})
}

// MoveWork is an open move as the driver needs it.
type MoveWork struct {
	ID, AccountID, Source, Target, State, JobID string
	UID                                         uint32
	FreezeStarted, FreezeEnded                  *time.Time
	Databases, Sites                            []string // what the old node lets the new one pull
}

// OpenMoves lists the moves under way, oldest first.
func (db *DB) OpenMoves(ctx context.Context) ([]MoveWork, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT m.id::text, m.account_id::text, m.source_node_id::text, m.target_node_id::text, m.state,
		       coalesce(m.job_id::text, ''), a.unix_uid, m.freeze_started_at, m.freeze_ended_at,
		       coalesce((SELECT array_agg(name ORDER BY name) FROM databases WHERE account_id = a.id AND deleted_at IS NULL), '{}'),
		       coalesce((SELECT array_agg(name ORDER BY name) FROM domains
		                  WHERE account_id = a.id AND kind IN ('primary','addon') AND deleted_at IS NULL), '{}')
		  FROM account_moves m JOIN accounts a ON a.id = m.account_id
		 WHERE m.state NOT IN ('done','failed') ORDER BY m.created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (MoveWork, error) {
		var m MoveWork
		return m, r.Scan(&m.ID, &m.AccountID, &m.Source, &m.Target, &m.State, &m.JobID, &m.UID,
			&m.FreezeStarted, &m.FreezeEnded, &m.Databases, &m.Sites)
	})
}

// SetMoveJob records the job the move's current step runs ("" to start it again).
func (db *DB) SetMoveJob(ctx context.Context, id, state, jobID string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE account_moves SET job_id = NULLIF($3, '')::uuid, updated_at = now() WHERE id = $1 AND state = $2`, id, state, jobID)
	return err
}

// AdvanceMove goes from one step to the next. It reports false if the move wasn't at from.
func (db *DB) AdvanceMove(ctx context.Context, id, from, to string) (bool, error) {
	tag, err := db.Pool.Exec(ctx, `
		UPDATE account_moves SET state = $3, job_id = NULL, updated_at = now(),
		       freeze_ended_at = CASE WHEN $3 = 'cleanup' THEN now() ELSE freeze_ended_at END,
		       finished_at = CASE WHEN $3 = 'done' THEN now() END
		 WHERE id = $1 AND state = $2`, id, from, to)
	return tag.RowsAffected() == 1, err
}

// FailMove ends a move that didn't switch (after its thaw, if it froze). msg is added to
// the error the thaw recorded.
func (db *DB) FailMove(ctx context.Context, id, msg string) error {
	_, err := db.Pool.Exec(ctx, `
		UPDATE account_moves SET state = 'failed', job_id = NULL, finished_at = now(), updated_at = now(),
		       error = CASE WHEN $2 = '' THEN error WHEN error IS NULL THEN $2 ELSE error || '; ' || $2 END
		 WHERE id = $1 AND state NOT IN ('done','failed')`, id, msg)
	return err
}

// lockMove locks a move at state and its account; it returns the account and prev status.
func lockMove(ctx context.Context, tx pgx.Tx, id, state string) (accountID, prev string, err error) {
	err = tx.QueryRow(ctx, `
		SELECT m.account_id::text, m.prev_status FROM account_moves m JOIN accounts a ON a.id = m.account_id
		 WHERE m.id = $1 AND m.state = $2 FOR UPDATE`, id, state).Scan(&accountID, &prev)
	if err == pgx.ErrNoRows {
		return "", "", ErrState
	}
	return accountID, prev, err
}

// FreezeMove starts the freeze: the account becomes 'moving', and its tenant and sites
// go to the old node suspended.
func (db *DB) FreezeMove(ctx context.Context, id string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		accountID, _, err := lockMove(ctx, tx, id, "copy")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET status = 'moving' WHERE id = $1`, accountID); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, accountID); err != nil {
			return err
		}
		if err := pushSites(ctx, tx, accountID, false); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE account_moves SET state = 'freeze', job_id = NULL, freeze_started_at = now(), updated_at = now()
			 WHERE id = $1`, id)
		return err
	})
}

// ThawMove undoes the freeze after a failure before the switch: the account gets its
// status back and its tenant and sites go to the old node as they were. The old node's
// move-thaw job then unlocks the MySQL users.
func (db *DB) ThawMove(ctx context.Context, id, from, msg string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		accountID, prev, err := lockMove(ctx, tx, id, from)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET status = $2 WHERE id = $1`, accountID, prev); err != nil {
			return err
		}
		if err := pushTenant(ctx, tx, accountID); err != nil {
			return err
		}
		if err := pushSites(ctx, tx, accountID, false); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE account_moves SET state = 'thaw', job_id = NULL, error = $2, updated_at = now() WHERE id = $1`, id, msg)
		return err
	})
}

// caughtUp reports whether a node has applied the account's resources (each live
// resource's observed generation has reached its desired one). $1 is the account.
const caughtUp = `
	SELECT coalesce(bool_and(ok), true) FROM (
		SELECT observed_generation >= desired_generation AS ok FROM accounts WHERE id = $1
		UNION ALL SELECT observed_generation >= desired_generation FROM domains
		 WHERE account_id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL`

// MoveFrozen reports whether the old node has applied the freeze.
func (db *DB) MoveFrozen(ctx context.Context, accountID string) (bool, error) {
	var ok bool
	err := db.Pool.QueryRow(ctx, caughtUp+`) x`, accountID).Scan(&ok)
	return ok, err
}

// MoveConverged reports whether the new node has everything (and DNS points at it).
func (db *DB) MoveConverged(ctx context.Context, accountID string) (bool, error) {
	var ok bool
	err := db.Pool.QueryRow(ctx, caughtUp+`
		UNION ALL SELECT observed_generation >= desired_generation FROM databases WHERE account_id = $1 AND deleted_at IS NULL
		UNION ALL SELECT observed_generation >= desired_generation FROM database_users WHERE account_id = $1 AND deleted_at IS NULL
		UNION ALL SELECT z.observed_generation >= z.desired_generation FROM dns_zones z JOIN domains d ON d.id = z.domain_id
		 WHERE d.account_id = $1 AND z.deleted_at IS NULL) x`, accountID).Scan(&ok)
	return ok, err
}

// SwitchMove moves the account to the new node in one transaction: the account's node
// and status, everything queued there, DNS pointed at it, a new mail relay password,
// and the old node's cleanup saved.
func (db *DB) SwitchMove(ctx context.Context, id string, seal Sealer) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		accountID, prev, err := lockMove(ctx, tx, id, "final")
		if err != nil {
			return err
		}
		var src, dst string
		var oldV4, oldV6, newV4, newV6 *string
		var relay bool
		var uid int
		if err := tx.QueryRow(ctx, `
			SELECT m.source_node_id::text, m.target_node_id::text, host(s.public_ipv4), host(s.public_ipv6),
			       host(t.public_ipv4), host(t.public_ipv6), a.mail_relay_hash IS NOT NULL, a.unix_uid
			  FROM account_moves m JOIN nodes s ON s.id = m.source_node_id JOIN nodes t ON t.id = m.target_node_id
			  JOIN accounts a ON a.id = m.account_id WHERE m.id = $1`, id).
			Scan(&src, &dst, &oldV4, &oldV6, &newV4, &newV6, &relay, &uid); err != nil {
			return err
		}

		// Undelivered changes for the old node are replaced by the cleanup below.
		if _, err := tx.Exec(ctx, `
			DELETE FROM outbox WHERE node_id = $2 AND delivered_at IS NULL AND resource_id IN (
				SELECT $1::uuid UNION ALL SELECT id FROM domains WHERE account_id = $1
				UNION ALL SELECT id FROM databases WHERE account_id = $1
				UNION ALL SELECT id FROM database_users WHERE account_id = $1)`, accountID, src); err != nil {
			return err
		}
		var mark int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(id), 0) FROM outbox`).Scan(&mark); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET node_id = $2, status = $3 WHERE id = $1`, accountID, dst, prev); err != nil {
			return err
		}

		// Everything to the new node. Only the old node had the relay password: a new one.
		if err := writeRelay(ctx, tx, accountID, seal, relay); err != nil {
			return err
		}
		if err := pushMailDomains(ctx, tx, accountID); err != nil {
			return err
		}
		if err := pushSites(ctx, tx, accountID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, name, charset, collation_name FROM databases WHERE account_id = $1 AND deleted_at IS NULL ORDER BY id`, accountID)
		if err != nil {
			return err
		}
		dbs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Change, error) {
			p := DatabasePayload{UnixUID: uid}
			c := Change{Kind: KindDatabase, NodeID: dst}
			err := r.Scan(&c.ID, &p.Name, &p.Charset, &p.Collation)
			c.Payload = p
			return c, err
		})
		if err != nil {
			return err
		}
		for _, c := range dbs {
			if _, err := Bump(ctx, tx, c); err != nil {
				return err
			}
		}
		if err := pushDatabaseUsers(ctx, tx, accountID); err != nil {
			return err
		}

		// The account's A and AAAA records that named the old node now name the new one.
		var zones []string
		for _, ips := range [][2]*string{{oldV4, newV4}, {oldV6, newV6}} {
			if ips[0] == nil || ips[1] == nil {
				continue // ponytail: a node without that address family keeps the old records
			}
			rows, err := tx.Query(ctx, `
				UPDATE dns_records r SET content = $3 FROM dns_zones z JOIN domains d ON d.id = z.domain_id
				 WHERE r.zone_id = z.id AND d.account_id = $1 AND z.deleted_at IS NULL
				   AND r.type IN ('A','AAAA') AND r.content = $2
				RETURNING r.zone_id::text`, accountID, *ips[0], *ips[1])
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			zones = append(zones, ids...)
		}
		seen := map[string]bool{}
		for _, z := range zones {
			if seen[z] {
				continue
			}
			seen[z] = true
			c, err := zoneChange(ctx, tx, z)
			if err != nil {
				return err
			}
			if _, err := Bump(ctx, tx, c); err != nil {
				return err
			}
		}

		// The old node's cleanup: what the new node just got, marked deleted, sites first
		// and the tenant last.
		if _, err := tx.Exec(ctx, `
			INSERT INTO account_move_cleanup (move_id, seq, kind, resource_id, generation, payload)
			SELECT $1, row_number() OVER (ORDER BY array_position(ARRAY['domain','database_user','database','tenant'], o.resource_kind), o.id),
			       o.resource_kind, o.resource_id, o.generation, o.payload || '{"deleted": true}'
			  FROM outbox o
			 WHERE o.id > $2 AND o.node_id = $3 AND o.resource_kind IN ('domain','database_user','database','tenant')`, id, mark, dst); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE account_moves SET state = 'converge', job_id = NULL, updated_at = now() WHERE id = $1`, id)
		return err
	})
}

// MoveCleanup lists the deletions the old node hasn't had yet.
func (db *DB) MoveCleanup(ctx context.Context, id string) ([]OutboxItem, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT seq, kind, resource_id::text, generation, payload FROM account_move_cleanup
		 WHERE move_id = $1 AND NOT done ORDER BY seq`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (OutboxItem, error) {
		var it OutboxItem
		var kind string
		err := r.Scan(&it.ID, &kind, &it.ResourceID, &it.Generation, &it.Payload)
		it.Kind = Kind(kind)
		return it, err
	})
}

// CleanedUp marks one deletion as delivered to the old node.
func (db *DB) CleanedUp(ctx context.Context, id string, seq int64) error {
	_, err := db.Pool.Exec(ctx, `UPDATE account_move_cleanup SET done = true WHERE move_id = $1 AND seq = $2`, id, seq)
	return err
}
