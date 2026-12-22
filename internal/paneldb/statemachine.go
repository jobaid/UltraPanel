package paneldb

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Kind names a reconciled resource. Values match agent.proto ResourceKind and the
// outbox.resource_kind column.
type Kind string

const (
	KindTenant       Kind = "tenant"
	KindDomain       Kind = "domain"
	KindDatabase     Kind = "database"
	KindDatabaseUser Kind = "database_user"
	KindMailDomain   Kind = "mail_domain"
	KindMailbox      Kind = "mailbox"
	KindMailAlias    Kind = "mail_alias"
	KindDNSZone      Kind = "dns_zone"
	KindCronJob      Kind = "cron_job"
	KindBackupPolicy Kind = "backup_policy"
)

// kindTables is the allowlist of tables that carry generation columns. Table names
// are only ever taken from here, never from input.
var kindTables = map[Kind]string{
	KindTenant:       "accounts",
	KindDomain:       "domains",
	KindDatabase:     "databases",
	KindDatabaseUser: "database_users",
	KindMailDomain:   "mail_domains",
	KindMailbox:      "mailboxes",
	KindMailAlias:    "mail_aliases",
	KindDNSZone:      "dns_zones",
	KindCronJob:      "cron_jobs",
	KindBackupPolicy: "backup_policies",
}

func tableFor(k Kind) (string, error) {
	t, ok := kindTables[k]
	if !ok {
		return "", fmt.Errorf("paneldb: unknown resource kind %q", k)
	}
	return pgx.Identifier{t}.Sanitize(), nil
}

// Change describes one desired-state change to send to a node.
type Change struct {
	Kind      Kind
	ID        string // resource UUID
	NodeID    string // node that must converge
	Payload   any    // JSON-encodable spec (mirrors the proto spec message)
	SecretEnc []byte // optional one-shot sealed secret, cleared after delivery
}

// Enqueue writes the outbox row for a resource whose desired_generation is already gen
// (use it right after INSERTing a new resource, which starts at generation 1).
// It must run in the same transaction as the resource write: that is what makes the
// outbox transactional.
func Enqueue(ctx context.Context, tx pgx.Tx, c Change, gen int64) error {
	payload, err := json.Marshal(c.Payload)
	if err != nil {
		return fmt.Errorf("paneldb: encode payload: %w", err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO outbox (node_id, resource_kind, resource_id, generation, payload, secret_enc)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		c.NodeID, string(c.Kind), c.ID, gen, payload, c.SecretEnc)
	return err
}

// Bump increments desired_generation for an existing resource and enqueues the change.
// Call it in the same transaction that updated the resource's columns.
func Bump(ctx context.Context, tx pgx.Tx, c Change) (int64, error) {
	table, err := tableFor(c.Kind)
	if err != nil {
		return 0, err
	}
	var gen int64
	err = tx.QueryRow(ctx,
		`UPDATE `+table+` SET desired_generation = desired_generation + 1
		 WHERE id = $1 RETURNING desired_generation`, c.ID).Scan(&gen)
	if err == pgx.ErrNoRows {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return gen, Enqueue(ctx, tx, c, gen)
}

// MarkDeleted tombstones a resource and enqueues the delete at a new generation.
func MarkDeleted(ctx context.Context, tx pgx.Tx, c Change) (int64, error) {
	table, err := tableFor(c.Kind)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE `+table+` SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL`, c.ID); err != nil {
		return 0, err
	}
	if c.Payload == nil {
		c.Payload = map[string]bool{"deleted": true}
	}
	return Bump(ctx, tx, c)
}

// Observe records the agent's observed generation and conditions, with fencing:
// it only moves observed_generation forward and never past desired_generation.
// It returns false when the report was stale (and ignored).
func (db *DB) Observe(ctx context.Context, k Kind, id string, gen int64, conditions json.RawMessage) (bool, error) {
	table, err := tableFor(k)
	if err != nil {
		return false, err
	}
	// nil conditions keep the stored ones (e.g. a STALE reply carries none).
	tag, err := db.Pool.Exec(ctx, `
		UPDATE `+table+`
		   SET observed_generation = $2, conditions = COALESCE($3::jsonb, conditions)
		 WHERE id = $1 AND observed_generation < $2 AND desired_generation >= $2`,
		id, gen, conditions)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// OutboxItem is one pending delivery.
type OutboxItem struct {
	ID         int64
	NodeID     string
	Kind       Kind
	ResourceID string
	Generation int64
	Payload    json.RawMessage
	SecretEnc  []byte
	Attempts   int
}

// Deliver sends one item to its node (internal/nodes implements it with gRPC).
type Deliver func(ctx context.Context, it OutboxItem) error

// DispatchOutbox claims up to limit due items for one node with FOR UPDATE SKIP LOCKED
// and calls deliver for each, while it holds the row locks. Several dispatchers (or
// several panel-api replicas) can run at once without double delivery. Each resource's
// changes go out in generation order. Delivered rows
// get delivered_at and lose their secret. Failed rows back off exponentially (capped at 5 min).
func (db *DB) DispatchOutbox(ctx context.Context, nodeID string, limit int, deliver Deliver) (int, error) {
	sent := 0
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, node_id, resource_kind, resource_id, generation, payload, secret_enc, attempts
			  FROM outbox o
			 WHERE node_id = $1 AND delivered_at IS NULL AND next_attempt_at <= now()
			   -- strictly in order per resource: a later generation waits for an earlier
			   -- undelivered one, so e.g. a queued password can't be skipped as stale
			   AND NOT EXISTS (SELECT 1 FROM outbox e
			                    WHERE e.resource_kind = o.resource_kind AND e.resource_id = o.resource_id
			                      AND e.delivered_at IS NULL AND e.id < o.id)
			 ORDER BY id
			 FOR UPDATE SKIP LOCKED
			 LIMIT $2`, nodeID, limit)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (OutboxItem, error) {
			var it OutboxItem
			var kind string
			err := r.Scan(&it.ID, &it.NodeID, &kind, &it.ResourceID, &it.Generation, &it.Payload, &it.SecretEnc, &it.Attempts)
			it.Kind = Kind(kind)
			return it, err
		})
		if err != nil {
			return err
		}
		for _, it := range items {
			if derr := deliver(ctx, it); derr != nil {
				backoff := min(time.Duration(1<<min(it.Attempts, 8))*time.Second, 5*time.Minute)
				if _, err := tx.Exec(ctx, `
					UPDATE outbox SET attempts = attempts + 1, last_error = $2,
					       next_attempt_at = now() + make_interval(secs => $3)
					 WHERE id = $1`, it.ID, derr.Error(), backoff.Seconds()); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at = now(), secret_enc = NULL, last_error = NULL WHERE id = $1`, it.ID); err != nil {
				return err
			}
			sent++
		}
		return nil
	})
	return sent, err
}

// NodesWithPendingOutbox lists ready nodes that have due outbox rows (for the periodic sweep).
func (db *DB) NodesWithPendingOutbox(ctx context.Context) ([]string, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT DISTINCT o.node_id::text FROM outbox o JOIN nodes n ON n.id = o.node_id
		 WHERE o.delivered_at IS NULL AND o.next_attempt_at <= now() AND n.status = 'ready'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
