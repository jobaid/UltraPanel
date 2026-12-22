package paneldb

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnrolledNode is what the dispatcher needs to dial a node.
type EnrolledNode struct {
	ID, Hostname, Endpoint, Status string
}

// EnrollResult describes a node whose join token was just redeemed.
type EnrollResult struct {
	NodeID, Hostname string
	Roles            []string
}

// SignFunc issues the node certificate; it returns the cert serial and expiry.
type SignFunc func(nodeID string) (serial string, notAfter time.Time, err error)

// EnrollNode redeems a single-use join token and records the issued certificate,
// atomically: if signing fails the token stays unused.
func (db *DB) EnrollNode(ctx context.Context, tokenSecret, agentVersion string, sign SignFunc) (EnrollResult, error) {
	var res EnrollResult
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE node_join_tokens SET used_at = now()
			 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
			RETURNING node_id::text, roles`, hashToken(tokenSecret)).Scan(&res.NodeID, &res.Roles)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		serial, notAfter, err := sign(res.NodeID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			UPDATE nodes SET cert_serial = $2, cert_not_after = $3, agent_version = $4, status = 'enrolling'
			 WHERE id = $1 AND status <> 'retired'
			RETURNING hostname`, res.NodeID, serial, notAfter, agentVersion).Scan(&res.Hostname)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		return err
	})
	return res, err
}

// EnrolledNodes lists nodes that hold a certificate and can be dialed.
func (db *DB) EnrolledNodes(ctx context.Context) ([]EnrolledNode, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, hostname, grpc_endpoint, status FROM nodes
		 WHERE cert_serial IS NOT NULL AND status <> 'retired'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (EnrolledNode, error) {
		var n EnrolledNode
		return n, r.Scan(&n.ID, &n.Hostname, &n.Endpoint, &n.Status)
	})
}

// NodeFacts is reported by the agent's GetNodeInfo.
type NodeFacts struct {
	AgentVersion, OSRelease string
	Capacity                map[string]any
}

// NodeSeen records a successful heartbeat. It returns true if the node just became ready.
func (db *DB) NodeSeen(ctx context.Context, id string, f NodeFacts) (bool, error) {
	capacity, _ := json.Marshal(f.Capacity)
	var prev string
	// The CTE reads the row as it was before this statement's update.
	err := db.Pool.QueryRow(ctx, `
		WITH old AS (SELECT status FROM nodes WHERE id = $1)
		UPDATE nodes SET status = CASE WHEN status = 'draining' THEN 'draining' ELSE 'ready' END,
		       last_seen_at = now(), agent_version = $2, os_release = $3, capacity = $4
		 WHERE id = $1
		RETURNING (SELECT status FROM old)`, id, f.AgentVersion, f.OSRelease, capacity).Scan(&prev)
	return prev != "ready" && prev != "draining", err
}

// NodeUnreachable marks a previously ready node offline. Enrolling nodes stay enrolling.
func (db *DB) NodeUnreachable(ctx context.Context, id string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE nodes SET status = 'offline' WHERE id = $1 AND status = 'ready'`, id)
	return err
}

// SetConditions stores conditions without moving observed_generation (used when a node
// rejects a spec: the generation was not applied, but the admin must see why).
func (db *DB) SetConditions(ctx context.Context, k Kind, id string, conditions json.RawMessage) error {
	table, err := tableFor(k)
	if err != nil {
		return err
	}
	_, err = db.Pool.Exec(ctx, `UPDATE `+table+` SET conditions = $2 WHERE id = $1`, id, conditions)
	return err
}

// MarkAccountActive moves a newly provisioned account to 'active' once its node converged it.
func (db *DB) MarkAccountActive(ctx context.Context, id string) (bool, error) {
	tag, err := db.Pool.Exec(ctx, `UPDATE accounts SET status = 'active' WHERE id = $1 AND status = 'provisioning'`, id)
	return tag.RowsAffected() == 1, err
}
