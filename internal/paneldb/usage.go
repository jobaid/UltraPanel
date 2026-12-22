package paneldb

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// UsageKeep is how long samples are kept.
const UsageKeep = 8 * 24 * time.Hour

// UsageReport is what a node measured for one tenant (agent UsageSample).
type UsageReport struct {
	UID                                    uint32
	Disk, Inodes, DB, Memory, CPUUsecTotal uint64
}

// RecordUsage stores the reports of a node taken at at: one sample per account the node
// hosts (an account that moved away isn't recorded from its old node). Samples older than
// UsageKeep are removed. It returns how many were stored.
func (db *DB) RecordUsage(ctx context.Context, nodeID string, at time.Time, reports []UsageReport) (int, error) {
	n := len(reports)
	uids, disk, inodes, dbs, mem, cpu := make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n)
	clamp := func(v uint64) int64 { return int64(min(v, math.MaxInt64)) }
	for i, r := range reports {
		uids[i], disk[i], inodes[i], dbs[i], mem[i], cpu[i] = int64(r.UID), clamp(r.Disk), clamp(r.Inodes), clamp(r.DB), clamp(r.Memory), clamp(r.CPUUsecTotal)
	}
	var stored int64
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO usage_samples (account_id, node_id, taken_at, disk_bytes, inodes, db_bytes, memory_bytes, cpu_usec)
			SELECT a.id, a.node_id, $2, r.disk, r.inodes, r.db, r.mem, r.cpu
			  FROM unnest($3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[], $8::bigint[]) AS r(uid, disk, inodes, db, mem, cpu)
			  JOIN accounts a ON a.unix_uid = r.uid AND a.node_id = $1::uuid AND a.deleted_at IS NULL
			ON CONFLICT DO NOTHING`, nodeID, at, uids, disk, inodes, dbs, mem, cpu)
		if err != nil {
			return err
		}
		stored = tag.RowsAffected()
		_, err = tx.Exec(ctx, `DELETE FROM usage_samples WHERE taken_at < $1`, at.Add(-UsageKeep))
		return err
	})
	return int(stored), err
}

// Usage is an account's latest sample, with CPU time and peak memory over the 24 hours
// before it.
type Usage struct {
	At                                 time.Time
	DiskBytes, Inodes, DBBytes, Memory int64
	CPUSeconds24h                      float64
	PeakMemory24h                      int64
}

// CorePercent is the 24-hour CPU time as a share of one core.
func (u *Usage) CorePercent() float64 { return u.CPUSeconds24h / 864 }

// AccountUsage is the usage of an account sc may see; nil if it hasn't been measured.
func (db *DB) AccountUsage(ctx context.Context, sc Scope, accountID string) (*Usage, error) {
	if !reUUID.MatchString(accountID) {
		return nil, ErrNotFound
	}
	var u Usage
	var cpuUsec int64
	err := db.Pool.QueryRow(ctx, `
		WITH latest AS (
			SELECT s.* FROM usage_samples s JOIN accounts a ON a.id = s.account_id
			 WHERE s.account_id = $1 AND `+sc.where("a.id", 2)+`
			 ORDER BY s.taken_at DESC LIMIT 1),
		day AS (
			SELECT s.cpu_usec, s.memory_bytes, lag(s.cpu_usec) OVER (ORDER BY s.taken_at) AS prev
			  FROM usage_samples s, latest l
			 WHERE s.account_id = l.account_id AND s.taken_at > l.taken_at - interval '24 hours' AND s.taken_at <= l.taken_at)
		SELECT l.taken_at, l.disk_bytes, l.inodes, l.db_bytes, l.memory_bytes,
		       -- a counter that went down was restarted: what it counted since is the new value
		       (SELECT coalesce(sum(CASE WHEN prev IS NULL THEN 0 WHEN cpu_usec >= prev THEN cpu_usec - prev ELSE cpu_usec END), 0)::bigint FROM day),
		       (SELECT coalesce(max(memory_bytes), 0) FROM day)
		  FROM latest l`, append([]any{accountID}, sc.args()...)...).
		Scan(&u.At, &u.DiskBytes, &u.Inodes, &u.DBBytes, &u.Memory, &cpuUsec, &u.PeakMemory24h)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	u.CPUSeconds24h = float64(cpuUsec) / 1e6
	return &u, err
}
