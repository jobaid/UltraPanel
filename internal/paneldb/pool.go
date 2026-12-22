// Package paneldb is the control-plane data layer. ONLY cmd/panel-api may import it.
//
// Backend: Percona Distribution for PostgreSQL 19.0 via pgx/v5.
// Server-side requirements (see deploy/postgres): password_encryption = scram-sha-256,
// pg_hba "hostssl ... scram-sha-256" only, and TLS with a CA the API trusts.
package paneldb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound is returned when a row does not exist, is expired, or was already consumed.
var ErrNotFound = errors.New("paneldb: not found or expired")

type DB struct {
	Pool *pgxpool.Pool
}

// Open connects to PG. Plain-text TCP is refused: use sslmode=verify-full or a unix socket.
func Open(ctx context.Context, dsn string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("paneldb: parse dsn: %w", err)
	}
	cc := cfg.ConnConfig
	if !strings.HasPrefix(cc.Host, "/") && cc.TLSConfig == nil {
		return nil, errors.New("paneldb: refusing plaintext TCP connection; use sslmode=verify-full or a unix socket")
	}
	if len(cc.Fallbacks) > 0 {
		// sslmode=prefer/allow create a plaintext fallback; never allow downgrade.
		return nil, errors.New("paneldb: sslmode must be require/verify-ca/verify-full, not prefer/allow")
	}
	cc.RuntimeParams["application_name"] = "ultrapanel-api"
	if cfg.MaxConns < 8 {
		cfg.MaxConns = 20
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("paneldb: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("paneldb: ping: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func (db *DB) Close() { db.Pool.Close() }

// InTx runs fn in a transaction; it commits if fn returns nil, otherwise rolls back.
func (db *DB) InTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, db.Pool, fn)
}

// Notification channels raised by triggers in migrations/0001_init.sql.
const (
	ChannelOutbox = "outbox" // payload: node_id
	ChannelJobs   = "jobs"   // payload: job kind
)

// Listen holds one dedicated connection in LISTEN on channel and calls fn for every
// notification until ctx is cancelled. Callers must treat notifications as hints and
// still poll periodically: NOTIFYs are lost while the connection is being re-established.
func (db *DB) Listen(ctx context.Context, channel string, fn func(payload string)) error {
	if channel != ChannelOutbox && channel != ChannelJobs {
		return fmt.Errorf("paneldb: unknown channel %q", channel)
	}
	pooled, err := db.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// The connection gets session state (LISTEN), so take it out of the pool for good.
	conn := pooled.Hijack()
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{channel}.Sanitize()); err != nil {
		return err
	}
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		fn(n.Payload)
	}
}
