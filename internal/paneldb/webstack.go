package paneldb

// The web stack an account chose (ADR-033): its origin web server, Varnish, Redis, and
// each site's own Nginx rules. Callers validate values (internal/webstack); the database
// enforces the enums and ranges once more.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// VarnishPayload, RedisPayload and PHPPayload mirror agent.proto's VarnishSpec, RedisSpec
// and PHPSpec (JSON form used in the outbox).
type VarnishPayload struct {
	Enabled       bool     `json:"enabled"`
	Preset        string   `json:"preset"` // none, wordpress or drupal11
	TTL           int      `json:"default_ttl_seconds"`
	BypassPaths   []string `json:"bypass_paths"`
	BypassCookies []string `json:"bypass_cookies"`
}

type RedisPayload struct {
	Enabled  bool `json:"enabled"`
	MemoryMB int  `json:"max_memory_mb"`
}

type PHPPayload struct {
	MaxChildren int `json:"max_children"`
	UploadMB    int `json:"max_upload_mb"`
}

// Condition is one state a node reported for a resource.
type Condition struct {
	Type    string `json:"type"`
	Status  bool   `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// WebSettings is an account's web stack as its settings page shows it.
type WebSettings struct {
	Username, NodeID, WebServer string
	Varnish                     VarnishPayload
	Redis                       RedisPayload
	RedisMaxMB                  int // the plan's limit
	UploadMB                    int
	Conditions                  []Condition // what the node last reported for the account
	Desired, Observed           int64
	// Retrying is why the node couldn't apply the newest change of the account or one of its
	// sites yet ("" if it could). It is written for the provider: it may name files.
	Retrying string
}

// Problem is the message of a condition the node reported as not met ("" if none).
func (w WebSettings) Problem(typ string) string {
	for _, c := range w.Conditions {
		if c.Type == typ && !c.Status {
			return c.Message
		}
	}
	return ""
}

// WebSettings returns the web stack settings of an account the scope may see.
func (db *DB) WebSettings(ctx context.Context, sc Scope, accountID string) (WebSettings, error) {
	var w WebSettings
	if !reUUID.MatchString(accountID) {
		return w, ErrNotFound
	}
	var conds []byte
	err := db.Pool.QueryRow(ctx, `
		SELECT p.username, a.node_id::text, a.web_server, a.varnish_enabled, a.varnish_preset, a.varnish_ttl_seconds, a.varnish_bypass_paths,
		       a.varnish_bypass_cookies, a.redis_enabled, least(a.redis_memory_mb, pl.redis_max_mb), pl.redis_max_mb, pl.max_upload_mb, a.conditions,
		       a.desired_generation, a.observed_generation,
		       coalesce((SELECT o.last_error FROM outbox o WHERE o.delivered_at IS NULL AND o.last_error IS NOT NULL
		                    AND (o.resource_id = a.id OR o.resource_id IN (SELECT d.id FROM domains d WHERE d.account_id = a.id))
		                  ORDER BY o.id DESC LIMIT 1), '')
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id JOIN principals p ON p.id = a.principal_id
		 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2), append([]any{accountID}, sc.args()...)...).
		Scan(&w.Username, &w.NodeID, &w.WebServer, &w.Varnish.Enabled, &w.Varnish.Preset, &w.Varnish.TTL, &w.Varnish.BypassPaths,
			&w.Varnish.BypassCookies, &w.Redis.Enabled, &w.Redis.MemoryMB, &w.RedisMaxMB, &w.UploadMB, &conds,
			&w.Desired, &w.Observed, &w.Retrying)
	if err == pgx.ErrNoRows {
		return w, ErrNotFound
	}
	if err != nil {
		return w, err
	}
	return w, json.Unmarshal(conds, &w.Conditions)
}

// SetWebServer switches the account's origin web server ("apache" or "nginx").
func (db *DB) SetWebServer(ctx context.Context, sc Scope, accountID, server string) error {
	return db.changeWeb(ctx, sc, accountID, `web_server = $2`, server)
}

// SetVarnish saves the account's cache settings. Turning the cache on when none of the
// account's sites uses it yet turns it on for all of them.
func (db *DB) SetVarnish(ctx context.Context, sc Scope, accountID string, v VarnishPayload) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE domains SET varnish_enabled = true
			 WHERE $2 AND account_id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL
			   AND NOT (SELECT a.varnish_enabled FROM accounts a WHERE a.id = $1)
			   AND NOT EXISTS (SELECT 1 FROM domains d WHERE d.account_id = $1 AND d.varnish_enabled AND d.deleted_at IS NULL)`,
			accountID, v.Enabled); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE accounts SET varnish_enabled = $2, varnish_preset = $3, varnish_ttl_seconds = $4,
			       varnish_bypass_paths = $5, varnish_bypass_cookies = $6
			 WHERE id = $1`, accountID, v.Enabled, v.Preset, v.TTL, nonNil(v.BypassPaths), nonNil(v.BypassCookies)); err != nil {
			return err
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// SetRedis turns the account's Redis on or off and sets its memory. ErrPlanLimit: more
// memory than the plan allows.
func (db *DB) SetRedis(ctx context.Context, sc Scope, accountID string, r RedisPayload) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE accounts a SET redis_enabled = $2, redis_memory_mb = $3
			  FROM plans pl WHERE a.id = $1 AND pl.id = a.plan_id AND $3 <= pl.redis_max_mb`, accountID, r.Enabled, r.MemoryMB)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrPlanLimit
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// changeWeb updates one account in scope (set's arguments start at $2) and queues it.
func (db *DB) changeWeb(ctx context.Context, sc Scope, accountID, set string, args ...any) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET `+set+` WHERE id = $1`, append([]any{accountID}, args...)...); err != nil {
			return err
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// pushWeb queues the account and its sites, so that each site's reported state is fresh too.
func pushWeb(ctx context.Context, tx pgx.Tx, accountID string) error {
	if err := pushTenant(ctx, tx, accountID); err != nil {
		return err
	}
	return pushSites(ctx, tx, accountID, false)
}

// SetSiteRules saves a site's own Nginx rules, already validated, and queues the site.
func (db *DB) SetSiteRules(ctx context.Context, sc Scope, id, rules string) (name string, err error) {
	return db.changeSite(ctx, sc, id, `nginx_rules = $5`, rules)
}

// SiteRules is what the rules page needs to know about one site.
type SiteRules struct {
	ID, Name, AccountID, WebServer, Rules string
	PHP                                   bool
	UploadMB                              int
	Problem                               string // why the node refused the rules
	Desired, Observed                     int64
}

func (db *DB) SiteRules(ctx context.Context, sc Scope, id string) (SiteRules, error) {
	r := SiteRules{ID: id}
	if !reUUID.MatchString(id) {
		return r, ErrNotFound
	}
	err := db.Pool.QueryRow(ctx, `
		SELECT d.name, d.account_id::text, a.web_server, d.nginx_rules, d.php_version IS NOT NULL, pl.max_upload_mb,
		       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
		                  WHERE c->>'type' IN ('Rules', 'Ready') AND c->>'status' = 'false' LIMIT 1), ''),
		       d.desired_generation, d.observed_generation
		  FROM domains d JOIN accounts a ON a.id = d.account_id JOIN plans pl ON pl.id = a.plan_id
		 WHERE d.id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2),
		append([]any{id}, sc.args()...)...).
		Scan(&r.Name, &r.AccountID, &r.WebServer, &r.Rules, &r.PHP, &r.UploadMB, &r.Problem, &r.Desired, &r.Observed)
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

// VarnishTokenAAD is the context an account's purge token is sealed for.
func VarnishTokenAAD(accountID string) []byte { return []byte("account:varnish-token:" + accountID) }

// VarnishToken returns the account's sealed purge token, making one (32 random bytes, as
// hex) the first time. Only the dispatcher opens it.
func (db *DB) VarnishToken(ctx context.Context, accountID string, seal func(plaintext, aad []byte) ([]byte, error)) ([]byte, error) {
	const read = `SELECT varnish_token_enc FROM accounts WHERE id = $1`
	var enc []byte
	if err := db.Pool.QueryRow(ctx, read, accountID).Scan(&enc); err != nil || enc != nil {
		return enc, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	enc, err := seal([]byte(hex.EncodeToString(raw)), VarnishTokenAAD(accountID))
	if err != nil {
		return nil, err
	}
	// Two dispatchers may race: the first one's token stays.
	if _, err := db.Pool.Exec(ctx, `UPDATE accounts SET varnish_token_enc = $2 WHERE id = $1 AND varnish_token_enc IS NULL`, accountID, enc); err != nil {
		return nil, err
	}
	err = db.Pool.QueryRow(ctx, read, accountID).Scan(&enc)
	return enc, err
}

// pushEveryAccount queues every account and its sites again, for a migration that gives
// the nodes settings they didn't have.
func pushEveryAccount(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM accounts WHERE deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := pushWeb(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}
