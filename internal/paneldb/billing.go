package paneldb

// Billing integrations (Phase 3 slice 3). A billing system signs requests with its
// integration's key and can act only on accounts it created, found by its own service id.

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrNoNode: no node is ready to take new accounts.
	ErrNoNode = errors.New("paneldb: no node ready for new accounts")
	// ErrTerminated: the billing service's account was terminated.
	ErrTerminated = errors.New("paneldb: account terminated")
)

// BillingKinds are the billing systems an integration can be for.
var BillingKinds = []string{"fossbilling", "custom"}

// BillingKeyAAD binds a sealed billing key to its integration.
func BillingKeyAAD(integrationID string) []byte {
	return []byte("billing_integration:" + integrationID)
}

type BillingIntegration struct {
	ID, Kind, Name string
	AllowedIPs     []netip.Prefix
	Enabled        bool
	Services       int64
	LastUsedAt     *time.Time
	KeyRotatedAt   time.Time
	CreatedAt      time.Time
}

// AllowsIP reports whether ip may call as this integration (an empty list allows any).
func (b *BillingIntegration) AllowsIP(ip netip.Addr) bool {
	if len(b.AllowedIPs) == 0 {
		return true
	}
	for _, p := range b.AllowedIPs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

const billingCols = `b.id::text, b.kind, b.name, b.allowed_ips, b.enabled, b.last_used_at, b.key_rotated_at, b.created_at,
	(SELECT count(*) FROM billing_services s JOIN accounts a ON a.id = s.account_id
	  WHERE s.integration_id = b.id AND a.deleted_at IS NULL)`

func scanBilling(row pgx.Row, extra ...any) (BillingIntegration, error) {
	var b BillingIntegration
	dest := append([]any{&b.ID, &b.Kind, &b.Name, &b.AllowedIPs, &b.Enabled, &b.LastUsedAt, &b.KeyRotatedAt,
		&b.CreatedAt, &b.Services}, extra...)
	err := row.Scan(dest...)
	if err == pgx.ErrNoRows {
		err = ErrNotFound
	}
	return b, err
}

func (db *DB) ListBillingIntegrations(ctx context.Context) ([]BillingIntegration, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+billingCols+` FROM billing_integrations b ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (BillingIntegration, error) { return scanBilling(r) })
}

// BillingIntegrationKey returns an integration and its sealed key.
func (db *DB) BillingIntegrationKey(ctx context.Context, id string) (BillingIntegration, []byte, error) {
	if !reUUID.MatchString(id) {
		return BillingIntegration{}, nil, ErrNotFound
	}
	var key []byte
	b, err := scanBilling(db.Pool.QueryRow(ctx, `SELECT `+billingCols+`, b.hmac_key_enc FROM billing_integrations b WHERE b.id = $1`, id), &key)
	return b, key, err
}

// CreateBillingIntegration stores an integration with its key sealed to its id.
func (db *DB) CreateBillingIntegration(ctx context.Context, kind, name string, allowed []netip.Prefix, key []byte, seal Sealer) (string, error) {
	var id string
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO billing_integrations (kind, name, hmac_key_enc, allowed_ips)
			VALUES ($1, $2, '\x00', $3) RETURNING id::text`, kind, name, allowed).Scan(&id); err != nil {
			return mapConflict(err)
		}
		return setBillingKey(ctx, tx, id, key, seal)
	})
	return id, err
}

func setBillingKey(ctx context.Context, tx pgx.Tx, id string, key []byte, seal Sealer) error {
	enc, err := seal(key, BillingKeyAAD(id))
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE billing_integrations SET hmac_key_enc = $2, key_rotated_at = now() WHERE id = $1`, id, enc)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// RotateBillingKey replaces an integration's key; the old one stops working at once.
func (db *DB) RotateBillingKey(ctx context.Context, id string, key []byte, seal Sealer) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error { return setBillingKey(ctx, tx, id, key, seal) })
}

// UpdateBillingIntegration turns an integration on or off and sets its allowed addresses.
func (db *DB) UpdateBillingIntegration(ctx context.Context, id string, enabled bool, allowed []netip.Prefix) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	tag, err := db.Pool.Exec(ctx, `UPDATE billing_integrations SET enabled = $2, allowed_ips = $3 WHERE id = $1`, id, enabled, allowed)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// TouchBillingIntegration records use, at most once a minute.
func (db *DB) TouchBillingIntegration(ctx context.Context, id string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE billing_integrations SET last_used_at = now()
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}

// UseNonce records a request nonce; false means it was seen before (a replay).
func (db *DB) UseNonce(ctx context.Context, nonce []byte, ttl time.Duration) (bool, error) {
	tag, err := db.Pool.Exec(ctx, `INSERT INTO billing_nonces (sig_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		hashToken(string(nonce)), time.Now().Add(ttl))
	return tag.RowsAffected() == 1, err
}

// ───────────────────────────── services

// BillingAccount is the account linked to a billing service, or ErrNotFound when the
// integration never created one with that id. A terminated account is ErrTerminated.
func (db *DB) BillingAccount(ctx context.Context, integrationID, externalID string) (CustomerAccount, error) {
	var accountID, username string
	var deleted bool
	err := db.Pool.QueryRow(ctx, `
		SELECT a.id::text, p.username, a.deleted_at IS NOT NULL
		  FROM billing_services s JOIN accounts a ON a.id = s.account_id JOIN principals p ON p.id = a.principal_id
		 WHERE s.integration_id = $1 AND s.external_service_id = $2`, integrationID, externalID).Scan(&accountID, &username, &deleted)
	switch {
	case err == pgx.ErrNoRows:
		return CustomerAccount{}, ErrNotFound
	case err != nil:
		return CustomerAccount{}, err
	case deleted:
		return CustomerAccount{ID: accountID, Username: username, Status: "terminated"}, ErrTerminated
	}
	return db.AccountByID(ctx, AllAccounts, accountID)
}

// AccountBilling says which billing service an account belongs to ("" if none).
func (db *DB) AccountBilling(ctx context.Context, accountID string) (integration, externalID string, err error) {
	err = db.Pool.QueryRow(ctx, `
		SELECT b.name, s.external_service_id FROM billing_services s JOIN billing_integrations b ON b.id = s.integration_id
		 WHERE s.account_id = $1`, accountID).Scan(&integration, &externalID)
	if err == pgx.ErrNoRows {
		return "", "", nil
	}
	return integration, externalID, err
}

// ProvisionInput is a new account requested by a billing system.
type ProvisionInput struct {
	IntegrationID, ExternalID     string
	Username, Email, PasswordHash string
	Plan                          string // plan id, or name (case-insensitive)
	Node                          string // node hostname or id; "" picks the ready web node with fewest accounts
}

// ProvisionAccount creates an account for a billing service, or returns the one it made
// before (created false). The account and its service link are created together.
func (db *DB) ProvisionAccount(ctx context.Context, in ProvisionInput) (id string, created bool, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		// Serialize requests for the same service so a retry can't create two accounts.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 42))`,
			in.IntegrationID+"/"+in.ExternalID); err != nil {
			return err
		}
		var deleted bool
		err := tx.QueryRow(ctx, `
			SELECT a.id::text, a.deleted_at IS NOT NULL FROM billing_services s JOIN accounts a ON a.id = s.account_id
			 WHERE s.integration_id = $1 AND s.external_service_id = $2`, in.IntegrationID, in.ExternalID).Scan(&id, &deleted)
		if err == nil {
			if deleted {
				return ErrTerminated
			}
			return nil
		}
		if err != pgx.ErrNoRows {
			return err
		}
		planID, err := resolvePlan(ctx, tx, in.Plan)
		if err != nil {
			return err
		}
		nodeID, err := resolveNode(ctx, tx, in.Node)
		if err != nil {
			return err
		}
		id, _, err = createAccountTx(ctx, tx, AccountInput{Username: in.Username, Email: in.Email,
			PasswordHash: in.PasswordHash, PlanID: planID, NodeID: nodeID})
		if err != nil {
			return err
		}
		created = true
		_, err = tx.Exec(ctx, `INSERT INTO billing_services (integration_id, external_service_id, account_id) VALUES ($1, $2, $3)`,
			in.IntegrationID, in.ExternalID, id)
		return mapConflict(err)
	})
	return id, created, err
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PlanByName finds a plan's id by its id or name (case-insensitive).
func (db *DB) PlanByName(ctx context.Context, plan string) (string, error) {
	id, err := resolvePlan(ctx, db.Pool, plan)
	if errors.Is(err, ErrNoSuchPlan) {
		err = ErrNotFound
	}
	return id, err
}

// resolvePlan finds a plan by id or by name (case-insensitive).
func resolvePlan(ctx context.Context, tx queryRower, plan string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM plans
		WHERE ($1 ~ '^[0-9a-f-]{36}$' AND id::text = $1) OR lower(name) = lower($1)
		ORDER BY (id::text = $1) DESC LIMIT 1`, plan).Scan(&id)
	if err == pgx.ErrNoRows {
		return "", ErrNoSuchPlan
	}
	return id, err
}

// resolveNode finds a ready web node by id or hostname, or picks the least used one.
func resolveNode(ctx context.Context, tx pgx.Tx, node string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `
		SELECT n.id::text FROM nodes n
		 WHERE n.status = 'ready' AND 'web' = ANY(n.roles)
		   AND ($1 = '' OR n.id::text = $1 OR lower(n.hostname) = lower($1))
		 ORDER BY (SELECT count(*) FROM accounts a WHERE a.node_id = n.id AND a.deleted_at IS NULL), n.created_at
		 LIMIT 1`, node).Scan(&id)
	if err == pgx.ErrNoRows {
		return "", ErrNoNode
	}
	return id, err
}
