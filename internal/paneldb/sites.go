package paneldb

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	// ErrPlanLimit is returned when the account's plan does not allow another site.
	ErrPlanLimit = errors.New("paneldb: plan limit reached")
	// ErrNotInPlan is returned when the requested PHP version is not offered by the plan.
	ErrNotInPlan = errors.New("paneldb: not included in the plan")
)

// DomainPayload mirrors agent.proto DomainSpec (JSON form used in the outbox).
type DomainPayload struct {
	TenantResourceID string   `json:"tenant_resource_id"`
	UnixUID          int      `json:"unix_uid"`
	Name             string   `json:"name"`
	Aliases          []string `json:"aliases"`
	Docroot          string   `json:"docroot"`
	PHPVersion       string   `json:"php_version"`
	Varnish          bool     `json:"varnish"`
	HSTS             bool     `json:"hsts"`
	RedirectTo       string   `json:"redirect_to"`
	TLS              string   `json:"tls"`
	Suspended        bool     `json:"suspended"`
	WAF              string   `json:"waf,omitempty"`
	WAFExceptions    []int32  `json:"waf_exceptions,omitempty"`
	NginxRules       string   `json:"nginx_rules,omitempty"`
	Deleted          bool     `json:"deleted,omitempty"` // tombstone marker (see nodes.BuildApply)
}

type SiteInput struct {
	AccountID  string
	Name       string
	Aliases    []string
	Docroot    string // empty: public_html for the first site, sites/<name>/public after that
	PHPVersion string // empty: static site
	HSTS       bool
}

// CreateSite adds a site (a primary or addon domain) with its aliases and a pending
// certificate, and queues it for the account's node: one transaction.
func (db *DB) CreateSite(ctx context.Context, sc Scope, in SiteInput) (id string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		id, err = createSite(ctx, tx, sc, in)
		return err
	})
	return id, err
}

func createSite(ctx context.Context, tx pgx.Tx, sc Scope, in SiteInput) (id string, err error) {
	if !reUUID.MatchString(in.AccountID) {
		return "", ErrNotFound
	}
	var uid, maxDomains int
	var nodeID, status string
	var phpVersions []string
	// FOR UPDATE serializes concurrent creates for one account, so the limit check holds.
	err = tx.QueryRow(ctx, `
		SELECT a.unix_uid, a.node_id::text, a.status, pl.max_domains, pl.php_versions
		  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
		 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2)+`
		   FOR UPDATE OF a`, append([]any{in.AccountID}, sc.args()...)...).Scan(&uid, &nodeID, &status, &maxDomains, &phpVersions)
	if err == pgx.ErrNoRows {
		return id, ErrNotFound
	}
	if err != nil {
		return id, err
	}
	if err := notFrozen(ctx, tx, sc, "$1", in.AccountID); err != nil {
		return id, err
	}
	if in.PHPVersion != "" && !slices.Contains(phpVersions, in.PHPVersion) {
		return id, ErrNotInPlan
	}
	var count int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM domains
		 WHERE account_id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL`, in.AccountID).Scan(&count); err != nil {
		return id, err
	}
	if maxDomains > 0 && count >= maxDomains {
		return id, ErrPlanLimit
	}
	kind, docroot := "addon", in.Docroot
	if count == 0 {
		kind = "primary"
	}
	if docroot == "" {
		docroot = "public_html"
		if kind == "addon" {
			docroot = "sites/" + in.Name + "/public"
		}
	}
	var php *string
	if in.PHPVersion != "" {
		php = &in.PHPVersion
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO domains (account_id, name, kind, docroot, php_version, hsts)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`,
		in.AccountID, in.Name, kind, docroot, php, in.HSTS).Scan(&id); err != nil {
		return id, mapConflict(err)
	}
	for _, alias := range in.Aliases {
		if _, err := tx.Exec(ctx, `
			INSERT INTO domains (account_id, name, kind, parent_domain_id, docroot)
			VALUES ($1, $2, 'alias', $3, $4)`, in.AccountID, alias, id, docroot); err != nil {
			return id, mapConflict(err)
		}
	}
	sans := append([]string{in.Name}, in.Aliases...)
	if _, err := tx.Exec(ctx, `INSERT INTO certificates (domain_id, sans) VALUES ($1, $2)`, id, sans); err != nil {
		return id, err
	}
	accountID := in.AccountID
	return id, Enqueue(ctx, tx, Change{Kind: KindDomain, ID: id, NodeID: nodeID, Payload: DomainPayload{
		TenantResourceID: accountID, UnixUID: uid, Name: in.Name, Aliases: nonNil(in.Aliases),
		Docroot: docroot, PHPVersion: in.PHPVersion, HSTS: in.HSTS, TLS: "TLS_MODE_ACME_HTTP01",
		Suspended: status == "suspended",
	}}, 1)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// DeleteSite tombstones a site and its aliases and queues the removal for its node.
// Files under the tenant's home are kept; only the web server config goes. The domain's
// DNS zone goes too.
func (db *DB) DeleteSite(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var p DomainPayload
		var nodeID string
		var php *string
		if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", id); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			SELECT d.name, d.docroot, d.php_version, d.hsts, a.id::text, a.unix_uid, a.node_id::text,
			       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
			                  WHERE x.parent_domain_id = d.id AND x.deleted_at IS NULL), '{}')
			  FROM domains d JOIN accounts a ON a.id = d.account_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2)+`
			   FOR UPDATE OF d`, id, sc.all, sc.account, sc.reseller).
			Scan(&p.Name, &p.Docroot, &php, &p.HSTS, &p.TenantResourceID, &p.UnixUID, &nodeID, &p.Aliases)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if php != nil {
			p.PHPVersion = *php
		}
		p.TLS, p.Deleted, name = "TLS_MODE_ACME_HTTP01", true, p.Name
		if _, err := tx.Exec(ctx, `UPDATE domains SET deleted_at = now() WHERE parent_domain_id = $1 AND deleted_at IS NULL`, id); err != nil {
			return err
		}
		if _, err = MarkDeleted(ctx, tx, Change{Kind: KindDomain, ID: id, NodeID: nodeID, Payload: p}); err != nil {
			return err
		}
		if err := removeMailDomains(ctx, tx, "", id); err != nil {
			return err
		}
		return removeZones(ctx, tx, "", id)
	})
	return name, err
}

// SetSiteCache turns a site's Varnish cache on or off (nil: leave it as it is) and queues
// the site for its node, which also clears what Varnish holds for it. Turning it on also
// turns on the account's cache, if that was off.
func (db *DB) SetSiteCache(ctx context.Context, sc Scope, id string, on *bool) (name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var accountID string
		if name, accountID, err = changeSite(ctx, tx, sc, id, `varnish_enabled = coalesce($5, d.varnish_enabled)`, on); err != nil {
			return err
		}
		if on == nil || !*on {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE accounts SET varnish_enabled = true WHERE id = $1 AND NOT varnish_enabled`, accountID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return pushTenant(ctx, tx, accountID)
	})
	return name, err
}

// SetSiteFirewall sets a site's firewall mode (off, detect or on) and the Core Rule Set
// rules it leaves out, and queues the site.
func (db *DB) SetSiteFirewall(ctx context.Context, sc Scope, id, mode string, except []int32) (name string, err error) {
	if except == nil {
		except = []int32{}
	}
	return db.changeSite(ctx, sc, id, `waf_mode = $5, waf_exceptions = $6`, mode, except)
}

// changeSite updates one site in scope (set's arguments start at $5) and queues it.
func (db *DB) changeSite(ctx context.Context, sc Scope, id, set string, args ...any) (name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		name, _, err = changeSite(ctx, tx, sc, id, set, args...)
		return err
	})
	return name, err
}

func changeSite(ctx context.Context, tx pgx.Tx, sc Scope, id, set string, args ...any) (name, accountID string, err error) {
	if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", id); err != nil {
		return "", "", err
	}
	err = tx.QueryRow(ctx, `
		UPDATE domains d SET `+set+`
		 WHERE d.id = $1 AND d.kind IN ('primary','addon') AND d.deleted_at IS NULL
		   AND `+sc.where("d.account_id", 2)+`
		RETURNING d.name, d.account_id::text`, append([]any{id, sc.all, sc.account, sc.reseller}, args...)...).Scan(&name, &accountID)
	if err == pgx.ErrNoRows {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	return name, accountID, pushSite(ctx, tx, accountID, id, false)
}

// Site is one row of a sites list.
type Site struct {
	ID, Name, Docroot, PHPVersion, AccountID, Username, Node string
	Aliases                                                  []string
	UID                                                      int
	HSTS, Varnish                                            bool
	CacheProblem                                             string // why the node serves it without the cache
	WAF                                                      string // off, detect or on
	WAFExceptions                                            []int32
	WAFProblem                                               string // why the node serves it without the firewall
	WebServer                                                string // the account's: apache or nginx
	HasRules                                                 bool   // has Nginx rules of its own
	Problem                                                  string // why the node refused the site or its rules
	Desired, Observed                                        int64
	CertStatus, CertError                                    string
	CertNotAfter                                             *time.Time
	CreatedAt                                                time.Time
}

func (db *DB) ListSites(ctx context.Context, sc Scope) ([]Site, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT d.id::text, d.name, d.docroot, coalesce(d.php_version, ''), a.id::text, p.username, n.hostname,
		       coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM domains x
		                  WHERE x.parent_domain_id = d.id AND x.deleted_at IS NULL), '{}'),
		       a.unix_uid, d.hsts, d.varnish_enabled AND a.varnish_enabled,
		       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
		                  WHERE c->>'type' = 'Cache' AND c->>'status' = 'false' LIMIT 1), ''),
		       d.waf_mode, d.waf_exceptions,
		       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
		                  WHERE c->>'type' = 'Firewall' AND c->>'status' = 'false' LIMIT 1), ''),
		       a.web_server, d.nginx_rules <> '',
		       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
		                  WHERE c->>'type' IN ('Ready', 'Rules') AND c->>'status' = 'false' LIMIT 1), ''),
		       d.desired_generation, d.observed_generation,
		       coalesce(c.status, 'pending'), coalesce(c.last_error, ''), c.not_after, d.created_at
		  FROM domains d
		  JOIN accounts a ON a.id = d.account_id
		  JOIN principals p ON p.id = a.principal_id
		  JOIN nodes n ON n.id = a.node_id
		  LEFT JOIN LATERAL (SELECT status, last_error, not_after FROM certificates
		                      WHERE domain_id = d.id ORDER BY created_at DESC LIMIT 1) c ON true
		 WHERE d.kind IN ('primary','addon') AND d.deleted_at IS NULL
		   AND `+sc.where("d.account_id", 1)+`
		 ORDER BY d.created_at DESC`, sc.all, sc.account, sc.reseller)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Site, error) {
		var s Site
		err := r.Scan(&s.ID, &s.Name, &s.Docroot, &s.PHPVersion, &s.AccountID, &s.Username, &s.Node,
			&s.Aliases, &s.UID, &s.HSTS, &s.Varnish, &s.CacheProblem,
			&s.WAF, &s.WAFExceptions, &s.WAFProblem, &s.WebServer, &s.HasRules, &s.Problem, &s.Desired, &s.Observed,
			&s.CertStatus, &s.CertError, &s.CertNotAfter, &s.CreatedAt)
		return s, err
	})
}

// CertReport is one certificate state reported by a node (ListCertificates).
type CertReport struct {
	DomainID, State, Issuer, LastError string
	NotBefore, NotAfter                *time.Time
}

// SyncCertificates stores certificate states reported by nodeID. A node can only
// update certificates of domains whose account lives on that node.
func (db *DB) SyncCertificates(ctx context.Context, nodeID string, reports []CertReport) error {
	for _, r := range reports {
		if !reUUID.MatchString(r.DomainID) {
			continue // reported by the node: never trust its shape
		}
		switch r.State {
		case "pending", "issued", "failed":
		default:
			continue
		}
		issuer := r.Issuer
		if issuer != "letsencrypt" && issuer != "zerossl" && issuer != "custom" {
			issuer = "letsencrypt"
		}
		if _, err := db.Pool.Exec(ctx, `
			UPDATE certificates c
			   SET status = $3, issuer = $4, not_before = $5, not_after = $6, last_error = nullif($7, '')
			 WHERE c.id = (SELECT c2.id FROM certificates c2
			                 JOIN domains d ON d.id = c2.domain_id
			                 JOIN accounts a ON a.id = d.account_id
			                WHERE c2.domain_id = $1 AND a.node_id = $2
			                ORDER BY c2.created_at DESC LIMIT 1)
			   AND (c.status, c.issuer, c.not_before, c.not_after, coalesce(c.last_error, ''))
			       IS DISTINCT FROM ($3, $4, $5, $6, $7)`,
			r.DomainID, nodeID, r.State, issuer, r.NotBefore, r.NotAfter, r.LastError); err != nil {
			return err
		}
	}
	return nil
}
