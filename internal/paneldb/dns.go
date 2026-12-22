package paneldb

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jobaid/UltraPanel/internal/dnszone"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
)

var (
	// ErrNoDNSNode: no node with the dns role is ready to be the primary.
	ErrNoDNSNode = errors.New("paneldb: no dns node is ready")
	// ErrNoNameservers: the panel has no name servers configured (ULTRAPANEL_NAMESERVERS).
	ErrNoNameservers = errors.New("paneldb: no name servers configured")
)

// DNSZone is one zone as lists and the zone page show it.
type DNSZone struct {
	ID, Name, DomainID, AccountID, Username, Node string
	// Problem is the node's message when it couldn't apply the zone ("" if none).
	Problem                   string
	Records                   int
	Serial, Desired, Observed int64
	CreatedAt                 time.Time
}

// DNSRecord is a stored record.
type DNSRecord struct {
	ID string
	dnszone.Record
}

// DNSZonePayload mirrors agent.proto DNSZoneSpec.
type DNSZonePayload struct {
	Origin  string           `json:"origin"`
	Serial  int64            `json:"serial"`
	Records []dnszone.Record `json:"records"`
	Deleted bool             `json:"deleted,omitempty"`
}

const zoneSelect = `
	SELECT z.id::text, d.name, d.id::text, a.id::text, p.username, n.hostname,
	       coalesce((SELECT c->>'message' FROM jsonb_array_elements(z.conditions) c
	                  WHERE c->>'status' = 'false' LIMIT 1), ''),
	       (SELECT count(*) FROM dns_records r WHERE r.zone_id = z.id),
	       z.serial, z.desired_generation, z.observed_generation, z.created_at
	  FROM dns_zones z JOIN domains d ON d.id = z.domain_id JOIN accounts a ON a.id = z.account_id
	  JOIN principals p ON p.id = a.principal_id JOIN nodes n ON n.id = z.node_id
	 WHERE z.deleted_at IS NULL`

func scanZone(r pgx.CollectableRow) (DNSZone, error) {
	var z DNSZone
	err := r.Scan(&z.ID, &z.Name, &z.DomainID, &z.AccountID, &z.Username, &z.Node, &z.Problem,
		&z.Records, &z.Serial, &z.Desired, &z.Observed, &z.CreatedAt)
	return z, err
}

func (db *DB) ListDNSZones(ctx context.Context, sc Scope) ([]DNSZone, error) {
	rows, err := db.Pool.Query(ctx, zoneSelect+` AND `+sc.where("z.account_id", 1)+` ORDER BY d.name`, sc.args()...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanZone)
}

// DNSZoneByID returns a zone the scope may see, with its records.
func (db *DB) DNSZoneByID(ctx context.Context, sc Scope, id string) (DNSZone, []DNSRecord, error) {
	if !reUUID.MatchString(id) {
		return DNSZone{}, nil, ErrNotFound
	}
	rows, err := db.Pool.Query(ctx, zoneSelect+` AND z.id = $1 AND `+sc.where("z.account_id", 2), append([]any{id}, sc.args()...)...)
	if err != nil {
		return DNSZone{}, nil, err
	}
	z, err := pgx.CollectExactlyOneRow(rows, scanZone)
	if err == pgx.ErrNoRows {
		return z, nil, ErrNotFound
	}
	if err != nil {
		return z, nil, err
	}
	rs, err := zoneRecords(ctx, db.Pool, id)
	return z, rs, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func zoneRecords(ctx context.Context, q querier, zoneID string) ([]DNSRecord, error) {
	rows, err := q.Query(ctx, `
		SELECT id::text, name, type, ttl, coalesce(priority, 0), content FROM dns_records
		 WHERE zone_id = $1 ORDER BY name <> '@', name, type, priority, content`, zoneID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DNSRecord, error) {
		var x DNSRecord
		err := r.Scan(&x.ID, &x.Name, &x.Type, &x.TTL, &x.Priority, &x.Content)
		return x, err
	})
}

func plain(rs []DNSRecord) []dnszone.Record {
	out := make([]dnszone.Record, len(rs))
	for i, r := range rs {
		out[i] = r.Record
	}
	return out
}

// CreateDNSZone adds a zone for a site's domain (a primary or addon domain), with NS
// records for the name servers and A/AAAA records for the account's server, and queues
// it for the primary DNS node: the node that already serves zones, else the oldest ready
// node with the dns role.
func (db *DB) CreateDNSZone(ctx context.Context, sc Scope, domainID string, nameservers []string) (id, name string, err error) {
	if !reUUID.MatchString(domainID) {
		return "", "", ErrNotFound
	}
	if len(nameservers) == 0 {
		return "", "", ErrNoNameservers
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var accountID string
		err := tx.QueryRow(ctx, `
			SELECT account_id::text FROM domains
			 WHERE id = $1 AND kind IN ('primary','addon') AND deleted_at IS NULL AND `+sc.where("account_id", 2),
			append([]any{domainID}, sc.args()...)...).Scan(&accountID)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		var www bool
		var v4, v6 *string
		err = tx.QueryRow(ctx, `
			SELECT d.name, EXISTS (SELECT 1 FROM domains x WHERE x.parent_domain_id = d.id
			                          AND x.name = 'www.' || d.name AND x.deleted_at IS NULL),
			       host(n.public_ipv4), host(n.public_ipv6)
			  FROM domains d JOIN accounts a ON a.id = d.account_id JOIN nodes n ON n.id = a.node_id
			 WHERE d.id = $1 AND d.deleted_at IS NULL FOR SHARE OF d`, domainID).Scan(&name, &www, &v4, &v6)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var nodeID string
		err = tx.QueryRow(ctx, `
			(SELECT node_id::text, 0 FROM dns_zones WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT 1)
			UNION ALL
			(SELECT id::text, 1 FROM nodes WHERE 'dns' = ANY(roles) AND status = 'ready' ORDER BY created_at LIMIT 1)
			ORDER BY 2 LIMIT 1`).Scan(&nodeID, new(int))
		if err == pgx.ErrNoRows {
			return ErrNoDNSNode
		}
		if err != nil {
			return err
		}

		var rs []dnszone.Record
		for _, ns := range nameservers {
			rs = append(rs, dnszone.Record{Name: "@", Type: "NS", Content: ns})
		}
		for _, ip := range []*string{v4, v6} {
			if ip == nil {
				continue
			}
			typ := map[bool]string{true: "AAAA", false: "A"}[strings.Contains(*ip, ":")]
			rs = append(rs, dnszone.Record{Name: "@", Type: typ, Content: *ip})
			if www {
				rs = append(rs, dnszone.Record{Name: "www", Type: typ, Content: *ip})
			}
		}
		var mailHost, sel string
		var key *string
		err = tx.QueryRow(ctx, `
			SELECT n.hostname, m.dkim_selector, m.dkim_public_key FROM mail_domains m JOIN nodes n ON n.id = m.mail_node_id
			 WHERE m.domain_id = $1 AND m.deleted_at IS NULL`, domainID).Scan(&mailHost, &sel, &key)
		if err == nil {
			rs = append(rs, mailcfg.Records(mailHost, sel, deref(key))...)
		} else if err != pgx.ErrNoRows {
			return err
		}
		for i := range rs {
			if rs[i], err = dnszone.Normalize(name, rs[i]); err != nil {
				return err
			}
		}
		if err := dnszone.Check(name, rs); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO dns_zones (account_id, domain_id, node_id) VALUES ($1, $2, $3) RETURNING id::text`,
			accountID, domainID, nodeID).Scan(&id); err != nil {
			return mapConflict(err)
		}
		for _, r := range rs {
			if err := insertRecord(ctx, tx, id, r); err != nil {
				return err
			}
		}
		c, err := zoneChange(ctx, tx, id)
		if err != nil {
			return err
		}
		return Enqueue(ctx, tx, c, 1)
	})
	return id, name, err
}

func insertRecord(ctx context.Context, tx pgx.Tx, zoneID string, r dnszone.Record) error {
	_, err := tx.Exec(ctx, `INSERT INTO dns_records (zone_id, name, type, ttl, priority, content) VALUES ($1, $2, $3, $4, $5, $6)`,
		zoneID, r.Name, r.Type, r.TTL, r.Priority, r.Content)
	return err
}

// zoneChange moves the zone's serial forward (YYYYMMDDnn, or +1 past that) and returns
// the change carrying the zone as it is now.
func zoneChange(ctx context.Context, tx pgx.Tx, id string) (Change, error) {
	c := Change{Kind: KindDNSZone, ID: id}
	var p DNSZonePayload
	err := tx.QueryRow(ctx, `
		UPDATE dns_zones z SET serial = greatest(z.serial + 1, to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD')::bigint * 100)
		  FROM domains d WHERE z.id = $1 AND d.id = z.domain_id
		RETURNING d.name || '.', z.serial, z.node_id::text`, id).Scan(&p.Origin, &p.Serial, &c.NodeID)
	if err != nil {
		return c, err
	}
	rs, err := zoneRecords(ctx, tx, id)
	p.Records = plain(rs)
	c.Payload = p
	return c, err
}

// lockZone locks a live zone the scope may change, and its account; it returns the
// zone's name.
func lockZone(ctx context.Context, tx pgx.Tx, sc Scope, id string) (string, error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	var accountID, origin string
	err := tx.QueryRow(ctx, `SELECT account_id::text FROM dns_zones WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("account_id", 2),
		append([]any{id}, sc.args()...)...).Scan(&accountID)
	if err == pgx.ErrNoRows {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
		return "", err
	} else if status == "terminating" {
		return "", ErrNotFound
	}
	err = tx.QueryRow(ctx, `
		SELECT d.name FROM dns_zones z JOIN domains d ON d.id = z.domain_id
		 WHERE z.id = $1 AND z.deleted_at IS NULL FOR UPDATE OF z`, id).Scan(&origin)
	if err == pgx.ErrNoRows {
		return "", ErrNotFound
	}
	return origin, err
}

// AddDNSRecord checks rec against the whole zone, stores it and queues the zone. It
// returns the record as stored (normalized). Errors of type dnszone.Error are for the user.
func (db *DB) AddDNSRecord(ctx context.Context, sc Scope, zoneID string, rec dnszone.Record) (dnszone.Record, error) {
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		origin, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		if rec, err = dnszone.Normalize(origin, rec); err != nil {
			return err
		}
		rs, err := zoneRecords(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := dnszone.Check(origin, append(plain(rs), rec)); err != nil {
			return err
		}
		if err := insertRecord(ctx, tx, zoneID, rec); err != nil {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return rec, err
}

// DeleteDNSRecord removes a record (unless the zone would then be invalid, e.g. without
// name servers) and queues the zone.
func (db *DB) DeleteDNSRecord(ctx context.Context, sc Scope, zoneID, recordID string) (dnszone.Record, error) {
	var rec dnszone.Record
	if !reUUID.MatchString(recordID) {
		return rec, ErrNotFound
	}
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		origin, err := lockZone(ctx, tx, sc, zoneID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			DELETE FROM dns_records WHERE id = $2 AND zone_id = $1
			RETURNING name, type, ttl, coalesce(priority, 0), content`, zoneID, recordID).
			Scan(&rec.Name, &rec.Type, &rec.TTL, &rec.Priority, &rec.Content)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := dnszone.Check(origin, c.Payload.(DNSZonePayload).Records); err != nil {
			return err
		}
		_, err = Bump(ctx, tx, c)
		return err
	})
	return rec, err
}

// DeleteDNSZone removes a zone: the node stops serving it and drops it from the catalog,
// so the secondaries drop it too.
func (db *DB) DeleteDNSZone(ctx context.Context, sc Scope, id string) (name string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if name, err = lockZone(ctx, tx, sc, id); err != nil {
			return err
		}
		return removeZone(ctx, tx, id)
	})
	return name, err
}

func removeZone(ctx context.Context, tx pgx.Tx, id string) error {
	c, err := zoneChange(ctx, tx, id)
	if err != nil {
		return err
	}
	p := c.Payload.(DNSZonePayload)
	p.Deleted = true
	c.Payload = p
	_, err = MarkDeleted(ctx, tx, c)
	return err
}

// removeZones removes the live zones of an account or of a domain (pass "" for the other).
func removeZones(ctx context.Context, tx pgx.Tx, accountID, domainID string) error {
	rows, err := tx.Query(ctx, `
		SELECT id::text FROM dns_zones
		 WHERE deleted_at IS NULL AND (account_id::text = $1 OR domain_id::text = $2) ORDER BY id`, accountID, domainID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := removeZone(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// SetNodeAddresses sets the public addresses new DNS zones point to ("" clears one).
// The caller checks that v4 and v6 are addresses of that family.
func (db *DB) SetNodeAddresses(ctx context.Context, id, v4, v6 string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	tag, err := db.Pool.Exec(ctx, `
		UPDATE nodes SET public_ipv4 = nullif($2, '')::inet, public_ipv6 = nullif($3, '')::inet
		 WHERE id = $1 AND status <> 'retired'`, id, v4, v6)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}
