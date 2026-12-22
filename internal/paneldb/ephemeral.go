package paneldb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// Ephemeral state lives in UNLOGGED tables: no WAL, and truncated after a crash.
// Losing it only means users log in again or retry a challenge, so it's the right
// trade-off instead of running Redis.
//
// Secrets (session ids, link tokens) are random 256-bit values given to the client.
// Only their SHA-256 is stored, so a DB read leak can't be replayed.

func newToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// ───────────────────────────── WebAuthn challenges (single use)

// PutChallenge stores go-webauthn SessionData for one ceremony. principalID may be ""
// for discoverable (username-less) login.
func (db *DB) PutChallenge(ctx context.Context, principalID, purpose string, sessionData json.RawMessage, ttl time.Duration) (string, error) {
	var id string
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO webauthn_challenges (principal_id, purpose, session_data, expires_at)
		VALUES (NULLIF($1, '')::uuid, $2, $3, $4) RETURNING id::text`,
		principalID, purpose, sessionData, time.Now().Add(ttl)).Scan(&id)
	return id, err
}

// TakeChallenge atomically deletes and returns a challenge, so it can be used at most once.
func (db *DB) TakeChallenge(ctx context.Context, id, purpose string) (principalID string, sessionData json.RawMessage, err error) {
	err = db.Pool.QueryRow(ctx, `
		DELETE FROM webauthn_challenges
		 WHERE id = $1 AND purpose = $2 AND expires_at > now()
		RETURNING coalesce(principal_id::text, ''), session_data`, id, purpose).Scan(&principalID, &sessionData)
	if err == pgx.ErrNoRows {
		return "", nil, ErrNotFound
	}
	return principalID, sessionData, err
}

// ───────────────────────────── temporary links (SSO, downloads, resets; single use)

func (db *DB) CreateTempLink(ctx context.Context, purpose, principalID string, target any, ttl time.Duration) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	t, err := json.Marshal(target)
	if err != nil {
		return "", fmt.Errorf("paneldb: encode target: %w", err)
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO temp_links (token_hash, purpose, principal_id, target, expires_at)
		VALUES ($1, $2, NULLIF($3, '')::uuid, $4, $5)`,
		hash, purpose, principalID, t, time.Now().Add(ttl))
	return token, err
}

// ConsumeTempLink marks a link used and returns its subject and target. A second call fails.
func (db *DB) ConsumeTempLink(ctx context.Context, token, purpose string) (principalID string, target json.RawMessage, err error) {
	err = db.Pool.QueryRow(ctx, `
		UPDATE temp_links SET used_at = now()
		 WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now()
		RETURNING coalesce(principal_id::text, ''), target`, hashToken(token), purpose).Scan(&principalID, &target)
	if err == pgx.ErrNoRows {
		return "", nil, ErrNotFound
	}
	return principalID, target, err
}

// ───────────────────────────── sessions

type SessionOpts struct {
	Idle, Absolute time.Duration
	IP             netip.Addr
	UserAgent      string
	MFAPassed      bool
	Impersonator   string // admin principal id when "log in as user"
	ViaLink        bool   // opened from a billing login link: never a recent sign-in
}

// CreateSession returns the opaque cookie value. Only its hash is stored.
func (db *DB) CreateSession(ctx context.Context, principalID string, o SessionOpts) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	now := time.Now()
	var ip *netip.Addr
	if o.IP.IsValid() {
		ip = &o.IP
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO sessions (id_hash, principal_id, impersonator_id, mfa_passed, ip, user_agent,
		                      idle_expires_at, absolute_expires_at, via_link)
		VALUES ($1, $2, NULLIF($3, '')::uuid, $4, $5, $6, $7, $8, $9)`,
		hash, principalID, o.Impersonator, o.MFAPassed, ip, o.UserAgent,
		now.Add(o.Idle), now.Add(o.Absolute), o.ViaLink)
	return token, err
}

type Session struct {
	PrincipalID  string
	Impersonator string
	MFAPassed    bool
	CreatedAt    time.Time // when the user signed in
	ViaLink      bool
}

// TouchSession validates a cookie and slides its idle expiry (capped by the absolute expiry).
func (db *DB) TouchSession(ctx context.Context, token string, idle time.Duration) (Session, error) {
	var s Session
	err := db.Pool.QueryRow(ctx, `
		UPDATE sessions
		   SET last_seen_at = now(), idle_expires_at = least($2, absolute_expires_at)
		 WHERE id_hash = $1 AND idle_expires_at > now() AND absolute_expires_at > now()
		RETURNING principal_id::text, coalesce(impersonator_id::text, ''), mfa_passed, created_at, via_link`,
		hashToken(token), time.Now().Add(idle)).Scan(&s.PrincipalID, &s.Impersonator, &s.MFAPassed, &s.CreatedAt, &s.ViaLink)
	if err == pgx.ErrNoRows {
		return s, ErrNotFound
	}
	return s, err
}

func (db *DB) DeleteSession(ctx context.Context, token string) error {
	_, err := db.Pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hashToken(token))
	return err
}

// RevokeAllSessions logs a principal out everywhere (password change, admin action).
func (db *DB) RevokeAllSessions(ctx context.Context, principalID string) (int64, error) {
	tag, err := db.Pool.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1`, principalID)
	return tag.RowsAffected(), err
}

// RevokeOtherSessions logs a principal out everywhere except the session keepToken.
func (db *DB) RevokeOtherSessions(ctx context.Context, principalID, keepToken string) (int64, error) {
	tag, err := db.Pool.Exec(ctx, `DELETE FROM sessions WHERE principal_id = $1 AND id_hash <> $2`,
		principalID, hashToken(keepToken))
	return tag.RowsAffected(), err
}

// ───────────────────────────── janitor

// PurgeExpired removes expired ephemeral rows. panel-api runs it every minute.
func (db *DB) PurgeExpired(ctx context.Context) (int64, error) {
	stmts := []string{
		`DELETE FROM sessions WHERE idle_expires_at <= now() OR absolute_expires_at <= now()`,
		`DELETE FROM webauthn_challenges WHERE expires_at <= now()`,
		`DELETE FROM temp_links WHERE expires_at <= now() OR used_at < now() - interval '1 hour'`,
		`DELETE FROM node_join_tokens WHERE expires_at <= now()`,
		`DELETE FROM rate_limits WHERE window_end <= now()`,
		`DELETE FROM billing_nonces WHERE expires_at <= now()`,
	}
	var total int64
	for _, q := range stmts {
		tag, err := db.Pool.Exec(ctx, q)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
