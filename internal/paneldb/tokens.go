package paneldb

// API tokens: "op_<id>_<secret>". The id (a UUID written as 32 hex digits) finds the row;
// the secret (32 random bytes, base64url) is checked against its SHA-256 hash.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxTokens is how many live (not revoked) tokens one principal may have.
const MaxTokens = 20

var (
	// ErrTooManyTokens: the principal already has MaxTokens live tokens.
	ErrTooManyTokens = errors.New("paneldb: too many API tokens")
	// ErrBadToken: the token is malformed, unknown, revoked, expired or void.
	ErrBadToken = errors.New("paneldb: invalid API token")
)

// Token modes, weakest first. read: GET only; modify: also create and change;
// full: also delete, terminate and new passwords.
var TokenModes = []string{"read", "modify", "full"}

// Token scopes. Customers can hold domains and databases; accounts and plans are
// for administrators.
var (
	TokenScopes      = []string{"domains", "databases", "accounts", "plans"}
	AdminOnlyScopes  = []string{"accounts", "plans"}
	reToken          = regexp.MustCompile(`^op_([0-9a-f]{32})_([A-Za-z0-9_-]{43})$`)
	tokenSecretBytes = 32
)

// APIToken is a token's metadata (never its secret).
type APIToken struct {
	ID, Name, Mode        string
	Scopes                []string
	ExpiresAt, LastUsedAt *time.Time
	CreatedAt             time.Time
}

// Expired reports whether the token is past its expiry.
func (t APIToken) Expired() bool { return t.ExpiresAt != nil && !t.ExpiresAt.After(time.Now()) }

// NewTokenSecret returns a random secret and its SHA-256 hash.
func NewTokenSecret() (secret string, hash []byte) {
	b := make([]byte, tokenSecretBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand doesn't fail on supported platforms
	}
	secret = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(secret))
	return secret, h[:]
}

// FormatToken joins a token id and secret into the string the client sends.
func FormatToken(id, secret string) string {
	return "op_" + strings.ReplaceAll(id, "-", "") + "_" + secret
}

// ParseToken splits a token string into its id (UUID form) and secret.
func ParseToken(token string) (id, secret string, ok bool) {
	m := reToken.FindStringSubmatch(token)
	if m == nil {
		return "", "", false
	}
	h := m[1]
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], m[2], true
}

// CreateToken stores a new token for a principal and returns its id.
func (db *DB) CreateToken(ctx context.Context, principalID, name, mode string, scopes []string, expires *time.Time, hash []byte) (string, error) {
	var id string
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		// Lock the principal so concurrent creates can't pass the cap together.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM principals WHERE id = $1 FOR UPDATE`, principalID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE principal_id = $1 AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > now())`, principalID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxTokens {
			return ErrTooManyTokens
		}
		return tx.QueryRow(ctx, `
			INSERT INTO api_tokens (principal_id, name, token_hash, scopes, mode, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`,
			principalID, name, hash, scopes, mode, expires).Scan(&id)
	})
	return id, err
}

// ListTokens lists a principal's tokens that aren't revoked (expired ones included, so
// the owner sees why one stopped working).
func (db *DB) ListTokens(ctx context.Context, principalID string) ([]APIToken, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, name, mode, scopes, expires_at, last_used_at, created_at FROM api_tokens
		 WHERE principal_id = $1 AND revoked_at IS NULL
		   AND created_at >= (SELECT password_changed_at FROM principals WHERE id = $1)
		 ORDER BY created_at DESC`, principalID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (APIToken, error) {
		var t APIToken
		return t, r.Scan(&t.ID, &t.Name, &t.Mode, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt)
	})
}

// RevokeToken revokes one of the principal's tokens and returns its name.
func (db *DB) RevokeToken(ctx context.Context, principalID, id string) (string, error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	var name string
	err := db.Pool.QueryRow(ctx, `UPDATE api_tokens SET revoked_at = now()
		WHERE id = $1 AND principal_id = $2 AND revoked_at IS NULL RETURNING name`, id, principalID).Scan(&name)
	if err == pgx.ErrNoRows {
		return "", ErrNotFound
	}
	return name, err
}

// AuthenticateToken checks a token string and returns the token and its owner's id.
// Every failure is ErrBadToken, so callers can't tell a wrong secret from a revoked token.
func (db *DB) AuthenticateToken(ctx context.Context, token string) (APIToken, string, error) {
	var t APIToken
	id, secret, ok := ParseToken(token)
	if !ok {
		return t, "", ErrBadToken
	}
	var hash []byte
	var principalID string
	err := db.Pool.QueryRow(ctx, `
		SELECT k.id::text, k.name, k.mode, k.scopes, k.expires_at, k.last_used_at, k.created_at, k.token_hash, p.id::text
		  FROM api_tokens k JOIN principals p ON p.id = k.principal_id
		 WHERE k.id = $1 AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
		   AND k.created_at >= p.password_changed_at AND p.status = 'active'`, id).
		Scan(&t.ID, &t.Name, &t.Mode, &t.Scopes, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt, &hash, &principalID)
	sum := sha256.Sum256([]byte(secret))
	if err == pgx.ErrNoRows {
		return t, "", ErrBadToken
	}
	if err != nil {
		return t, "", err
	}
	if subtle.ConstantTimeCompare(sum[:], hash) != 1 {
		return APIToken{}, "", ErrBadToken
	}
	return t, principalID, nil
}

// TouchToken records use, at most once a minute per token.
func (db *DB) TouchToken(ctx context.Context, id string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = now()
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}
