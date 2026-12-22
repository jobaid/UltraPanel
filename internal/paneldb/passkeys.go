package paneldb

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxPasskeys caps how many passkeys one principal can register.
const MaxPasskeys = 10

var (
	// ErrLastSignInMethod: the change would leave the principal with no way to sign in.
	ErrLastSignInMethod = errors.New("paneldb: this is the last way to sign in")
	// ErrTooManyPasskeys: the principal already has MaxPasskeys passkeys.
	ErrTooManyPasskeys = errors.New("paneldb: passkey limit reached")
)

// Passkey is a stored WebAuthn credential. The public key is the COSE key the
// authenticator returned at registration; nothing secret is stored here.
type Passkey struct {
	ID                string // row id
	CredentialID      []byte
	PublicKey         []byte
	SignCount         uint32
	AAGUID            []byte // 16 bytes, or nil
	Transports        []string
	BackupEligible    bool
	BackupState       bool
	AttestationFormat string
	Nickname          string
	CreatedAt         time.Time
	LastUsedAt        *time.Time
}

// EnsureWebAuthnUserID returns the principal's WebAuthn user handle, creating a random
// one the first time.
func (db *DB) EnsureWebAuthnUserID(ctx context.Context, principalID string) ([]byte, error) {
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	var id []byte
	err := db.Pool.QueryRow(ctx, `
		UPDATE principals SET webauthn_user_id = coalesce(webauthn_user_id, $2)
		 WHERE id = $1 RETURNING webauthn_user_id`, principalID, fresh).Scan(&id)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	return id, err
}

// PrincipalByWebAuthnID finds the principal a user handle belongs to, with its WebAuthn id.
func (db *DB) PrincipalByWebAuthnID(ctx context.Context, userHandle []byte) (Principal, error) {
	if len(userHandle) == 0 {
		return Principal{}, ErrNotFound
	}
	return scanPrincipal(db.Pool.QueryRow(ctx,
		`SELECT `+principalCols+` FROM principals WHERE webauthn_user_id = $1`, userHandle))
}

const passkeyCols = `id::text, credential_id, public_key, sign_count, aaguid, transports,
	backup_eligible, backup_state, attestation_format, nickname, created_at, last_used_at`

func scanPasskey(row pgx.Row) (Passkey, error) {
	var p Passkey
	var signCount int64
	var aaguid *[16]byte
	err := row.Scan(&p.ID, &p.CredentialID, &p.PublicKey, &signCount, &aaguid, &p.Transports,
		&p.BackupEligible, &p.BackupState, &p.AttestationFormat, &p.Nickname, &p.CreatedAt, &p.LastUsedAt)
	if err == pgx.ErrNoRows {
		return p, ErrNotFound
	}
	p.SignCount = uint32(signCount)
	if aaguid != nil {
		p.AAGUID = aaguid[:]
	}
	return p, err
}

// ListPasskeys returns a principal's passkeys, oldest first.
func (db *DB) ListPasskeys(ctx context.Context, principalID string) ([]Passkey, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+passkeyCols+` FROM webauthn_credentials
		WHERE principal_id = $1 ORDER BY created_at, id`, principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func aaguidParam(b []byte) *[16]byte {
	if len(b) != 16 {
		return nil
	}
	var a [16]byte
	copy(a[:], b)
	return &a
}

// AddPasskey stores a verified credential. A credential id already registered (to anyone)
// returns ErrConflict.
func (db *DB) AddPasskey(ctx context.Context, principalID string, p Passkey) (string, error) {
	var id string
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		// Serialize per principal so two parallel registrations can't pass the cap together.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM principals WHERE id = $1 FOR UPDATE`, principalID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE principal_id = $1`,
			principalID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPasskeys {
			return ErrTooManyPasskeys
		}
		if p.Transports == nil {
			p.Transports = []string{}
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO webauthn_credentials (principal_id, credential_id, public_key, sign_count, aaguid,
			       transports, backup_eligible, backup_state, attestation_format, nickname)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id::text`,
			principalID, p.CredentialID, p.PublicKey, int64(p.SignCount), aaguidParam(p.AAGUID),
			p.Transports, p.BackupEligible, p.BackupState, p.AttestationFormat, p.Nickname).Scan(&id)
		return mapConflict(err)
	})
	return id, err
}

// RecordPasskeyUse saves what a successful sign-in changed: the signature counter and
// whether the passkey is currently backed up (synced).
func (db *DB) RecordPasskeyUse(ctx context.Context, rowID string, signCount uint32, backupState bool) error {
	_, err := db.Pool.Exec(ctx, `
		UPDATE webauthn_credentials SET sign_count = $2, backup_state = $3, last_used_at = now()
		 WHERE id = $1`, rowID, int64(signCount), backupState)
	return err
}

// DeletePasskey removes one of the principal's passkeys. It refuses to remove the last
// passkey of a principal that has no password.
func (db *DB) DeletePasskey(ctx context.Context, principalID, rowID string) (nickname string, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var hasPassword bool
		if err := tx.QueryRow(ctx, `SELECT password_hash IS NOT NULL FROM principals WHERE id = $1 FOR UPDATE`,
			principalID).Scan(&hasPassword); err != nil {
			if err == pgx.ErrNoRows {
				return ErrNotFound
			}
			return err
		}
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE principal_id = $1 AND id <> $2`,
			principalID, rowID).Scan(&others); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `DELETE FROM webauthn_credentials WHERE id = $1 AND principal_id = $2 RETURNING nickname`,
			rowID, principalID).Scan(&nickname)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !hasPassword && others == 0 {
			return ErrLastSignInMethod // rolls the delete back
		}
		return nil
	})
	return nickname, err
}

// DisablePassword turns off password sign-in. The principal must have a passkey.
func (db *DB) DisablePassword(ctx context.Context, principalID string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM principals WHERE id = $1 FOR UPDATE`, principalID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE principal_id = $1`,
			principalID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrLastSignInMethod
		}
		tag, err := tx.Exec(ctx, `UPDATE principals SET password_hash = NULL, password_changed_at = now() WHERE id = $1`,
			principalID)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// SetPassword replaces (or turns back on) the principal's password.
func (db *DB) SetPassword(ctx context.Context, principalID, hash string) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE principals SET password_hash = $2, password_changed_at = now() WHERE id = $1`,
		principalID, hash)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
