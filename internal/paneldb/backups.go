package paneldb

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Backups (ADR-023): admin destinations, the node-wide admin policy, and runs. A run is
// one account's backup on its node.

// BackupError is a refused backup setting, worded for the person who entered it.
type BackupError string

func (e BackupError) Error() string { return string(e) }

// ErrInUse: the destination is used by the backup policy.
var ErrInUse = errors.New("paneldb: in use")

// ErrBusy: the account already has a backup or restore waiting or running.
var ErrBusy = errors.New("paneldb: account busy")

type BackupDestination struct {
	ID, Provider, Name string
	Status             string            // active, or reauth_required when the provider refused the saved sign-in
	Config             map[string]string // non-secret
	InUse              bool
	CreatedAt          time.Time
}

// BackupDestinationInput: Config is non-secret (endpoint, bucket, host, path...); Secret
// is sealed (access keys, SSH key).
type BackupDestinationInput struct {
	AccountID      string // "" for the admin's; else a customer's own (Google Drive or OneDrive only)
	Provider, Name string
	Config, Secret map[string]string
}

type BackupPolicy struct {
	ID            string
	Time          string // "HH:MM", UTC
	RetentionDays int
	DestinationID string
	Enabled       bool
	LastRunAt     *time.Time
}

type BackupRun struct {
	ID, Kind, Account, Node, Destination, Status, SnapshotID, Error string
	Databases                                                       []string
	RestoreFiles                                                    bool
	BytesAdded                                                      *int64
	CreatedAt                                                       time.Time
	StartedAt, FinishedAt                                           *time.Time
	Own                                                             bool // to a customer's own destination
}

// BackupJob is a claimed run, with what the node needs. The secrets are still sealed
// (BackupSecretAAD); the dispatcher opens them.
type BackupJob struct {
	Kind, RunID, NodeID, DestinationID, Provider string
	RepoNodeID                                   string // the node whose repository holds the snapshot
	SnapshotID                                   string // restore
	Files                                        bool   // restore: the home folder too
	UID, RetentionDays                           int
	Databases                                    []string // backup: all of the account's; restore: those chosen
	Config                                       map[string]string
	SecretEnc, ResticEnc                         []byte
}

// owned is the predicate for "belongs to owner": owner is an account id, or "" for the
// admin's (node-wide) destinations and policy. $n is the owner parameter.
func owned(alias string, n int) string {
	return fmt.Sprintf(`(CASE WHEN $%[1]d = '' THEN %[2]s.owner_scope = 'admin' ELSE %[2]s.account_id = NULLIF($%[1]d, '')::uuid END)`, n, alias)
}

// BackupSecretAAD is the context a destination's secrets are sealed for.
func BackupSecretAAD(destinationID, part string) []byte {
	return fmt.Appendf(nil, "backup_destination:%s:%s", destinationID, part)
}

var (
	reHHMM      = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	reBackupVal = regexp.MustCompile(`^[A-Za-z0-9._/:@!-]{1,200}$`)
)

// destination fields per provider: non-secret config, then secret.
var backupFields = map[string][2][]string{
	"s3":   {{"endpoint", "region", "bucket", "path"}, {"access_key_id", "secret_access_key"}},
	"sftp": {{"host", "port", "user", "path"}, {"key_pem"}},
	// OAuth (ADR-025): the token comes from the provider, never from a form.
	"gdrive":   {{"path"}, {"token"}},
	"onedrive": {{"path", "drive_id", "drive_type"}, {"token"}},
}

// checkDestination validates an admin destination's fields.
func checkDestination(in BackupDestinationInput) error {
	f, ok := backupFields[in.Provider]
	if !ok {
		return BackupError("choose S3-compatible, SFTP, Google Drive or OneDrive")
	}
	if n := strings.TrimSpace(in.Name); n == "" || len(n) > 80 {
		return BackupError("give the destination a name (up to 80 characters)")
	}
	for k, v := range in.Config {
		if !contains(f[0], k) {
			return BackupError("unknown setting " + k)
		}
		if v != "" && !reBackupVal.MatchString(v) {
			return BackupError("the " + k + " has characters that aren't allowed")
		}
	}
	for k := range in.Secret {
		if !contains(f[1], k) {
			return BackupError("unknown setting " + k)
		}
	}
	need := map[string][]string{"s3": {"endpoint", "bucket", "access_key_id", "secret_access_key"}, "sftp": {"host", "user", "path", "key_pem"},
		"gdrive": {"path", "token"}, "onedrive": {"path", "token", "drive_id", "drive_type"}}
	for _, k := range need[in.Provider] {
		if in.Config[k] == "" && in.Secret[k] == "" {
			return BackupError("the " + strings.ReplaceAll(k, "_", " ") + " is required")
		}
	}
	if p := in.Config["path"]; strings.Contains(p, "..") || strings.HasPrefix(p, "/") || strings.Contains(p, ":") {
		return BackupError("the path is a folder name like backups/panel, without .. or a leading /")
	}
	if in.Provider == "s3" && (strings.ContainsAny(in.Config["bucket"], "/:") || !strings.HasPrefix(in.Config["endpoint"], "https://")) {
		return BackupError("the endpoint must start with https:// and the bucket is a plain name")
	}
	if t := in.Secret["token"]; t != "" && (!strings.HasPrefix(t, "{") || strings.ContainsAny(t, "\r\n")) {
		return BackupError("the sign-in token isn't usable")
	}
	if dt := in.Config["drive_type"]; dt != "" && dt != "personal" && dt != "business" && dt != "documentLibrary" {
		return BackupError("unknown OneDrive type " + dt)
	}
	if in.Provider == "sftp" {
		if p := in.Config["port"]; p != "" && !regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(p) {
			return BackupError("the port is a number")
		}
		if k := strings.TrimSpace(in.Secret["key_pem"]); !strings.HasPrefix(k, "-----BEGIN ") || !strings.Contains(k, "PRIVATE KEY-----") {
			return BackupError("paste the SSH private key (PEM or OpenSSH format, without a passphrase)")
		}
	}
	return nil
}

// CheckOAuthDestination checks a Google Drive or OneDrive destination's name and folder
// before the admin is sent to sign in.
func CheckOAuthDestination(provider, name, folder string) error {
	in := BackupDestinationInput{Provider: provider, Name: name, Config: map[string]string{"path": folder}, Secret: map[string]string{"token": "{}"}}
	switch provider {
	case "gdrive":
	case "onedrive":
		in.Config["drive_id"], in.Config["drive_type"] = "check", "personal"
	default:
		return BackupError("choose Google Drive or OneDrive")
	}
	return checkDestination(in)
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// CreateBackupDestination adds a destination: the admin's, or a customer's own within the
// plan's max_backup_destinations. Its secret and a new restic password (which encrypts the
// repository; the panel keeps it for restores) are sealed.
func (db *DB) CreateBackupDestination(ctx context.Context, in BackupDestinationInput, seal Sealer) (id string, err error) {
	if err := checkDestination(in); err != nil {
		return "", err
	}
	if in.AccountID != "" && in.Provider != "gdrive" && in.Provider != "onedrive" {
		return "", BackupError("customers can use Google Drive or OneDrive")
	}
	if in.Provider == "sftp" {
		in.Secret["key_pem"] = strings.TrimSpace(strings.ReplaceAll(in.Secret["key_pem"], "\r\n", "\n")) + "\n"
	}
	pw := make([]byte, 32)
	if _, err := rand.Read(pw); err != nil {
		return "", err
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if in.AccountID != "" {
			var max, have int
			err := tx.QueryRow(ctx, `
				SELECT pl.max_backup_destinations,
				       (SELECT count(*) FROM backup_destinations d WHERE d.account_id = a.id AND d.deleted_at IS NULL)
				  FROM accounts a JOIN plans pl ON pl.id = a.plan_id
				 WHERE a.id::text = $1 AND a.status NOT IN ('terminating','moving') FOR UPDATE OF a`, in.AccountID).Scan(&max, &have)
			if err == pgx.ErrNoRows {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if have >= max {
				return BackupError(fmt.Sprintf("your plan allows %d backup destination(s); remove one first", max))
			}
		}
		if err := tx.QueryRow(ctx, `SELECT uuidv7()::text`).Scan(&id); err != nil {
			return err
		}
		secret, _ := json.Marshal(in.Secret)
		secretEnc, err := seal(secret, BackupSecretAAD(id, "secret"))
		if err != nil {
			return err
		}
		resticEnc, err := seal([]byte(base64.RawURLEncoding.EncodeToString(pw)), BackupSecretAAD(id, "restic"))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO backup_destinations (id, owner_scope, account_id, provider, display_name, config, secret_enc, restic_password_enc)
			VALUES ($1, CASE WHEN $7 = '' THEN 'admin' ELSE 'account' END, NULLIF($7, '')::uuid, $2, $3, $4, $5, $6)`,
			id, in.Provider, strings.TrimSpace(in.Name), in.Config, secretEnc, resticEnc, in.AccountID)
		return err
	})
	return id, err
}

// ListBackupDestinations is owner's destinations ("" for the admin's).
func (db *DB) ListBackupDestinations(ctx context.Context, owner string) ([]BackupDestination, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT d.id::text, d.provider, d.display_name, d.status, d.config, d.created_at,
		       EXISTS (SELECT 1 FROM backup_policy_destinations pd JOIN backup_policies p ON p.id = pd.policy_id
		                WHERE pd.destination_id = d.id AND p.deleted_at IS NULL)
		  FROM backup_destinations d
		 WHERE `+owned("d", 1)+` AND d.deleted_at IS NULL ORDER BY d.created_at`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (BackupDestination, error) {
		var d BackupDestination
		err := r.Scan(&d.ID, &d.Provider, &d.Name, &d.Status, &d.Config, &d.CreatedAt, &d.InUse)
		return d, err
	})
}

// DeleteBackupDestination removes one of owner's destinations. The node-wide policy's can't
// be removed (ErrInUse); removing a customer's ends their schedule. Its runs stay in the
// history, and the data at the destination is left alone.
func (db *DB) DeleteBackupDestination(ctx context.Context, owner, id string) (name string, err error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var inUse bool
		err := tx.QueryRow(ctx, `
			SELECT display_name, EXISTS (SELECT 1 FROM backup_policy_destinations pd JOIN backup_policies p ON p.id = pd.policy_id
			                              WHERE pd.destination_id = d.id AND p.deleted_at IS NULL)
			  FROM backup_destinations d WHERE id = $1 AND `+owned("d", 2)+` AND deleted_at IS NULL FOR UPDATE`, id, owner).Scan(&name, &inUse)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if inUse {
			if owner == "" {
				return ErrInUse
			}
			// A customer's schedule needs its destination: it stops with it.
			if _, err := tx.Exec(ctx, `UPDATE backup_policies SET deleted_at = now() WHERE account_id = $1 AND deleted_at IS NULL`, owner); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE backup_destinations SET deleted_at = now(), secret_enc = NULL WHERE id = $1`, id)
		return err
	})
	return name, err
}

// BackupPolicyOf is owner's policy (an account's, or "" for the node-wide one), or nil if
// none was set.
func (db *DB) BackupPolicyOf(ctx context.Context, owner string) (*BackupPolicy, error) {
	var p BackupPolicy
	var schedule string
	err := db.Pool.QueryRow(ctx, `
		SELECT p.id::text, p.schedule, p.retention_days, coalesce((SELECT destination_id::text FROM backup_policy_destinations WHERE policy_id = p.id LIMIT 1), ''),
		       p.enabled, p.last_run_at
		  FROM backup_policies p WHERE `+owned("p", 1)+` AND p.deleted_at IS NULL`, owner).
		Scan(&p.ID, &schedule, &p.RetentionDays, &p.DestinationID, &p.Enabled, &p.LastRunAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	p.Time = schedule[6:11]
	return &p, err
}

// SaveBackupPolicy sets owner's policy: daily at hh:mm UTC, kept for retention days, to one
// of owner's destinations. The node-wide policy ("") backs up every account; an account's
// backs up that account, within its plan's backup_retention_days. A new or re-timed policy
// first runs at its next time, not at once.
func (db *DB) SaveBackupPolicy(ctx context.Context, owner string, in BackupPolicy) error {
	if !reHHMM.MatchString(in.Time) {
		return BackupError("the time is HH:MM, 24-hour, UTC")
	}
	if in.RetentionDays < 1 || in.RetentionDays > 3650 {
		return BackupError("keep backups for 1 to 3650 days")
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if owner != "" {
			var max int
			err := tx.QueryRow(ctx, `
				SELECT pl.backup_retention_days FROM accounts a JOIN plans pl ON pl.id = a.plan_id
				 WHERE a.id::text = $1 AND a.status NOT IN ('terminating','moving') FOR UPDATE OF a`, owner).Scan(&max)
			if err == pgx.ErrNoRows {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if in.RetentionDays > max {
				return BackupError(fmt.Sprintf("your plan keeps backups for up to %d days", max))
			}
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backup_destinations d WHERE d.id::text = $1 AND `+owned("d", 2)+` AND d.deleted_at IS NULL)`,
			in.DestinationID, owner).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return BackupError("choose a destination")
		}
		schedule := "*-*-* " + in.Time + ":00"
		var id string
		err := tx.QueryRow(ctx, `
			UPDATE backup_policies SET last_run_at = CASE WHEN schedule = $1 THEN last_run_at ELSE now() END,
			       schedule = $1, retention_days = $2, enabled = $3
			 WHERE `+owned("backup_policies", 4)+` AND deleted_at IS NULL RETURNING id::text`, schedule, in.RetentionDays, in.Enabled, owner).Scan(&id)
		if err == pgx.ErrNoRows {
			err = tx.QueryRow(ctx, `
				INSERT INTO backup_policies (owner_scope, account_id, schedule, retention_days, enabled, last_run_at)
				VALUES (CASE WHEN $4 = '' THEN 'admin' ELSE 'account' END, NULLIF($4, '')::uuid, $1, $2, $3, now())
				RETURNING id::text`, schedule, in.RetentionDays, in.Enabled, owner).Scan(&id)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM backup_policy_destinations WHERE policy_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO backup_policy_destinations (policy_id, destination_id) VALUES ($1, $2)`, id, in.DestinationID)
		return err
	})
}

// QueueBackups queues the runs of every enabled policy that is due: its time today (UTC)
// has passed and it hasn't run since. The node-wide policy backs up every account; an
// account's policy backs up that account to its own destination. It returns how many runs
// were queued.
func (db *DB) QueueBackups(ctx context.Context, at time.Time) (n int, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, schedule, last_run_at FROM backup_policies
			 WHERE deleted_at IS NULL AND enabled ORDER BY created_at, id FOR UPDATE`)
		if err != nil {
			return err
		}
		type pol struct {
			id, schedule string
			last         *time.Time
		}
		pols, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pol, error) {
			var p pol
			return p, r.Scan(&p.id, &p.schedule, &p.last)
		})
		if err != nil {
			return err
		}
		at = at.UTC()
		for _, p := range pols {
			due, _ := time.Parse("2006-01-02 15:04", at.Format("2006-01-02 ")+p.schedule[6:11])
			if due.After(at) {
				due = due.AddDate(0, 0, -1)
			}
			if p.last != nil && !p.last.Before(due) {
				continue
			}
			k, err := queuePolicy(ctx, tx, p.id, at)
			if err != nil {
				return err
			}
			n += k
		}
		return nil
	})
	return n, err
}

// BackUpNow queues owner's policy at once, even if it is turned off ("Back up now"): the
// node-wide one ("") for every account, or an account's own.
func (db *DB) BackUpNow(ctx context.Context, owner string, at time.Time) (n int, err error) {
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT p.id::text FROM backup_policies p WHERE `+owned("p", 1)+` AND p.deleted_at IS NULL FOR UPDATE`, owner).Scan(&id)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		n, err = queuePolicy(ctx, tx, id, at.UTC())
		return err
	})
	return n, err
}

// queuePolicy queues a run of a (locked) policy for each of its accounts that isn't
// terminating and has no run of this policy open yet, and marks the policy as run at at.
func queuePolicy(ctx context.Context, tx pgx.Tx, id string, at time.Time) (int, error) {
	if _, err := tx.Exec(ctx, `UPDATE backup_policies SET last_run_at = $2 WHERE id = $1`, id, at); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO backup_runs (policy_id, destination_id, account_id, node_id)
		SELECT p.id, pd.destination_id, a.id, a.node_id
		  FROM backup_policies p
		  JOIN backup_policy_destinations pd ON pd.policy_id = p.id
		  JOIN backup_destinations d ON d.id = pd.destination_id AND d.deleted_at IS NULL
		  JOIN accounts a ON (p.account_id IS NULL OR a.id = p.account_id)
		 WHERE p.id = $1 AND a.status <> 'terminating' AND a.deleted_at IS NULL
		   AND NOT EXISTS (SELECT 1 FROM backup_runs r WHERE r.account_id = a.id AND r.policy_id = p.id AND r.status IN ('queued','running'))
		 ORDER BY a.created_at`, id)
	return int(tag.RowsAffected()), err
}

// ClaimBackupRuns marks the oldest queued run of each node with no running run as running
// and returns what its node needs: one backup at a time per node.
func (db *DB) ClaimBackupRuns(ctx context.Context) ([]BackupJob, error) {
	var jobs []BackupJob
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT r.id::text, r.node_id::text FROM backup_runs r
			 WHERE r.status = 'queued'
			   AND NOT EXISTS (SELECT 1 FROM backup_runs x WHERE x.node_id = r.node_id AND x.status = 'running')
			 ORDER BY r.created_at, r.id FOR UPDATE SKIP LOCKED`)
		if err != nil {
			return err
		}
		type cand struct{ id, node string }
		cands, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cand, error) {
			var c cand
			return c, r.Scan(&c.id, &c.node)
		})
		if err != nil {
			return err
		}
		taken := map[string]bool{}
		for _, c := range cands {
			if taken[c.node] {
				continue
			}
			taken[c.node] = true
			var j BackupJob
			err := tx.QueryRow(ctx, `
				UPDATE backup_runs r SET status = 'running', started_at = now(),
				       databases = CASE WHEN r.kind = 'backup'
				                        THEN coalesce((SELECT array_agg(x.name ORDER BY x.name) FROM databases x WHERE x.account_id = a.id AND x.deleted_at IS NULL), '{}')
				                        ELSE r.databases END
				  FROM accounts a, backup_destinations d, backup_policies p, plans pl
				 WHERE r.id = $1 AND a.id = r.account_id AND d.id = r.destination_id AND p.id = r.policy_id AND pl.id = a.plan_id
				RETURNING r.kind, r.id::text, r.node_id::text, d.id::text, d.provider, a.unix_uid,
				          CASE WHEN p.account_id IS NULL THEN p.retention_days ELSE least(p.retention_days, pl.backup_retention_days) END, d.config,
				          coalesce(d.secret_enc, ''::bytea), d.restic_password_enc, r.databases, coalesce(r.snapshot_id, ''), r.restore_files,
				          coalesce((SELECT s.node_id::text FROM backup_runs s WHERE s.id = r.restore_of), r.node_id::text)`,
				c.id).Scan(&j.Kind, &j.RunID, &j.NodeID, &j.DestinationID, &j.Provider, &j.UID, &j.RetentionDays, &j.Config, &j.SecretEnc, &j.ResticEnc,
				&j.Databases, &j.SnapshotID, &j.Files, &j.RepoNodeID)
			if err != nil {
				return err
			}
			jobs = append(jobs, j)
		}
		return nil
	})
	return jobs, err
}

// RunningBackup is a run the dispatcher follows.
type RunningBackup struct {
	RunID, NodeID string
	StartedAt     time.Time
}

func (db *DB) RunningBackups(ctx context.Context) ([]RunningBackup, error) {
	rows, err := db.Pool.Query(ctx, `SELECT id::text, node_id::text, started_at FROM backup_runs WHERE status = 'running' ORDER BY started_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RunningBackup, error) {
		var b RunningBackup
		return b, r.Scan(&b.RunID, &b.NodeID, &b.StartedAt)
	})
}

// FinishBackupRun records a running run's outcome (status succeeded or failed). msg is the
// error, or a warning for a run that succeeded.
func (db *DB) FinishBackupRun(ctx context.Context, id, status, snapshotID string, bytesAdded *int64, msg string) error {
	if status != "succeeded" && status != "failed" {
		return fmt.Errorf("paneldb: bad backup status %q", status)
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	_, err := db.Pool.Exec(ctx, `
		UPDATE backup_runs SET status = $2, snapshot_id = coalesce(NULLIF($3, ''), snapshot_id), bytes_added = $4, error = NULLIF($5, ''), finished_at = now()
		 WHERE id = $1 AND status = 'running'`, id, status, snapshotID, bytesAdded, msg)
	return err
}

// ListBackupRuns is the newest runs of the accounts sc may see, first.
func (db *DB) ListBackupRuns(ctx context.Context, sc Scope, limit int) ([]BackupRun, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT r.id::text, r.kind, coalesce(pr.username, ''), coalesce(n.hostname, ''), d.display_name, r.status, coalesce(r.snapshot_id, ''),
		       coalesce(r.error, ''), r.databases, r.restore_files, r.bytes_added, r.created_at, r.started_at, r.finished_at, d.account_id IS NOT NULL
		  FROM backup_runs r LEFT JOIN accounts a ON a.id = r.account_id LEFT JOIN principals pr ON pr.id = a.principal_id
		  LEFT JOIN nodes n ON n.id = r.node_id
		  JOIN backup_destinations d ON d.id = r.destination_id
		 WHERE `+sc.where("r.account_id", 2)+`
		 ORDER BY r.created_at DESC, r.id DESC LIMIT $1`, append([]any{limit}, sc.args()...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (BackupRun, error) {
		var b BackupRun
		err := r.Scan(&b.ID, &b.Kind, &b.Account, &b.Node, &b.Destination, &b.Status, &b.SnapshotID, &b.Error, &b.Databases, &b.RestoreFiles,
			&b.BytesAdded, &b.CreatedAt, &b.StartedAt, &b.FinishedAt, &b.Own)
		return b, err
	})
}

// Restorable is a finished backup that can be put back, with the databases it holds that
// the account still has (a database deleted since isn't brought back: the panel wouldn't
// know about it).
type Restorable struct {
	Run       BackupRun
	AccountID string
	Databases []string
}

// RestorableRun is a succeeded backup whose destination is still there, of an account that
// isn't terminating or moving; ErrNotFound otherwise.
func (db *DB) RestorableRun(ctx context.Context, runID string) (Restorable, error) {
	var r Restorable
	if !reUUID.MatchString(runID) {
		return r, ErrNotFound
	}
	err := db.Pool.QueryRow(ctx, `
		SELECT b.id::text, b.kind, pr.username, n.hostname, d.display_name, b.status, b.snapshot_id, b.databases, b.created_at, b.finished_at,
		       a.id::text, coalesce(ARRAY(SELECT x.name FROM databases x WHERE x.account_id = a.id AND x.deleted_at IS NULL
		                                    AND x.name = ANY (b.databases) ORDER BY x.name), '{}')
		  FROM backup_runs b JOIN accounts a ON a.id = b.account_id JOIN principals pr ON pr.id = a.principal_id
		  JOIN nodes n ON n.id = b.node_id JOIN backup_destinations d ON d.id = b.destination_id
		 WHERE b.id = $1 AND b.kind = 'backup' AND b.status = 'succeeded' AND b.snapshot_id IS NOT NULL
		   AND d.deleted_at IS NULL AND a.status NOT IN ('terminating','moving')`, runID).
		Scan(&r.Run.ID, &r.Run.Kind, &r.Run.Account, &r.Run.Node, &r.Run.Destination, &r.Run.Status, &r.Run.SnapshotID, &r.Run.Databases,
			&r.Run.CreatedAt, &r.Run.FinishedAt, &r.AccountID, &r.Databases)
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

// RequestRestore queues a restore of a backup run: the home folder (files) and/or some of
// its databases. It runs on the account's node from the repository of the node the backup
// was made on. ErrBusy if the account has a backup or restore open.
func (db *DB) RequestRestore(ctx context.Context, runID string, files bool, databases []string, actor string) (id string, err error) {
	if !files && len(databases) == 0 {
		return "", BackupError("choose the files, a database, or both")
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var accountID string
		if err := tx.QueryRow(ctx, `SELECT account_id::text FROM backup_runs WHERE id::text = $1`, runID).Scan(&accountID); err == pgx.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		// The account row is the lock: queueing and restoring don't race.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE`, accountID); err != nil {
			return err
		}
		r, err := db.RestorableRun(ctx, runID)
		if err != nil {
			return err
		}
		for _, d := range databases {
			if !contains(r.Databases, d) {
				return BackupError("that backup has no database " + d + " the account still has")
			}
		}
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM backup_runs WHERE account_id = $1 AND status IN ('queued','running'))`, accountID).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrBusy
		}
		if databases == nil {
			databases = []string{}
		}
		return tx.QueryRow(ctx, `
			INSERT INTO backup_runs (kind, restore_of, policy_id, destination_id, account_id, node_id, snapshot_id, restore_files, databases, requested_by)
			SELECT 'restore', b.id, b.policy_id, b.destination_id, a.id, a.node_id, b.snapshot_id, $2, $3, NULLIF($4, '')::uuid
			  FROM backup_runs b JOIN accounts a ON a.id = b.account_id WHERE b.id = $1
			RETURNING id::text`, runID, files, databases, actor).Scan(&id)
	})
	return id, err
}

// ReconnectBackupDestination saves a new sign-in for an OAuth destination (after the
// provider refused the old one) and makes it active again. The restic password stays, so
// the repository and its snapshots stay usable. A OneDrive sign-in must be to the same
// drive.
func (db *DB) ReconnectBackupDestination(ctx context.Context, owner, id, token, driveID string, seal Sealer) (name string, err error) {
	if !reUUID.MatchString(id) {
		return "", ErrNotFound
	}
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		var provider string
		var config map[string]string
		err := tx.QueryRow(ctx, `
			SELECT display_name, provider, config FROM backup_destinations
			 WHERE id = $1 AND `+owned("backup_destinations", 2)+` AND deleted_at IS NULL AND provider IN ('gdrive','onedrive') FOR UPDATE`, id, owner).Scan(&name, &provider, &config)
		if err == pgx.ErrNoRows {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if provider == "onedrive" && driveID != config["drive_id"] {
			return BackupError("that's a different OneDrive: sign in with the account the destination was made with")
		}
		in := BackupDestinationInput{Provider: provider, Name: name, Config: config, Secret: map[string]string{"token": token}}
		if err := checkDestination(in); err != nil {
			return err
		}
		secret, _ := json.Marshal(in.Secret)
		enc, err := seal(secret, BackupSecretAAD(id, "secret"))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE backup_destinations SET secret_enc = $2, status = 'active' WHERE id = $1`, id, enc)
		return err
	})
	return name, err
}

// SaveBackupSecret stores a destination's refreshed secret (sealed for it). A destination
// removed meanwhile is left alone.
func (db *DB) SaveBackupSecret(ctx context.Context, id string, secretEnc []byte) error {
	_, err := db.Pool.Exec(ctx, `UPDATE backup_destinations SET secret_enc = $2 WHERE id = $1 AND deleted_at IS NULL`, id, secretEnc)
	return err
}

// NeedsReauth marks an OAuth destination whose provider refused the saved sign-in.
func (db *DB) NeedsReauth(ctx context.Context, id string) error {
	_, err := db.Pool.Exec(ctx, `UPDATE backup_destinations SET status = 'reauth_required' WHERE id = $1 AND deleted_at IS NULL`, id)
	return err
}
