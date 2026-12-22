//go:build integration

package paneldb

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ourpanel/ourpanel/internal/secretbox"
)

// TestIntegrationBackups: destinations are checked and sealed, the policy queues each
// account once per day, and each node runs one backup at a time.
func TestIntegrationBackups(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.Migrate(ctx)
	must(err)
	box, err := secretbox.New(make([]byte, 32))
	must(err)
	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	plan, err := db.CreatePlan(ctx, PlanInput{Name: "P", FeatureSetID: fs, DiskMB: 1024})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, admin, 0)
	must(err)
	node2, _, err := db.AddNode(ctx, "web2.example.net", "web2.example.net:7443", []string{"web", "db"}, admin, 0)
	must(err)
	acct := func(name, n string) (string, int) {
		id, uid, err := db.CreateAccount(ctx, AccountInput{Username: name, Email: name + "@example.net", PasswordHash: "x", PlanID: plan, NodeID: n})
		must(err)
		return id, uid
	}
	a1, uid1 := acct("alice", node)
	acct("bob", node2)
	acct("carol", node2)
	gone, _ := acct("dave", node)
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'terminating' WHERE id = $1`, gone)
	must(err)
	_, err = db.Pool.Exec(ctx, `INSERT INTO databases (account_id, name) VALUES ($1, $2), ($1, $3)`, a1,
		"t"+strconv.Itoa(uid1)+"_shop", "t"+strconv.Itoa(uid1)+"_blog")
	must(err)

	// Refused destinations.
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc\r\n-----END OPENSSH PRIVATE KEY-----"
	for name, in := range map[string]BackupDestinationInput{
		"provider":   {Provider: "ftp", Name: "x"},
		"no name":    {Provider: "s3", Config: map[string]string{"endpoint": "https://s3", "bucket": "b"}, Secret: map[string]string{"access_key_id": "a", "secret_access_key": "s"}},
		"http":       {Provider: "s3", Name: "x", Config: map[string]string{"endpoint": "http://s3", "bucket": "b"}, Secret: map[string]string{"access_key_id": "a", "secret_access_key": "s"}},
		"no secret":  {Provider: "s3", Name: "x", Config: map[string]string{"endpoint": "https://s3", "bucket": "b"}, Secret: map[string]string{"access_key_id": "a"}},
		"escape":     {Provider: "sftp", Name: "x", Config: map[string]string{"host": "h", "user": "u", "path": "../etc"}, Secret: map[string]string{"key_pem": key}},
		"key tail":   {Provider: "sftp", Name: "x", Config: map[string]string{"host": "h", "user": "u", "path": "p"}, Secret: map[string]string{"key_pem": "x-----END OPENSSH PRIVATE KEY-----"}},
		"not a key":  {Provider: "sftp", Name: "x", Config: map[string]string{"host": "h", "user": "u", "path": "p"}, Secret: map[string]string{"key_pem": "hunter2"}},
		"injection":  {Provider: "sftp", Name: "x", Config: map[string]string{"host": "h\nx", "user": "u", "path": "p"}, Secret: map[string]string{"key_pem": key}},
		"token line": {Provider: "gdrive", Name: "x", Config: map[string]string{"path": "p"}, Secret: map[string]string{"token": "{\"a\":1}\n[other]"}},
		"unknown":    {Provider: "s3", Name: "x", Config: map[string]string{"endpoint": "https://s3", "bucket": "b", "config": "/etc"}, Secret: map[string]string{"access_key_id": "a", "secret_access_key": "s"}},
	} {
		var be BackupError
		if _, err := db.CreateBackupDestination(ctx, in, box.Seal); !errors.As(err, &be) {
			t.Errorf("%s: %v", name, err)
		}
	}
	sftp, err := db.CreateBackupDestination(ctx, BackupDestinationInput{Provider: "sftp", Name: "NAS",
		Config: map[string]string{"host": "nas.example.net", "user": "bk", "path": "backups/panel"}, Secret: map[string]string{"key_pem": key}}, box.Seal)
	must(err)
	s3, err := db.CreateBackupDestination(ctx, BackupDestinationInput{Provider: "s3", Name: "Bucket",
		Config: map[string]string{"endpoint": "https://s3.example.com", "bucket": "bk"}, Secret: map[string]string{"access_key_id": "AKID", "secret_access_key": "SK"}}, box.Seal)
	must(err)

	// Nothing is queued without a policy.
	if n, err := db.BackUpNow(ctx, "", time.Now()); err != nil || n != 0 {
		t.Fatalf("no policy: %d %v", n, err)
	}
	var be BackupError
	if err := db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "25:00", RetentionDays: 7, DestinationID: sftp, Enabled: true}); !errors.As(err, &be) {
		t.Fatal("bad time accepted")
	}
	if err := db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "03:00", RetentionDays: 7, DestinationID: "0190eeee-0000-7000-8000-000000000000", Enabled: true}); !errors.As(err, &be) {
		t.Fatal("unknown destination accepted")
	}
	must(db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "03:00", RetentionDays: 7, DestinationID: sftp, Enabled: true}))
	if _, err := db.DeleteBackupDestination(ctx, "", sftp); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete in use: %v", err)
	}
	// A new policy waits for its time: not due within the next 24 hours of saving, unless 03:00 passes.
	now := time.Now().UTC()
	if n, _ := db.QueueBackups(ctx, now.Add(time.Minute)); n != 0 {
		t.Fatal("a new policy must wait for its time")
	}
	// Two days on it's due; at the same time asked twice at once it queues once.
	later := now.AddDate(0, 0, 2)
	var wg sync.WaitGroup
	counts := make([]int, 4)
	for i := range counts {
		wg.Go(func() {
			n, err := db.QueueBackups(ctx, later)
			must(err)
			counts[i] = n
		})
	}
	wg.Wait()
	if total := counts[0] + counts[1] + counts[2] + counts[3]; total != 3 {
		t.Fatalf("queued %v, want 3 once (dave is terminating)", counts)
	}
	if n, _ := db.QueueBackups(ctx, later.Add(time.Hour)); n != 0 {
		t.Fatal("queued twice in one day")
	}
	// "Back up now" skips accounts that already wait.
	if n, _ := db.BackUpNow(ctx, "", later); n != 0 {
		t.Fatal("open runs must not be queued again")
	}

	// One running backup per node: alice on web1, bob or carol on web2.
	jobs, err := db.ClaimBackupRuns(ctx)
	must(err)
	if len(jobs) != 2 || jobs[0].NodeID == jobs[1].NodeID {
		t.Fatalf("claim: %+v", jobs)
	}
	var first, other BackupJob
	for _, j := range jobs {
		if j.NodeID == node {
			first = j
		} else {
			other = j
		}
	}
	if first.UID != uid1 || len(first.Databases) != 2 || first.Databases[0] != "t"+strconv.Itoa(uid1)+"_blog" || first.RetentionDays != 7 ||
		first.Provider != "sftp" || first.Config["host"] != "nas.example.net" {
		t.Fatalf("job: %+v", first)
	}
	if raw, err := box.Open(first.SecretEnc, BackupSecretAAD(sftp, "secret")); err != nil || string(raw) != `{"key_pem":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"}` {
		t.Fatalf("secret: %q %v", raw, err)
	}
	if pw, err := box.Open(first.ResticEnc, BackupSecretAAD(sftp, "restic")); err != nil || len(pw) != 43 {
		t.Fatalf("restic password: %v", err)
	}
	if more, _ := db.ClaimBackupRuns(ctx); len(more) != 0 {
		t.Fatal("a node must run one backup at a time")
	}
	running, err := db.RunningBackups(ctx)
	must(err)
	if len(running) != 2 {
		t.Fatalf("running: %+v", running)
	}
	added := int64(4096)
	must(db.FinishBackupRun(ctx, first.RunID, "succeeded", "4f3c2b1a", &added, ""))
	must(db.FinishBackupRun(ctx, first.RunID, "failed", "", nil, "late")) // already finished: no change
	if next, _ := db.ClaimBackupRuns(ctx); len(next) != 0 {
		t.Fatal("web1 has nothing left; web2 is busy")
	}
	must(db.FinishBackupRun(ctx, other.RunID, "failed", "", nil, "rclone: connection refused"))
	next, err := db.ClaimBackupRuns(ctx)
	must(err)
	if len(next) != 1 || next[0].NodeID != node2 || next[0].RunID == other.RunID {
		t.Fatalf("next: %+v", next)
	}
	runs, err := db.ListBackupRuns(ctx, AllAccounts, 10)
	must(err)
	var done *BackupRun
	for i := range runs {
		if runs[i].ID == first.RunID {
			done = &runs[i]
		}
	}
	if len(runs) != 3 || done == nil || done.Status != "succeeded" || done.Account != "alice" || done.Node != "web1.example.net" ||
		done.Destination != "NAS" || *done.BytesAdded != 4096 || done.SnapshotID != "4f3c2b1a" || done.Error != "" {
		t.Fatalf("runs: %+v", runs)
	}

	// ── restores
	shop, blog := "t"+strconv.Itoa(uid1)+"_shop", "t"+strconv.Itoa(uid1)+"_blog"
	rs, err := db.RestorableRun(ctx, first.RunID)
	must(err)
	if rs.Run.Account != "alice" || rs.AccountID != a1 || len(rs.Databases) != 2 || rs.Databases[0] != blog || rs.Run.SnapshotID != "4f3c2b1a" {
		t.Fatalf("restorable: %+v", rs)
	}
	// A database deleted since isn't offered.
	_, err = db.Pool.Exec(ctx, `UPDATE databases SET deleted_at = now() WHERE name = $1`, blog)
	must(err)
	if rs, _ := db.RestorableRun(ctx, first.RunID); len(rs.Databases) != 1 || rs.Databases[0] != shop {
		t.Fatalf("deleted database offered: %+v", rs.Databases)
	}
	if _, err := db.RequestRestore(ctx, first.RunID, false, []string{blog}, admin); !errors.As(err, &be) {
		t.Fatalf("deleted database restored: %v", err)
	}
	_, err = db.Pool.Exec(ctx, `UPDATE databases SET deleted_at = NULL WHERE name = $1`, blog)
	must(err)
	// A database made after the backup isn't in it.
	_, err = db.Pool.Exec(ctx, `INSERT INTO databases (account_id, name) VALUES ($1, $2)`, a1, "t"+strconv.Itoa(uid1)+"_newer")
	must(err)
	if rs, _ := db.RestorableRun(ctx, first.RunID); len(rs.Databases) != 2 {
		t.Fatalf("a database the backup doesn't hold is offered: %v", rs.Databases)
	}
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET snapshot_id = 'deadbeef' WHERE id = $1`, other.RunID)
	must(err)
	if _, err := db.RestorableRun(ctx, other.RunID); !errors.Is(err, ErrNotFound) {
		t.Fatal("a failed backup can't be restored")
	}
	if _, err := db.RequestRestore(ctx, first.RunID, false, nil, admin); !errors.As(err, &be) {
		t.Fatal("a restore of nothing must be refused")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'terminating' WHERE id = $1`, a1)
	must(err)
	if _, err := db.RestorableRun(ctx, first.RunID); !errors.Is(err, ErrNotFound) {
		t.Fatal("a terminating account can't be restored")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET status = 'active' WHERE id = $1`, a1)
	must(err)
	// The account moved since: the restore runs on its node now, from the old node's repository.
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET node_id = $2 WHERE id = $1`, a1, node2)
	must(err)
	rid, err := db.RequestRestore(ctx, first.RunID, true, []string{shop}, admin)
	must(err)
	if _, err := db.RequestRestore(ctx, first.RunID, true, nil, admin); !errors.Is(err, ErrBusy) {
		t.Fatalf("second restore: %v", err)
	}
	if _, err := db.BackUpNow(ctx, "", later); err != nil {
		t.Fatal(err)
	}
	var queuedAlice int
	must(db.Pool.QueryRow(ctx, `SELECT count(*) FROM backup_runs WHERE account_id = $1 AND kind = 'backup' AND status = 'queued'`, a1).Scan(&queuedAlice))
	if queuedAlice != 0 {
		t.Fatal("no backup of an account while its restore waits")
	}
	must(db.FinishBackupRun(ctx, next[0].RunID, "succeeded", "abcdef12", nil, ""))
	claimed, err := db.ClaimBackupRuns(ctx)
	must(err)
	var rj BackupJob
	for _, j := range claimed {
		if j.RunID == rid {
			rj = j
		}
	}
	if rj.Kind != "restore" || rj.NodeID != node2 || rj.RepoNodeID != node || rj.SnapshotID != "4f3c2b1a" || !rj.Files ||
		len(rj.Databases) != 1 || rj.Databases[0] != shop || rj.UID != uid1 {
		t.Fatalf("restore job: %+v (claimed %+v)", rj, claimed)
	}
	must(db.FinishBackupRun(ctx, rid, "succeeded", "", nil, ""))
	runs, err = db.ListBackupRuns(ctx, AllAccounts, 50)
	must(err)
	var restored *BackupRun
	for i := range runs {
		if runs[i].ID == rid {
			restored = &runs[i]
		}
	}
	if restored == nil || restored.Kind != "restore" || restored.Status != "succeeded" || restored.SnapshotID != "4f3c2b1a" || !restored.RestoreFiles {
		t.Fatalf("restore in history: %+v", restored)
	}
	// A restore isn't itself restorable.
	if _, err := db.RestorableRun(ctx, rid); !errors.Is(err, ErrNotFound) {
		t.Fatal("a restore can't be restored")
	}
	_, err = db.Pool.Exec(ctx, `UPDATE accounts SET node_id = $2 WHERE id = $1`, a1, node)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET status = 'succeeded' WHERE status IN ('queued','running')`)
	must(err)
	history := len(runs)

	// Re-pointing the policy frees the old destination; its runs stay in the history.
	must(db.SaveBackupPolicy(ctx, "", BackupPolicy{Time: "03:00", RetentionDays: 30, DestinationID: s3, Enabled: false}))
	if name, err := db.DeleteBackupDestination(ctx, "", sftp); err != nil || name != "NAS" {
		t.Fatalf("delete: %q %v", name, err)
	}
	if dests, _ := db.ListBackupDestinations(ctx, ""); len(dests) != 1 || dests[0].ID != s3 || !dests[0].InUse {
		t.Fatalf("destinations: %+v", dests)
	}
	if runs, _ := db.ListBackupRuns(ctx, AllAccounts, 50); len(runs) != history {
		t.Fatal("history must survive the destination")
	}
	if _, err := db.RestorableRun(ctx, first.RunID); !errors.Is(err, ErrNotFound) {
		t.Fatal("a backup whose destination was removed can't be restored")
	}
	// A turned-off policy isn't scheduled, but "Back up now" still works.
	_, err = db.Pool.Exec(ctx, `UPDATE backup_runs SET status = 'succeeded' WHERE status IN ('queued','running')`)
	must(err)
	if n, _ := db.QueueBackups(ctx, later.AddDate(0, 0, 3)); n != 0 {
		t.Fatal("a turned-off policy must not run on schedule")
	}
	if n, _ := db.BackUpNow(ctx, "", later); n != 3 {
		t.Fatalf("back up now: %d", n)
	}
	if p, _ := db.BackupPolicyOf(ctx, ""); p == nil || p.Time != "03:00" || p.RetentionDays != 30 || p.DestinationID != s3 || p.Enabled {
		t.Fatalf("policy: %+v", p)
	}
}
