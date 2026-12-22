package nodes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

func TestBackupJobRequest(t *testing.T) {
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	const dest = "0190dddd-0000-7000-8000-000000000001"
	seal := func(v, part string) []byte {
		b, err := box.Seal([]byte(v), paneldb.BackupSecretAAD(dest, part))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pw := seal("repo-password-0123456789abcdef", "restic")
	j := paneldb.BackupJob{Kind: "backup", RunID: "run-1", NodeID: "node-1", RepoNodeID: "node-1", DestinationID: dest, Provider: "sftp", UID: 100001, RetentionDays: 7,
		Databases: []string{"t100001_a", "t100001_b"}, Config: map[string]string{"host": "nas.example.net", "user": "bk", "path": "backups/panel"},
		SecretEnc: seal(`{"key_pem":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"}`, "secret"), ResticEnc: pw}
	req, err := jobRequest(j, box, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sec struct {
		Rclone         map[string]string `json:"rclone"`
		ResticPassword string            `json:"restic_password"`
	}
	json.Unmarshal(req.GetSecret(), &sec)
	p := req.GetParams()
	if p["repository"] != "backups/panel/node-1" || p["retention_days"] != "7" || p["databases"] != "t100001_a,t100001_b" ||
		req.GetUnixUid() != 100001 || req.GetJobId() != "run-1" || req.GetKind() != "backup" {
		t.Fatalf("request: %v", req)
	}
	if sec.ResticPassword != "repo-password-0123456789abcdef" || sec.Rclone["type"] != "sftp" ||
		sec.Rclone["key_pem"] != `-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----` || strings.Contains(sec.Rclone["key_pem"], "\n") {
		t.Fatalf("secret: %+v", sec)
	}

	// S3: bucket/folder/node, and the provider set for rclone.
	j.Provider, j.Config = "s3", map[string]string{"endpoint": "https://s3.example.com", "bucket": "bk", "path": "panel"}
	j.SecretEnc = seal(`{"access_key_id":"AKID","secret_access_key":"SK"}`, "secret")
	req, err = jobRequest(j, box, nil)
	json.Unmarshal(req.GetSecret(), &sec)
	if err != nil || req.GetParams()["repository"] != "bk/panel/node-1" || sec.Rclone["provider"] != "Other" || sec.Rclone["secret_access_key"] != "SK" {
		t.Fatalf("s3: %v %+v", err, sec)
	}

	// A restore: the snapshot, the files flag and the repository of the node that made it.
	r := j
	r.Kind, r.RepoNodeID, r.SnapshotID, r.Files, r.Databases = "restore", "node-old", "4f3c2b1a", true, []string{"t100001_a"}
	req, err = jobRequest(r, box, nil)
	if p := req.GetParams(); err != nil || req.GetKind() != "restore" || p["snapshot"] != "4f3c2b1a" || p["files"] != "1" ||
		p["repository"] != "bk/panel/node-old" || p["databases"] != "t100001_a" || p["retention_days"] != "" {
		t.Fatalf("restore: %v %v", req, err)
	}
	r.Files = false
	if req, _ = jobRequest(r, box, nil); req.GetParams()["files"] != "" {
		t.Fatal("databases only must not restore files")
	}

	// Google Drive and OneDrive: the panel's client, the saved token, the folder.
	token := `{"access_token":"at","token_type":"Bearer","refresh_token":"rt","expiry":"2026-12-21T10:00:00Z"}`
	oauth := map[string]oauthdest.Provider{"gdrive": oauthdest.Google("gcid", "gcs"), "onedrive": oauthdest.Microsoft("mcid", "")}
	g := j
	g.Provider, g.Config, g.SecretEnc = "gdrive", map[string]string{"path": "ultrapanel-backups"}, seal(`{"token":`+strconvQuote(token)+`}`, "secret")
	req, err = jobRequest(g, box, oauth)
	json.Unmarshal(req.GetSecret(), &sec)
	if err != nil || req.GetParams()["repository"] != "ultrapanel-backups/node-1" || sec.Rclone["type"] != "drive" || sec.Rclone["scope"] != "drive.file" ||
		sec.Rclone["client_id"] != "gcid" || sec.Rclone["client_secret"] != "gcs" || sec.Rclone["token"] != token {
		t.Fatalf("gdrive: %v %+v", err, sec)
	}
	o := g
	o.Provider, o.Config = "onedrive", map[string]string{"path": "bk", "drive_id": "b!xyz", "drive_type": "business"}
	sec.Rclone = nil
	req, err = jobRequest(o, box, oauth)
	json.Unmarshal(req.GetSecret(), &sec)
	if err != nil || sec.Rclone["type"] != "onedrive" || sec.Rclone["drive_id"] != "b!xyz" || sec.Rclone["drive_type"] != "business" ||
		sec.Rclone["client_id"] != "mcid" || sec.Rclone["client_secret"] != "" || sec.Rclone["token"] != token || req.GetParams()["repository"] != "bk/node-1" {
		t.Fatalf("onedrive: %v %+v", err, sec)
	}
	if _, err := jobRequest(o, box, nil); err == nil || !strings.Contains(err.Error(), "ULTRAPANEL_ONEDRIVE_CLIENT_ID") {
		t.Fatalf("no client set up: %v", err)
	}

	// Secrets sealed for another destination don't open.
	j.DestinationID = "0190dddd-0000-7000-8000-000000000002"
	if _, err := jobRequest(j, box, nil); err == nil {
		t.Fatal("a secret sealed for another destination must not open")
	}
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// Several jobs for one destination in a round use the token the first one left.
func TestFreshTokenOncePerRound(t *testing.T) {
	box, _ := secretbox.New(make([]byte, 32))
	const dest = "0190dddd-0000-7000-8000-000000000003"
	fresh := `{"token":` + strconvQuote(`{"access_token":"at","token_type":"Bearer","refresh_token":"rt","expiry":"2999-01-01T00:00:00Z"}`) + `}`
	a, _ := box.Seal([]byte(fresh), paneldb.BackupSecretAAD(dest, "secret"))
	b, _ := box.Seal([]byte(fresh), paneldb.BackupSecretAAD(dest, "secret"))
	m := &Manager{opt: Options{Secrets: box, OAuth: map[string]oauthdest.Provider{"gdrive": oauthdest.Google("c", "")}}}
	round := map[string][]byte{}
	j1 := paneldb.BackupJob{Provider: "gdrive", DestinationID: dest, SecretEnc: a}
	j2 := paneldb.BackupJob{Provider: "gdrive", DestinationID: dest, SecretEnc: b}
	if err := m.freshToken(context.Background(), &j1, round); err != nil {
		t.Fatal(err)
	}
	if err := m.freshToken(context.Background(), &j2, round); err != nil {
		t.Fatal(err)
	}
	if string(j2.SecretEnc) != string(a) {
		t.Fatal("the second job must use the round's token")
	}
	s3 := paneldb.BackupJob{Provider: "s3", SecretEnc: []byte("x")}
	if err := m.freshToken(context.Background(), &s3, round); err != nil || string(s3.SecretEnc) != "x" {
		t.Fatal("S3 destinations have no token")
	}
	none := &Manager{opt: Options{Secrets: box}}
	if err := none.freshToken(context.Background(), &j1, map[string][]byte{}); err == nil || !strings.Contains(err.Error(), "ULTRAPANEL_GDRIVE_CLIENT_ID") {
		t.Fatalf("no client: %v", err)
	}
}
