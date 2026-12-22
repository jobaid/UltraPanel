package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

// backupTimeout: a run with no outcome after this long is given up.
const backupTimeout = 24 * time.Hour

// backups queues due runs, follows running ones and starts the next run on each node
// (ADR-023). The panel is the only scheduler; a node runs one backup or restore at a time.
func (m *Manager) backups(ctx context.Context) {
	if _, err := m.db.QueueBackups(ctx, time.Now()); err != nil {
		m.log.Warn("backups: queue", "err", err)
	}
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		m.log.Warn("backups: nodes", "err", err)
		return
	}
	byID := map[string]paneldb.EnrolledNode{}
	for _, n := range list {
		byID[n.ID] = n
	}
	finish := func(id, state, snapshot string, added *int64, msg string) {
		if err := m.db.FinishBackupRun(ctx, id, state, snapshot, added, msg); err != nil {
			m.log.Warn("backups: finish", "run", id, "err", err)
		}
	}

	running, err := m.db.RunningBackups(ctx)
	if err != nil {
		m.log.Warn("backups: running", "err", err)
		return
	}
	for _, r := range running {
		j, err := m.getJob(ctx, byID[r.NodeID], r.RunID)
		switch {
		case status.Code(err) == codes.NotFound:
			finish(r.RunID, "failed", "", nil, "the node no longer knows this job (its agent state was lost)")
		case err != nil && time.Since(r.StartedAt) > backupTimeout:
			finish(r.RunID, "failed", "", nil, "no answer from the node for 24 hours: "+err.Error())
		case err != nil:
		case j.GetState() == agentv1.JobProgress_SUCCEEDED:
			var added *int64
			if n, err := strconv.ParseInt(j.GetResult()["bytes_added"], 10, 64); err == nil {
				added = &n
			}
			finish(r.RunID, "succeeded", j.GetResult()["snapshot_id"], added, j.GetMessage())
		case j.GetState() == agentv1.JobProgress_FAILED || j.GetState() == agentv1.JobProgress_CANCELLED:
			finish(r.RunID, "failed", "", nil, j.GetMessage())
		case time.Since(r.StartedAt) > backupTimeout:
			finish(r.RunID, "failed", "", nil, "still running after 24 hours")
		}
	}

	jobs, err := m.db.ClaimBackupRuns(ctx)
	if err != nil {
		m.log.Warn("backups: claim", "err", err)
		return
	}
	fresh := map[string][]byte{} // destinations refreshed this round
	for _, j := range jobs {
		err := m.freshToken(ctx, &j, fresh)
		var req *agentv1.RunJobRequest
		if err == nil {
			req, err = jobRequest(j, m.opt.Secrets, m.opt.OAuth)
		}
		if err == nil {
			err = m.runJob(ctx, byID[j.NodeID], req)
		}
		if err != nil {
			finish(j.RunID, "failed", "", nil, err.Error())
		}
	}
}

func (m *Manager) getJob(ctx context.Context, n paneldb.EnrolledNode, id string) (*agentv1.JobProgress, error) {
	if n.ID == "" {
		return nil, errors.New("the node isn't enrolled")
	}
	cl, err := m.client(n)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return cl.GetJob(cctx, &agentv1.GetJobRequest{JobId: id})
}

func (m *Manager) runJob(ctx context.Context, n paneldb.EnrolledNode, req *agentv1.RunJobRequest) error {
	if n.ID == "" {
		return errors.New("the account's node isn't enrolled")
	}
	cl, err := m.client(n)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, m.opt.CallTimeout)
	defer cancel()
	resp, err := cl.RunJob(cctx, req)
	if err != nil {
		return fmt.Errorf("the node didn't take the job: %s", status.Convert(err).Message())
	}
	if !resp.GetAccepted() {
		return fmt.Errorf("the node refused the job: %s", resp.GetMessage())
	}
	return nil
}

// jobRequest is a run's RunJob request: the destination's secrets opened, its rclone
// remote and the repository (one per node, so nodes don't wait on each other's locks; a
// restore reads the repository of the node the backup was made on).
func jobRequest(j paneldb.BackupJob, secrets *secretbox.Box, oauth map[string]oauthdest.Provider) (*agentv1.RunJobRequest, error) {
	if secrets == nil {
		return nil, errors.New("this panel has no key to open the destination's credentials")
	}
	raw, err := secrets.Open(j.SecretEnc, paneldb.BackupSecretAAD(j.DestinationID, "secret"))
	if err != nil {
		return nil, fmt.Errorf("open the destination's credentials: %w", err)
	}
	var sec map[string]string
	if err := json.Unmarshal(raw, &sec); err != nil {
		return nil, err
	}
	pw, err := secrets.Open(j.ResticEnc, paneldb.BackupSecretAAD(j.DestinationID, "restic"))
	if err != nil {
		return nil, fmt.Errorf("open the repository password: %w", err)
	}
	c := j.Config
	rc := map[string]string{"type": j.Provider}
	var repo string
	switch j.Provider {
	case "s3":
		rc["provider"], rc["endpoint"], rc["access_key_id"], rc["secret_access_key"] = "Other", c["endpoint"], sec["access_key_id"], sec["secret_access_key"]
		if c["region"] != "" {
			rc["region"] = c["region"]
		}
		repo = path.Join(c["bucket"], c["path"], j.RepoNodeID)
	case "sftp":
		// rclone wants the key on one line, with \n for the line breaks.
		rc["host"], rc["user"], rc["key_pem"] = c["host"], c["user"], strings.ReplaceAll(strings.TrimSpace(sec["key_pem"]), "\n", `\n`)
		if c["port"] != "" {
			rc["port"] = c["port"]
		}
		repo = path.Join(c["path"], j.RepoNodeID)
	case "gdrive", "onedrive":
		p, ok := oauth[j.Provider]
		if !ok {
			return nil, fmt.Errorf("%s destinations aren't set up on this panel (ULTRAPANEL_%s_CLIENT_ID)", j.Provider, strings.ToUpper(j.Provider))
		}
		// rclone refreshes the access token with the same client during long jobs.
		rc["client_id"], rc["token"] = p.ClientID, sec["token"]
		if p.ClientSecret != "" {
			rc["client_secret"] = p.ClientSecret
		}
		if j.Provider == "gdrive" {
			rc["type"], rc["scope"] = "drive", "drive.file"
		} else {
			rc["drive_id"], rc["drive_type"] = c["drive_id"], c["drive_type"]
		}
		repo = path.Join(c["path"], j.RepoNodeID)
	default:
		return nil, fmt.Errorf("unknown destination type %q", j.Provider)
	}
	secret, _ := json.Marshal(map[string]any{"rclone": rc, "restic_password": string(pw)})
	params := map[string]string{"repository": repo, "databases": strings.Join(j.Databases, ",")}
	if j.Kind == "restore" {
		params["snapshot"] = j.SnapshotID
		if j.Files {
			params["files"] = "1"
		}
	} else {
		params["retention_days"] = strconv.Itoa(j.RetentionDays)
	}
	return &agentv1.RunJobRequest{JobId: j.RunID, Kind: j.Kind, UnixUid: uint32(j.UID), Secret: secret, Params: params}, nil
}

// freshToken makes an OAuth destination's access token good for the next minutes before a
// job: the panel refreshes it and saves the new token, so a provider that rotates refresh
// tokens (Microsoft) keeps working, and a refused sign-in shows on the Backups page. Each
// destination is refreshed at most once per round.
func (m *Manager) freshToken(ctx context.Context, j *paneldb.BackupJob, fresh map[string][]byte) error {
	if j.Provider != "gdrive" && j.Provider != "onedrive" {
		return nil
	}
	if enc, ok := fresh[j.DestinationID]; ok {
		j.SecretEnc = enc
		return nil
	}
	p, ok := m.opt.OAuth[j.Provider]
	if !ok || m.opt.Secrets == nil {
		return fmt.Errorf("%s destinations aren't set up on this panel (ULTRAPANEL_%s_CLIENT_ID)", j.Provider, strings.ToUpper(j.Provider))
	}
	aad := paneldb.BackupSecretAAD(j.DestinationID, "secret")
	raw, err := m.opt.Secrets.Open(j.SecretEnc, aad)
	if err != nil {
		return fmt.Errorf("open the destination's sign-in: %w", err)
	}
	var sec map[string]string
	if err := json.Unmarshal(raw, &sec); err != nil {
		return err
	}
	t, err := oauthdest.ParseRclone(sec["token"])
	if err != nil {
		return err
	}
	if time.Until(t.Expiry) > 15*time.Minute {
		fresh[j.DestinationID] = j.SecretEnc
		return nil
	}
	nt, err := p.Refresh(ctx, t.RefreshToken)
	if errors.Is(err, oauthdest.ErrRevoked) {
		if err := m.db.NeedsReauth(ctx, j.DestinationID); err != nil {
			m.log.Warn("backups: mark destination", "err", err)
		}
		return fmt.Errorf("%s refused the saved sign-in: reconnect the destination on the Backups page", p.Name)
	}
	if err != nil {
		return err
	}
	sec["token"] = nt.Rclone()
	raw, _ = json.Marshal(sec)
	enc, err := m.opt.Secrets.Seal(raw, aad)
	if err != nil {
		return err
	}
	if err := m.db.SaveBackupSecret(ctx, j.DestinationID, enc); err != nil {
		return err
	}
	j.SecretEnc, fresh[j.DestinationID] = enc, enc
	return nil
}
