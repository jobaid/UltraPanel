package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/cpbackup"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// imports drives open imports (ADR-031): the node reads the backup, and after the admin
// confirmed, unpacks and loads it.
func (m *Manager) imports(ctx context.Context) {
	list, err := m.db.OpenImports(ctx)
	if err != nil {
		m.log.Warn("imports: list", "err", err)
	}
	if len(list) == 0 {
		return
	}
	nodes, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		m.log.Warn("imports: nodes", "err", err)
		return
	}
	for _, w := range list {
		i := slices.IndexFunc(nodes, func(n paneldb.EnrolledNode) bool { return n.ID == w.NodeID })
		if i < 0 {
			err = m.db.FinishImport(ctx, w.ID, "the account's node isn't enrolled")
		} else {
			err = m.importStep(ctx, w, nodes[i])
		}
		if err != nil {
			m.log.Warn("imports", "import", w.ID, "state", w.State, "err", err)
		}
	}
}

func (m *Manager) importStep(ctx context.Context, w paneldb.ImportWork, n paneldb.EnrolledNode) error {
	fail := func(err error) error { return m.db.FinishImport(ctx, w.ID, err.Error()) }
	if w.JobID == "" {
		req, err := m.importRequest(w)
		if err != nil {
			return fail(err)
		}
		if req == nil {
			return nil // the node isn't done making the sites and databases
		}
		if err := m.runJob(ctx, n, req); err != nil {
			return fail(err)
		}
		return m.db.SetImportJob(ctx, w.ID, w.State, req.JobId)
	}
	j, err := m.getJob(ctx, n, w.JobID)
	switch {
	case status.Code(err) == codes.NotFound:
		return fail(fmt.Errorf("%s lost the job (its agent restarted)", n.Hostname))
	case err != nil:
		return nil // unreachable for now
	case j.GetState() == agentv1.JobProgress_FAILED || j.GetState() == agentv1.JobProgress_CANCELLED:
		return fail(errors.New(j.GetMessage()))
	case j.GetState() != agentv1.JobProgress_SUCCEEDED:
		return nil
	case w.State == "load":
		return m.db.FinishImport(ctx, w.ID, "")
	}
	var s cpbackup.Summary
	if err := json.Unmarshal([]byte(j.GetResult()["summary"]), &s); err != nil {
		return fail(errors.New("the node's report can't be read"))
	}
	return m.db.ImportInspected(ctx, w.ID, &s)
}

// importRequest is the job for the import's step; nil if it can't start yet.
func (m *Manager) importRequest(w paneldb.ImportWork) (*agentv1.RunJobRequest, error) {
	req := &agentv1.RunJobRequest{JobId: newJobID(), Kind: "import-inspect", UnixUid: w.UID, Params: map[string]string{"file": w.File}}
	if w.State == "inspect" {
		return req, nil
	}
	if !w.Set {
		return nil, nil
	}
	req.Kind = "import-run"
	var dbs []string
	for from, to := range w.Plan.Databases {
		dbs = append(dbs, from+"="+to)
	}
	req.Params["docroots"], req.Params["databases"], req.Params["db_user"] = strings.Join(w.Plan.Docroots, ","), strings.Join(dbs, ","), w.Plan.User
	if len(w.SecretEnc) > 0 {
		if m.opt.Secrets == nil {
			return nil, errors.New("this panel has no key to open the database password")
		}
		pw, err := m.opt.Secrets.Open(w.SecretEnc, paneldb.ImportSecretAAD(w.ID))
		if err != nil {
			return nil, fmt.Errorf("open the database password: %w", err)
		}
		req.Secret = pw
	}
	return req, nil
}
