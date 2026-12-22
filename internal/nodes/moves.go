package nodes

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// moves drives account moves (ADR-028) one step at a time. A step that finishes at once
// lets the next one start in the same round, so the freeze doesn't wait for the ticker.
func (m *Manager) moves(ctx context.Context) {
	for range 10 {
		list, err := m.db.OpenMoves(ctx)
		if err != nil || len(list) == 0 {
			if err != nil {
				m.log.Warn("moves: list", "err", err)
			}
			return
		}
		nodes, err := m.db.EnrolledNodes(ctx)
		if err != nil {
			m.log.Warn("moves: nodes", "err", err)
			return
		}
		byID := map[string]paneldb.EnrolledNode{}
		for _, n := range nodes {
			byID[n.ID] = n
		}
		progress := false
		for _, mv := range list {
			if m.moveStep(ctx, mv, byID) {
				progress = true
			}
		}
		if !progress {
			return
		}
	}
}

func newJobID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// moveStep runs or follows the move's current step. It reports whether the move changed.
func (m *Manager) moveStep(ctx context.Context, mv paneldb.MoveWork, nodes map[string]paneldb.EnrolledNode) bool {
	src, dst := nodes[mv.Source], nodes[mv.Target]
	log := m.log.With("move", mv.ID, "state", mv.State)
	params := func(kv ...string) map[string]string {
		p := map[string]string{"move_id": mv.ID, "databases": strings.Join(mv.Databases, ","), "domains": strings.Join(mv.Sites, ",")}
		for i := 0; i+1 < len(kv); i += 2 {
			p[kv[i]] = kv[i+1]
		}
		return p
	}
	// job starts the step's job on n, then reports whether it has finished. start is
	// set when the node didn't take the job (it may be down for a while).
	job := func(n paneldb.EnrolledNode, kind string, p map[string]string) (done bool, start, err error) {
		if mv.JobID == "" {
			id := newJobID()
			if err := m.runJob(ctx, n, &agentv1.RunJobRequest{JobId: id, Kind: kind, UnixUid: mv.UID, Params: p}); err != nil {
				return false, err, nil
			}
			if err := m.db.SetMoveJob(ctx, mv.ID, mv.State, id); err != nil {
				log.Warn("moves: record job", "err", err)
			}
			return false, nil, nil
		}
		j, err := m.getJob(ctx, n, mv.JobID)
		switch {
		case status.Code(err) == codes.NotFound:
			return false, nil, fmt.Errorf("%s lost the job (its agent restarted)", n.Hostname)
		case err != nil: // unreachable for now
			return false, nil, nil
		case j.GetState() == agentv1.JobProgress_SUCCEEDED:
			return true, nil, nil
		case j.GetState() == agentv1.JobProgress_FAILED || j.GetState() == agentv1.JobProgress_CANCELLED:
			return false, nil, errors.New(j.GetMessage())
		}
		return false, nil, nil
	}
	advance := func(to string) bool {
		ok, err := m.db.AdvanceMove(ctx, mv.ID, mv.State, to)
		if err != nil {
			log.Warn("moves: advance", "to", to, "err", err)
		}
		return ok
	}
	fail := func(err error) bool {
		if err := m.db.FailMove(ctx, mv.ID, err.Error()); err != nil {
			log.Warn("moves: fail", "err", err)
		}
		return true
	}
	// Before the switch, a failure gives the account back to the old node.
	thaw := func(err error) bool {
		log.Warn("moves: thawing", "err", err)
		if err := m.db.ThawMove(ctx, mv.ID, mv.State, err.Error()); err != nil {
			log.Warn("moves: thaw", "err", err)
		}
		return true
	}
	// After the switch, and for the thaw itself, a step is retried until it works.
	retry := func(err error) bool {
		log.Warn("moves: will retry", "err", err)
		if err := m.db.SetMoveJob(ctx, mv.ID, mv.State, ""); err != nil {
			log.Warn("moves: reset job", "err", err)
		}
		return false
	}

	switch mv.State {
	case "open":
		done, start, err := job(src, "move-open", params("target_node", mv.Target))
		if err = errors.Join(start, err); err != nil {
			return fail(err)
		}
		return done && advance("copy")
	case "copy", "final":
		final := map[bool]string{true: "1", false: "0"}[mv.State == "final"]
		done, start, err := job(dst, "move-copy", params("source_node", mv.Source, "source_endpoint", src.Endpoint, "final", final))
		if err = errors.Join(start, err); err != nil {
			return thaw(fmt.Errorf("copying to %s: %w", dst.Hostname, err))
		}
		switch {
		case !done:
			return false
		case mv.State == "copy":
			err = m.db.FreezeMove(ctx, mv.ID)
		default:
			err = m.db.SwitchMove(ctx, mv.ID, m.seal)
		}
		if err != nil {
			log.Warn("moves: next step", "err", err) // a database error: tried again next round
			return false
		}
		m.Kick()
		return true
	case "freeze":
		ok, err := m.db.MoveFrozen(ctx, mv.AccountID)
		switch {
		case err != nil:
			log.Warn("moves: frozen", "err", err)
		case ok:
			return advance("stop")
		case mv.FreezeStarted != nil && time.Since(*mv.FreezeStarted) > m.opt.MoveFreezeWait:
			return thaw(fmt.Errorf("%s didn't apply the freeze within %s", src.Hostname, m.opt.MoveFreezeWait))
		}
		return false
	case "stop":
		done, start, err := job(src, "move-stop", params())
		if err = errors.Join(start, err); err != nil {
			return thaw(fmt.Errorf("stopping the account on %s: %w", src.Hostname, err))
		}
		return done && advance("final")
	case "converge":
		ok, err := m.db.MoveConverged(ctx, mv.AccountID)
		if err != nil {
			log.Warn("moves: converged", "err", err)
		}
		return ok && advance("cleanup")
	case "cleanup":
		if mv.FreezeEnded != nil && time.Since(*mv.FreezeEnded) < m.opt.MoveGrace {
			return false
		}
		if mv.JobID == "" {
			if err := m.cleanUp(ctx, mv.ID, src); err != nil {
				log.Warn("moves: cleanup", "err", err) // the old node may be down: tried again
				return false
			}
		}
		done, start, err := job(src, "move-close", params("side", "source"))
		if err = errors.Join(start, err); err != nil {
			return retry(err)
		}
		return done && advance("close")
	case "close":
		done, start, err := job(dst, "move-close", params("side", "target"))
		if err = errors.Join(start, err); err != nil {
			return retry(err)
		}
		return done && advance("done")
	case "thaw":
		done, start, err := job(src, "move-thaw", params())
		switch {
		case start != nil:
			return retry(start) // the MySQL users stay locked until the old node answers
		case err != nil:
			return fail(fmt.Errorf("unlocking the account on %s: %w", src.Hostname, err))
		case done:
			return fail(errors.New(""))
		}
	}
	return false
}

// cleanUp sends the old node the deletions the switch saved, straight to it.
func (m *Manager) cleanUp(ctx context.Context, moveID string, src paneldb.EnrolledNode) error {
	items, err := m.db.MoveCleanup(ctx, moveID)
	if err != nil {
		return err
	}
	if len(items) > 0 && src.ID == "" {
		return errors.New("the old node isn't enrolled")
	}
	for _, it := range items {
		req, err := BuildApply(it, m.opt.Secrets)
		if err != nil {
			return err
		}
		cl, err := m.client(src)
		if err != nil {
			return err
		}
		cctx, cancel := context.WithTimeout(ctx, m.opt.CallTimeout)
		resp, err := cl.Apply(cctx, req)
		cancel()
		if err != nil {
			return fmt.Errorf("delete %s %s on %s: %w", it.Kind, it.ResourceID, src.Hostname, err)
		}
		if resp.GetOutcome() == agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED {
			m.log.Warn("moves: the old node refused a deletion", "kind", it.Kind, "id", it.ResourceID, "conditions", resp.GetConditions())
		}
		if err := m.db.CleanedUp(ctx, moveID, it.ID); err != nil {
			return err
		}
	}
	return nil
}

// seal seals a one-shot outbox secret (the moved account's new mail relay password).
func (m *Manager) seal(plaintext, aad []byte) ([]byte, error) {
	if m.opt.Secrets == nil {
		return nil, errors.New("this panel has no key to seal secrets")
	}
	return m.opt.Secrets.Seal(plaintext, aad)
}
