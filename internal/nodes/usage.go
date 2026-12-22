package nodes

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

// usage asks every ready node what its tenants use and stores it (Phase 6).
func (m *Manager) usage(ctx context.Context) {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		m.log.Warn("usage: list nodes", "err", err)
		return
	}
	var wg sync.WaitGroup
	for _, n := range list {
		if n.Status != "ready" {
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); m.collectUsage(ctx, n) }()
	}
	wg.Wait()
}

func (m *Manager) collectUsage(ctx context.Context, n paneldb.EnrolledNode) {
	cl, err := m.client(n)
	if err != nil {
		m.log.Warn("usage: client", "node", n.Hostname, "err", err)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, m.opt.CallTimeout)
	at := time.Now()
	resp, err := cl.GetUsage(cctx, &agentv1.GetUsageRequest{})
	cancel()
	if err != nil {
		if status.Code(err) != codes.Unimplemented { // older agent
			m.log.Warn("usage", "node", n.Hostname, "err", err)
		}
		return
	}
	reports := make([]paneldb.UsageReport, 0, len(resp.GetSamples()))
	for _, s := range resp.GetSamples() {
		r := paneldb.UsageReport{UID: s.GetUnixUid(), Disk: s.GetDiskBytes(), Inodes: s.GetInodes(), Memory: s.GetMemoryBytes(), CPUUsecTotal: s.GetCpuUsecTotal()}
		for _, b := range s.GetDatabaseBytes() {
			r.DB += b
		}
		reports = append(reports, r)
	}
	if _, err := m.db.RecordUsage(ctx, n.ID, at, reports); err != nil {
		m.log.Warn("usage: record", "node", n.Hostname, "err", err)
	}
}
