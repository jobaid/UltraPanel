// Package nodes is the master's side of the node connection (ADR-011):
//
//   - one mTLS gRPC connection per enrolled node, authenticated with the control-plane
//     certificate (in memory, 24 h, renewed automatically) and verifying the node's
//     exact SPIFFE ID
//   - a heartbeat that marks nodes ready/offline and records their facts
//   - the outbox dispatcher: woken by LISTEN/NOTIFY, with a periodic sweep as a safety
//     net, it delivers pending changes as Apply calls and records the result with
//     generation fencing
package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/mtls"
	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/pki"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

type Options struct {
	HeartbeatEvery time.Duration  // default 15s
	SweepEvery     time.Duration  // default 10s
	CallTimeout    time.Duration  // default 30s per Apply, 5s per heartbeat
	BatchSize      int            // default 20
	UsageEvery     time.Duration  // how often nodes are asked what their tenants use; default 15m
	MoveEvery      time.Duration  // how often account moves and imports are followed; default 2s
	MoveFreezeWait time.Duration  // how long the old node may take to apply a move's freeze; default 2m
	MoveGrace      time.Duration  // how long the old node keeps a moved account frozen; default 1h
	Secrets        *secretbox.Box // opens one-shot outbox secrets (database passwords)
	// OAuth providers for Google Drive and OneDrive destinations, by id ("gdrive",
	// "onedrive"); the panel refreshes their tokens before each job (ADR-025).
	OAuth map[string]oauthdest.Provider
}

type Manager struct {
	db   *paneldb.DB
	ca   *pki.CA
	log  *slog.Logger
	opt  Options
	cert *mtls.Reloadable

	certMu     sync.Mutex
	certExpiry time.Time

	mu    sync.Mutex
	conns map[string]*conn

	kick chan struct{}
}

type conn struct {
	endpoint string
	cc       *grpc.ClientConn
	client   agentv1.NodeAgentClient
}

func New(db *paneldb.DB, ca *pki.CA, log *slog.Logger, opt Options) (*Manager, error) {
	if opt.HeartbeatEvery <= 0 {
		opt.HeartbeatEvery = 15 * time.Second
	}
	if opt.SweepEvery <= 0 {
		opt.SweepEvery = 10 * time.Second
	}
	if opt.CallTimeout <= 0 {
		opt.CallTimeout = 30 * time.Second
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = 20
	}
	if opt.UsageEvery <= 0 {
		opt.UsageEvery = 15 * time.Minute
	}
	if opt.MoveEvery <= 0 {
		opt.MoveEvery = 2 * time.Second
	}
	if opt.MoveFreezeWait <= 0 {
		opt.MoveFreezeWait = 2 * time.Minute
	}
	if opt.MoveGrace <= 0 {
		opt.MoveGrace = time.Hour
	}
	cert, exp, err := ca.IssueControlPlane()
	if err != nil {
		return nil, err
	}
	return &Manager{
		db: db, ca: ca, log: log, opt: opt,
		cert: mtls.NewStatic(cert), certExpiry: exp,
		conns: map[string]*conn{}, kick: make(chan struct{}, 1),
	}, nil
}

// Kick wakes the dispatcher (non-blocking).
func (m *Manager) Kick() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Run blocks until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(8)
	go func() { defer wg.Done(); m.listen(ctx) }()
	go func() { defer wg.Done(); m.every(ctx, m.opt.HeartbeatEvery, m.heartbeat) }()
	go func() { defer wg.Done(); m.dispatchLoop(ctx) }()
	go func() { defer wg.Done(); m.every(ctx, time.Hour, m.renewCert) }()
	go func() { defer wg.Done(); m.every(ctx, m.opt.SweepEvery, m.backups) }()
	go func() { defer wg.Done(); m.every(ctx, m.opt.UsageEvery, m.usage) }()
	go func() { defer wg.Done(); m.every(ctx, m.opt.MoveEvery, m.moves) }()
	go func() { defer wg.Done(); m.every(ctx, m.opt.MoveEvery, m.imports) }()
	wg.Wait()
	m.mu.Lock()
	for _, c := range m.conns {
		c.cc.Close()
	}
	m.mu.Unlock()
}

func (m *Manager) every(ctx context.Context, d time.Duration, fn func(context.Context)) {
	fn(ctx)
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn(ctx)
		}
	}
}

func (m *Manager) listen(ctx context.Context) {
	for ctx.Err() == nil {
		err := m.db.Listen(ctx, paneldb.ChannelOutbox, func(string) { m.Kick() })
		if err != nil && ctx.Err() == nil {
			m.log.Warn("outbox listener lost; retrying in 5s (sweep keeps running)", "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	}
}

func (m *Manager) renewCert(context.Context) {
	m.certMu.Lock()
	defer m.certMu.Unlock()
	if time.Until(m.certExpiry) > 8*time.Hour {
		return
	}
	cert, exp, err := m.ca.IssueControlPlane()
	if err != nil {
		m.log.Error("control-plane certificate renewal failed", "err", err)
		return
	}
	m.cert.Set(cert)
	m.certExpiry = exp
	m.log.Info("control-plane certificate renewed", "not_after", exp)
}

// client returns (creating if needed) the gRPC client for a node.
func (m *Manager) client(n paneldb.EnrolledNode) (agentv1.NodeAgentClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.conns[n.ID]; ok {
		if c.endpoint == n.Endpoint {
			return c.client, nil
		}
		c.cc.Close()
		delete(m.conns, n.ID)
	}
	tlsCfg := mtls.ClientConfig(m.cert, m.ca.Pool(), n.ID)
	cc, err := grpc.NewClient("passthrough:///"+n.Endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
	)
	if err != nil {
		return nil, err
	}
	c := &conn{endpoint: n.Endpoint, cc: cc, client: agentv1.NewNodeAgentClient(cc)}
	m.conns[n.ID] = c
	return c.client, nil
}

// ── heartbeat

func (m *Manager) heartbeat(ctx context.Context) {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		m.log.Warn("heartbeat: list nodes", "err", err)
		return
	}
	var wg sync.WaitGroup
	for _, n := range list {
		wg.Add(1)
		go func() { defer wg.Done(); m.beat(ctx, n) }()
	}
	wg.Wait()
}

func (m *Manager) beat(ctx context.Context, n paneldb.EnrolledNode) {
	cl, err := m.client(n)
	if err != nil {
		m.log.Warn("heartbeat: client", "node", n.Hostname, "err", err)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	info, err := cl.GetNodeInfo(cctx, &agentv1.GetNodeInfoRequest{})
	cancel()
	if err != nil {
		if n.Status == "ready" {
			m.log.Warn("node unreachable", "node", n.Hostname, "err", err)
			if err := m.db.NodeUnreachable(ctx, n.ID); err == nil {
				m.db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: "node.offline", TargetKind: "node", TargetID: n.ID,
					Details: map[string]string{"error": truncate(err2s(err), 300)}})
			}
		}
		return
	}
	became, err := m.db.NodeSeen(ctx, n.ID, paneldb.NodeFacts{
		AgentVersion: info.GetAgentVersion(), OSRelease: info.GetOsRelease(),
		Capacity: map[string]any{
			"cpu_cores": info.GetCpuCores(), "memory_bytes": info.GetMemoryBytes(), "kernel": info.GetKernel(),
			"tenant_fs_bytes_total": info.GetTenantFsBytesTotal(), "tenant_fs_bytes_free": info.GetTenantFsBytesFree(),
		},
	})
	if err != nil {
		m.log.Warn("heartbeat: record", "node", n.Hostname, "err", err)
		return
	}
	m.syncCerts(ctx, n, cl)
	if became {
		m.log.Info("node ready", "node", n.Hostname, "agent", info.GetAgentVersion())
		m.db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: "node.ready", TargetKind: "node", TargetID: n.ID,
			Details: map[string]string{"agent_version": info.GetAgentVersion(), "os": info.GetOsRelease()}})
		m.Kick()
	}
}

// syncCerts copies the node's certificate states into the certificates table.
func (m *Manager) syncCerts(ctx context.Context, n paneldb.EnrolledNode, cl agentv1.NodeAgentClient) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	resp, err := cl.ListCertificates(cctx, &agentv1.ListCertificatesRequest{})
	cancel()
	if err != nil {
		if status.Code(err) != codes.Unimplemented { // older agent
			m.log.Warn("list certificates", "node", n.Hostname, "err", err)
		}
		return
	}
	reports := make([]paneldb.CertReport, 0, len(resp.GetCertificates()))
	for _, c := range resp.GetCertificates() {
		r := paneldb.CertReport{DomainID: c.GetDomainResourceId(), State: c.GetState(), Issuer: c.GetIssuer(), LastError: truncate(c.GetLastError(), 500)}
		if c.GetNotAfter() != nil {
			nb, na := c.GetNotBefore().AsTime(), c.GetNotAfter().AsTime()
			r.NotBefore, r.NotAfter = &nb, &na
		}
		reports = append(reports, r)
	}
	if err := m.db.SyncCertificates(ctx, n.ID, reports); err != nil {
		m.log.Warn("sync certificates", "node", n.Hostname, "err", err)
	}
}

// ── dispatcher

func (m *Manager) dispatchLoop(ctx context.Context) {
	t := time.NewTicker(m.opt.SweepEvery)
	defer t.Stop()
	for {
		m.dispatch(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-t.C:
		}
	}
}

func (m *Manager) dispatch(ctx context.Context) {
	ids, err := m.db.NodesWithPendingOutbox(ctx)
	if err != nil {
		if ctx.Err() == nil {
			m.log.Warn("dispatch: list pending", "err", err)
		}
		return
	}
	nodesByID := map[string]paneldb.EnrolledNode{}
	if len(ids) > 0 {
		list, err := m.db.EnrolledNodes(ctx)
		if err != nil {
			m.log.Warn("dispatch: list nodes", "err", err)
			return
		}
		for _, n := range list {
			nodesByID[n.ID] = n
		}
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		n, ok := nodesByID[id]
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				sent, err := m.db.DispatchOutbox(ctx, n.ID, m.opt.BatchSize, func(ctx context.Context, it paneldb.OutboxItem) error {
					return m.deliver(ctx, n, it)
				})
				if err != nil {
					m.log.Warn("dispatch", "node", n.Hostname, "err", err)
					return
				}
				if sent == 0 { // keep going while delivering: a later generation of the same
					return // resource only becomes due once the earlier one is through
				}
			}
		}()
	}
	wg.Wait()
}

// WebmailLogin asks a mail node for a one-time webmail sign-in for one of its mailboxes.
func (m *Manager) WebmailLogin(ctx context.Context, nodeID, address string) (string, error) {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := cl.CreateWebmailLogin(cctx, &agentv1.CreateWebmailLoginRequest{Address: address})
	if err != nil {
		return "", errors.New(status.Convert(err).Message())
	}
	return resp.GetToken(), nil
}

func (m *Manager) clientByID(ctx context.Context, nodeID string) (agentv1.NodeAgentClient, error) {
	list, err := m.db.EnrolledNodes(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range list {
		if n.ID == nodeID {
			return m.client(n)
		}
	}
	return nil, errors.New("the server isn't enrolled")
}

// PurgeCache asks an account's node to drop cached pages. The caller has checked that the
// viewer may do this to req's account; the node uses the account's own purge token.
func (m *Manager) PurgeCache(ctx context.Context, nodeID string, req *agentv1.PurgeVarnishCacheRequest) error {
	cl, err := m.clientByID(ctx, nodeID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := cl.PurgeVarnishCache(cctx, req); err != nil {
		return errors.New(status.Convert(err).Message())
	}
	return nil
}

// addPurgeToken puts the account's purge token into a tenant change on its way to the
// node. It is added here so that it is never in the outbox, not even sealed. Accounts with
// the cache off get theirs too: PHP has it from the start and needn't restart for the cache.
func (m *Manager) addPurgeToken(ctx context.Context, req *agentv1.ApplyRequest) error {
	v := req.GetTenant().GetVarnish()
	if req.Deleted || v == nil {
		return nil
	}
	enc, err := m.db.VarnishToken(ctx, req.ResourceId, m.seal)
	if err != nil {
		return fmt.Errorf("purge token: %w", err)
	}
	if m.opt.Secrets == nil {
		return errors.New("purge token: this panel has no key to open secrets")
	}
	token, err := m.opt.Secrets.Open(enc, paneldb.VarnishTokenAAD(req.ResourceId))
	if err != nil {
		return fmt.Errorf("purge token: %w", err)
	}
	v.PurgeToken = string(token)
	return nil
}

// openSecret opens a row's one-shot sealed password.
func openSecret(it paneldb.OutboxItem, secrets *secretbox.Box) (string, error) {
	if secrets == nil {
		return "", errors.New("a sealed password is queued but this panel has no key to open it")
	}
	pw, err := secrets.Open(it.SecretEnc, paneldb.SecretAAD(it.Kind, it.ResourceID, it.Generation))
	if err != nil {
		return "", fmt.Errorf("open sealed password: %w", err)
	}
	return string(pw), nil
}

// BuildApply turns an outbox row into an ApplyRequest. The payload is the JSON form of
// the kind's proto spec; a top-level "deleted": true marks a tombstone.
func BuildApply(it paneldb.OutboxItem, secrets *secretbox.Box) (*agentv1.ApplyRequest, error) {
	req := &agentv1.ApplyRequest{
		ResourceId: it.ResourceID, Generation: it.Generation, IdempotencyKey: strconv.FormatInt(it.ID, 10),
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(it.Payload, &fields); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if d, ok := fields["deleted"]; ok {
		req.Deleted = string(d) == "true"
		delete(fields, "deleted")
	}
	body, _ := json.Marshal(fields)
	un := protojson.UnmarshalOptions{DiscardUnknown: true}
	switch it.Kind {
	case paneldb.KindTenant:
		spec := &agentv1.TenantSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("tenant payload: %w", err)
		}
		if it.SecretEnc != nil { // a new mail relay password
			pw, err := openSecret(it, secrets)
			if err != nil {
				return nil, err
			}
			spec.MailRelayPassword = proto.String(pw)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_TENANT
		req.Spec = &agentv1.ApplyRequest_Tenant{Tenant: spec}
	case paneldb.KindDomain:
		spec := &agentv1.DomainSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("domain payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_DOMAIN
		req.Spec = &agentv1.ApplyRequest_Domain{Domain: spec}
	case paneldb.KindDatabase:
		spec := &agentv1.DatabaseSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("database payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_DATABASE
		req.Spec = &agentv1.ApplyRequest_Database{Database: spec}
	case paneldb.KindDatabaseUser:
		spec := &agentv1.DatabaseUserSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("database user payload: %w", err)
		}
		if it.SecretEnc != nil {
			pw, err := openSecret(it, secrets)
			if err != nil {
				return nil, err
			}
			spec.Password = proto.String(pw)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_DATABASE_USER
		req.Spec = &agentv1.ApplyRequest_DatabaseUser{DatabaseUser: spec}
	case paneldb.KindDNSZone:
		spec := &agentv1.DNSZoneSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("dns zone payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE
		req.Spec = &agentv1.ApplyRequest_DnsZone{DnsZone: spec}
	case paneldb.KindMailDomain:
		spec := &agentv1.MailDomainSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("mail domain payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN
		req.Spec = &agentv1.ApplyRequest_MailDomain{MailDomain: spec}
	case paneldb.KindMailbox:
		spec := &agentv1.MailboxSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("mailbox payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_MAILBOX
		req.Spec = &agentv1.ApplyRequest_Mailbox{Mailbox: spec}
	case paneldb.KindMailAlias:
		spec := &agentv1.MailAliasSpec{}
		if err := un.Unmarshal(body, spec); err != nil {
			return nil, fmt.Errorf("mail alias payload: %w", err)
		}
		req.Kind = agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS
		req.Spec = &agentv1.ApplyRequest_MailAlias{MailAlias: spec}
	default:
		return nil, fmt.Errorf("%s changes can't be delivered by this panel version yet", it.Kind)
	}
	return req, nil
}

type condJSON struct {
	Type    string    `json:"type"`
	Status  bool      `json:"status"`
	Reason  string    `json:"reason,omitempty"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

func conditionsJSON(cs []*agentv1.Condition) json.RawMessage {
	if len(cs) == 0 {
		return nil
	}
	out := make([]condJSON, 0, len(cs))
	for _, c := range cs {
		out = append(out, condJSON{c.GetType(), c.GetStatus(), c.GetReason(), c.GetMessage(), c.GetAt().AsTime().UTC()})
	}
	b, _ := json.Marshal(out)
	return b
}

func ready(cs []*agentv1.Condition) bool {
	for _, c := range cs {
		if c.GetType() == "Ready" {
			return c.GetStatus()
		}
	}
	return false
}

func (m *Manager) deliver(ctx context.Context, n paneldb.EnrolledNode, it paneldb.OutboxItem) error {
	req, err := BuildApply(it, m.opt.Secrets)
	if err != nil {
		return err // stays queued; retried with backoff (fixed by upgrading the panel)
	}
	if err := m.addPurgeToken(ctx, req); err != nil {
		return err
	}
	cl, err := m.client(n)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, m.opt.CallTimeout)
	resp, err := cl.Apply(cctx, req)
	cancel()
	if err != nil {
		return fmt.Errorf("apply on %s: %w", n.Hostname, err)
	}
	log := m.log.With("node", n.Hostname, "kind", it.Kind, "id", it.ResourceID, "gen", it.Generation)
	switch resp.GetOutcome() {
	case agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED, agentv1.ApplyOutcome_APPLY_OUTCOME_STALE:
		if _, err := m.db.Observe(ctx, it.Kind, it.ResourceID, resp.GetObservedGeneration(), conditionsJSON(resp.GetConditions())); err != nil {
			return err
		}
		if it.Kind == paneldb.KindMailDomain && !req.Deleted {
			for _, c := range resp.GetConditions() {
				if c.GetType() == "DKIMKey" && c.GetStatus() {
					// The node made the key; the panel publishes its public half in DNS.
					if err := m.db.SetDKIMKey(ctx, it.ResourceID, c.GetMessage()); err != nil {
						log.Warn("dkim key not stored", "err", err)
					}
				}
			}
		}
		if it.Kind == paneldb.KindTenant && !req.Deleted && ready(resp.GetConditions()) {
			if ok, err := m.db.MarkAccountActive(ctx, it.ResourceID); err == nil && ok {
				m.db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: "account.provisioned", TargetKind: "account", TargetID: it.ResourceID,
					Details: map[string]string{"node": n.Hostname}})
			}
		}
		log.Info("change applied", "outcome", resp.GetOutcome().String())
		return nil
	case agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED:
		// Retrying the same spec can't help: record why and stop.
		log.Warn("node rejected change", "conditions", string(conditionsJSON(resp.GetConditions())))
		if err := m.db.SetConditions(ctx, it.Kind, it.ResourceID, conditionsJSON(resp.GetConditions())); err != nil {
			return err
		}
		m.db.Audit(ctx, paneldb.AuditEntry{Via: "system", Action: string(it.Kind) + ".rejected", TargetKind: string(it.Kind), TargetID: it.ResourceID,
			Details: map[string]string{"node": n.Hostname}})
		return nil
	default:
		return errors.New("node returned an unknown outcome " + resp.GetOutcome().String())
	}
}

func err2s(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
