package agent

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/version"
)

const kindTenant = "tenant"

// Service implements agentv1.NodeAgentServer.
type Service struct {
	agentv1.UnimplementedNodeAgentServer

	NodeID   string
	Hostname string
	Roles    []string
	Applied  *AppliedStore
	Tenants  *TenantReconciler
	Sites    *SiteReconciler // nil without the web role
	DBs      *DBReconciler   // nil without the db role
	DNS      *DNSReconciler  // nil without the dns role
	Mail     *MailReconciler // nil without the mail role
	Backups  *BackupRunner   // nil on nodes without tenants (no web role)
	Usage    *UsageCollector // nil on nodes without tenants
	Moves    *Mover          // nil on nodes without tenants
	Imports  *Importer       // web nodes: imports of other panels\' backups
	Specs    *SpecStore
	Log      *slog.Logger

	// One lock per resource: Apply for the same resource is serialized, so the fencing
	// check and the write of the new generation can't interleave.
	locks sync.Map // key → *sync.Mutex
}

func (s *Service) lock(k string) func() {
	m, _ := s.locks.LoadOrStore(k, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Service) GetNodeInfo(ctx context.Context, _ *agentv1.GetNodeInfoRequest) (*agentv1.NodeInfo, error) {
	info := &agentv1.NodeInfo{
		NodeId: s.NodeID, Hostname: s.Hostname, Roles: s.Roles,
		AgentVersion: version.Version, OsRelease: osRelease(),
		CpuCores: uint32(runtime.NumCPU()), Now: timestamppb.Now(),
		ComponentVersions: map[string]string{"go": runtime.Version()},
	}
	hostFacts(info, s.Tenants.Root)
	return info, nil
}

func (s *Service) Apply(ctx context.Context, req *agentv1.ApplyRequest) (*agentv1.ApplyResponse, error) {
	if req.GetResourceId() == "" || req.GetGeneration() < 1 {
		return nil, status.Error(codes.InvalidArgument, "resource_id and generation >= 1 are required")
	}
	switch req.GetKind() {
	case agentv1.ResourceKind_RESOURCE_KIND_TENANT:
		spec := req.GetTenant()
		if spec == nil {
			return rejected(req, "MissingSpec", "tenant spec is required"), nil
		}
		return s.apply(ctx, kindTenant, req, func() ([]*agentv1.Condition, error) {
			conds, err := s.Tenants.Apply(ctx, spec, req.GetDeleted())
			if err != nil || s.Specs == nil {
				return conds, err
			}
			stored := proto.CloneOf(spec)
			stored.MailRelayPassword = nil // only the relay file keeps it
			if s.Sites == nil {
				return conds, s.Specs.Put(kindTenant, req.GetResourceId(), stored)
			}
			web, err := s.Sites.ApplyTenant(ctx, req.GetResourceId(), stored, req.GetDeleted())
			return append(conds, web...), err
		})
	case agentv1.ResourceKind_RESOURCE_KIND_DOMAIN:
		spec := req.GetDomain()
		if spec == nil {
			return rejected(req, "MissingSpec", "domain spec is required"), nil
		}
		if s.Sites == nil || !slices.Contains(s.Roles, "web") {
			return rejected(req, "NoWebRole", "this node does not have the web role"), nil
		}
		return s.apply(ctx, kindDomain, req, func() ([]*agentv1.Condition, error) {
			return s.Sites.Apply(ctx, req.GetResourceId(), spec, req.GetDeleted())
		})
	case agentv1.ResourceKind_RESOURCE_KIND_DATABASE:
		spec := req.GetDatabase()
		if spec == nil {
			return rejected(req, "MissingSpec", "database spec is required"), nil
		}
		if s.DBs == nil || !slices.Contains(s.Roles, "db") {
			return rejected(req, "NoDatabaseRole", "this node does not have the db role"), nil
		}
		return s.apply(ctx, kindDatabase, req, func() ([]*agentv1.Condition, error) {
			return s.DBs.ApplyDatabase(ctx, spec, req.GetDeleted())
		})
	case agentv1.ResourceKind_RESOURCE_KIND_DATABASE_USER:
		spec := req.GetDatabaseUser()
		if spec == nil {
			return rejected(req, "MissingSpec", "database user spec is required"), nil
		}
		if s.DBs == nil || !slices.Contains(s.Roles, "db") {
			return rejected(req, "NoDatabaseRole", "this node does not have the db role"), nil
		}
		// The spec may carry a password: it is used once and never logged or stored here.
		return s.apply(ctx, kindDatabaseUser, req, func() ([]*agentv1.Condition, error) {
			return s.DBs.ApplyUser(ctx, spec, req.GetDeleted())
		})
	case agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE:
		spec := req.GetDnsZone()
		if spec == nil {
			return rejected(req, "MissingSpec", "dns zone spec is required"), nil
		}
		if s.DNS == nil || !slices.Contains(s.Roles, "dns") {
			return rejected(req, "NoDNSRole", "this node does not have the dns role"), nil
		}
		return s.apply(ctx, kindDNSZone, req, func() ([]*agentv1.Condition, error) {
			return s.DNS.Apply(ctx, req.GetResourceId(), spec, req.GetDeleted())
		})
	case agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN, agentv1.ResourceKind_RESOURCE_KIND_MAILBOX, agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS:
		if s.Mail == nil || !slices.Contains(s.Roles, "mail") {
			return rejected(req, "NoMailRole", "this node does not have the mail role"), nil
		}
		id, del := req.GetResourceId(), req.GetDeleted()
		switch {
		case req.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN && req.GetMailDomain() != nil:
			return s.apply(ctx, kindMailDomain, req, func() ([]*agentv1.Condition, error) { return s.Mail.ApplyDomain(ctx, id, req.GetMailDomain(), del) })
		case req.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAILBOX && req.GetMailbox() != nil:
			// The spec carries a password hash: it goes to the passwd-file only, never to the log.
			return s.apply(ctx, kindMailbox, req, func() ([]*agentv1.Condition, error) { return s.Mail.ApplyMailbox(ctx, id, req.GetMailbox(), del) })
		case req.GetKind() == agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS && req.GetMailAlias() != nil:
			return s.apply(ctx, kindMailAlias, req, func() ([]*agentv1.Condition, error) { return s.Mail.ApplyAlias(ctx, id, req.GetMailAlias(), del) })
		}
		return rejected(req, "MissingSpec", "a mail spec matching the kind is required"), nil
	default:
		// The master keeps the change queued and retries; once this agent is upgraded it applies.
		return nil, status.Errorf(codes.Unimplemented, "this agent (%s) cannot apply %s yet", version.Version, req.GetKind())
	}
}

// apply runs fn under the resource lock with generation fencing.
func (s *Service) apply(ctx context.Context, kind string, req *agentv1.ApplyRequest, fn func() ([]*agentv1.Condition, error)) (*agentv1.ApplyResponse, error) {
	defer s.lock(kind + "/" + req.GetResourceId())()

	if prev, ok := s.Applied.Get(kind, req.GetResourceId()); ok && req.GetGeneration() <= prev.Generation {
		return &agentv1.ApplyResponse{Outcome: agentv1.ApplyOutcome_APPLY_OUTCOME_STALE, ObservedGeneration: prev.Generation}, nil
	}
	log := s.Log.With("kind", kind, "id", req.GetResourceId(), "gen", req.GetGeneration(), "outbox", req.GetIdempotencyKey())
	conds, err := fn()
	if errors.Is(err, ErrInvalidSpec) {
		log.Warn("spec rejected", "err", err)
		return rejected(req, "InvalidSpec", err.Error()), nil
	}
	if err != nil {
		// Transient (host command failed, tenant not ready yet): the master retries with backoff.
		log.Error("apply failed", "err", err)
		return nil, status.Error(codes.Unavailable, "apply failed: "+err.Error())
	}
	if err := s.Applied.Set(kind, req.GetResourceId(), Applied{Generation: req.GetGeneration(), Deleted: req.GetDeleted()}); err != nil {
		return nil, status.Error(codes.Internal, "record applied generation: "+err.Error())
	}
	log.Info("applied", "deleted", req.GetDeleted())
	return &agentv1.ApplyResponse{
		Outcome: agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED, ObservedGeneration: req.GetGeneration(), Conditions: conds,
	}, nil
}

func rejected(req *agentv1.ApplyRequest, reason, msg string) *agentv1.ApplyResponse {
	return &agentv1.ApplyResponse{
		Outcome:    agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED,
		Conditions: []*agentv1.Condition{cond("Ready", false, reason, msg)},
	}
}

func (s *Service) ListApplied(_ context.Context, req *agentv1.ListAppliedRequest) (*agentv1.ListAppliedResponse, error) {
	var kind string
	switch req.GetKind() {
	case agentv1.ResourceKind_RESOURCE_KIND_TENANT:
		kind = kindTenant
	case agentv1.ResourceKind_RESOURCE_KIND_DOMAIN:
		kind = kindDomain
	case agentv1.ResourceKind_RESOURCE_KIND_DATABASE:
		kind = kindDatabase
	case agentv1.ResourceKind_RESOURCE_KIND_DATABASE_USER:
		kind = kindDatabaseUser
	case agentv1.ResourceKind_RESOURCE_KIND_DNS_ZONE:
		kind = kindDNSZone
	case agentv1.ResourceKind_RESOURCE_KIND_MAIL_DOMAIN:
		kind = kindMailDomain
	case agentv1.ResourceKind_RESOURCE_KIND_MAILBOX:
		kind = kindMailbox
	case agentv1.ResourceKind_RESOURCE_KIND_MAIL_ALIAS:
		kind = kindMailAlias
	default:
		return &agentv1.ListAppliedResponse{}, nil
	}
	out := &agentv1.ListAppliedResponse{}
	for _, e := range s.Applied.List(kind) {
		out.Entries = append(out.Entries, &agentv1.ListAppliedResponse_Entry{ResourceId: e.ID, Generation: e.Generation, Deleted: e.Deleted})
	}
	return out, nil
}

func (s *Service) ListCertificates(context.Context, *agentv1.ListCertificatesRequest) (*agentv1.ListCertificatesResponse, error) {
	if s.Sites == nil || s.Sites.Certs == nil {
		return &agentv1.ListCertificatesResponse{}, nil
	}
	return &agentv1.ListCertificatesResponse{Certificates: s.Sites.Certs.List()}, nil
}

// osRelease returns PRETTY_NAME from /etc/os-release, or the Go OS name elsewhere.
func osRelease() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS + "/" + runtime.GOARCH
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

// CreateWebmailLogin makes a one-time webmail sign-in for a mailbox of this mail node.
func (s *Service) CreateWebmailLogin(_ context.Context, req *agentv1.CreateWebmailLoginRequest) (*agentv1.CreateWebmailLoginResponse, error) {
	if s.Mail == nil || !slices.Contains(s.Roles, "mail") {
		return nil, status.Error(codes.FailedPrecondition, "this node has no mail role")
	}
	token, err := s.Mail.WebmailLogin(req.GetAddress())
	switch {
	case errors.Is(err, ErrNoMailbox):
		return nil, status.Error(codes.NotFound, "the mailbox isn't on this mail server yet")
	case errors.Is(err, ErrMailboxDisabled):
		return nil, status.Error(codes.PermissionDenied, err.Error())
	case err != nil:
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &agentv1.CreateWebmailLoginResponse{Token: token}, nil
}

// PurgeVarnishCache drops cached pages of one tenant.
func (s *Service) PurgeVarnishCache(ctx context.Context, req *agentv1.PurgeVarnishCacheRequest) (*agentv1.PurgeVarnishCacheResponse, error) {
	if s.Sites == nil || !slices.Contains(s.Roles, "web") {
		return nil, status.Error(codes.FailedPrecondition, "this node does not have the web role")
	}
	if !reStoreName.MatchString(req.GetTenantResourceId()) {
		return nil, status.Error(codes.InvalidArgument, "tenant_resource_id is required")
	}
	dry, err := s.Sites.Purge(ctx, req)
	switch {
	case errors.Is(err, ErrBadPurge):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ErrNoCache):
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	case err != nil:
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return &agentv1.PurgeVarnishCacheResponse{DryRun: dry}, nil
}

// RunJob starts an imperative job: a backup, a restore, or a step of a move or an import.
func (s *Service) RunJob(_ context.Context, req *agentv1.RunJobRequest) (*agentv1.RunJobResponse, error) {
	if strings.HasPrefix(req.GetKind(), "move-") && s.Moves != nil {
		if err := s.Moves.Start(req); err != nil {
			return &agentv1.RunJobResponse{Message: err.Error()}, nil
		}
		return &agentv1.RunJobResponse{Accepted: true}, nil
	}
	if strings.HasPrefix(req.GetKind(), "import-") && s.Imports != nil {
		if err := s.Imports.Start(req); err != nil {
			return &agentv1.RunJobResponse{Message: err.Error()}, nil
		}
		return &agentv1.RunJobResponse{Accepted: true}, nil
	}
	if (req.GetKind() != "backup" && req.GetKind() != "restore") || s.Backups == nil {
		return &agentv1.RunJobResponse{Message: "this node can't run " + req.GetKind() + " jobs"}, nil
	}
	if err := s.Backups.Start(req); err != nil {
		return &agentv1.RunJobResponse{Message: err.Error()}, nil
	}
	return &agentv1.RunJobResponse{Accepted: true}, nil
}

// GetUsage measures every tenant on this node; none on a node without tenants.
func (s *Service) GetUsage(ctx context.Context, _ *agentv1.GetUsageRequest) (*agentv1.GetUsageResponse, error) {
	if s.Usage == nil {
		return &agentv1.GetUsageResponse{}, nil
	}
	samples, err := s.Usage.Collect(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "measuring usage: "+err.Error())
	}
	return &agentv1.GetUsageResponse{Samples: samples}, nil
}

// GetJob reports a job this agent started.
func (s *Service) GetJob(_ context.Context, req *agentv1.GetJobRequest) (*agentv1.JobProgress, error) {
	if s.Backups != nil {
		if j, ok := s.Backups.Get(req.GetJobId()); ok {
			return j, nil
		}
	}
	if s.Moves != nil {
		if j, ok := s.Moves.Get(req.GetJobId()); ok {
			return j, nil
		}
	}
	if s.Imports != nil {
		if j, ok := s.Imports.Get(req.GetJobId()); ok {
			return j, nil
		}
	}
	return nil, status.Error(codes.NotFound, "no such job on this node")
}

// Pull serves the node an account moves to (ADR-028).
func (s *Service) Pull(stream agentv1.NodeAgent_PullServer) error {
	if s.Moves == nil {
		return status.Error(codes.PermissionDenied, "no open move for this node")
	}
	return s.Moves.Serve(stream)
}
