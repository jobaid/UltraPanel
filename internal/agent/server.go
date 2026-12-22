// Package agent is panel-agent: the gRPC NodeAgent service, its authorization, and
// the reconcilers that converge host state.
package agent

import (
	"context"
	"crypto/tls"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/mtls"
)

// Authorize enforces that an RPC comes from the control plane's identity. (TLS already
// required a certificate from our CA; this rejects node certificates.) The one exception
// is Pull, which another node calls during an account move (see streamAuth).
func Authorize(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "no peer")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || !mtls.PeerHasID(ti.State, mtls.ControlPlaneID) {
		return status.Error(codes.PermissionDenied, "control-plane certificate required")
	}
	return nil
}

func unaryAuth(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	if err := Authorize(ctx); err != nil {
		return nil, err
	}
	return h(ctx, req)
}

// PeerNode is the node id of a caller with a node certificate, or "".
func PeerNode(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.VerifiedChains) == 0 || len(ti.State.VerifiedChains[0]) == 0 {
		return ""
	}
	id, err := mtls.SPIFFEID(ti.State.VerifiedChains[0][0])
	if err != nil {
		return ""
	}
	node, ok := strings.CutPrefix(id, mtls.NodeID(""))
	if !ok || node == "" {
		return ""
	}
	return node
}

func streamAuth(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	// Pull checks the calling node against its move ticket itself (ADR-028).
	if info.FullMethod == agentv1.NodeAgent_Pull_FullMethodName && PeerNode(ss.Context()) != "" {
		return h(srv, ss)
	}
	if err := Authorize(ss.Context()); err != nil {
		return err
	}
	return h(srv, ss)
}

// Server bundles the gRPC server and its health service.
type Server struct {
	GRPC   *grpc.Server
	Health *health.Server
}

// NewServer builds the gRPC server. svc may be nil (health only).
func NewServer(tlsCfg *tls.Config, svc agentv1.NodeAgentServer) *Server {
	s := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.ChainUnaryInterceptor(unaryAuth),
		grpc.ChainStreamInterceptor(streamAuth),
		grpc.MaxRecvMsgSize(4<<20),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20e9, PermitWithoutStream: true}),
	)
	hs := health.NewServer()
	healthpb.RegisterHealthServer(s, hs)
	if svc != nil {
		agentv1.RegisterNodeAgentServer(s, svc)
	}
	return &Server{GRPC: s, Health: hs}
}

// SetServing flips the overall health status (e.g. NOT_SERVING while draining).
func (s *Server) SetServing(ok bool) {
	st := healthpb.HealthCheckResponse_NOT_SERVING
	if ok {
		st = healthpb.HealthCheckResponse_SERVING
	}
	s.Health.SetServingStatus("", st)
}
