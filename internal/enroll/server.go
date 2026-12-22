package enroll

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/pki"
)

// Request is the JSON body of POST /api/v1/enroll.
type Request struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Hostname     string `json:"hostname"`      // the machine's own hostname, informational
	AgentVersion string `json:"agent_version"` // e.g. "0.2.0"
}

// Response is returned on success.
type Response struct {
	NodeID         string   `json:"node_id"`
	Hostname       string   `json:"hostname"` // as registered by the admin
	Roles          []string `json:"roles"`
	CertificatePEM string   `json:"certificate_pem"`
	CAPEM          string   `json:"ca_pem"`
}

type errorBody struct {
	Error string `json:"error"`
}

// Handler serves POST /api/v1/enroll. It needs no session: the join token is the credential.
func Handler(db *paneldb.DB, ca *pki.CA, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		ip := peerIP(r)
		fail := func(status int, msg string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(errorBody{Error: msg})
		}

		ok, err := db.RateLimitHit(ctx, "enroll:ip:"+ip.String(), 20, 10*time.Minute)
		if err != nil {
			log.Error("enroll rate limit", "err", err)
			fail(http.StatusInternalServerError, "internal error")
			return
		}
		if !ok {
			fail(http.StatusTooManyRequests, "too many enrollment attempts; wait 10 minutes")
			return
		}

		var req Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			fail(http.StatusBadRequest, "invalid JSON body")
			return
		}
		secret, fp, err := ParseToken(req.Token)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		if fp != ca.Fingerprint() {
			fail(http.StatusBadRequest, "this join token was issued by a different UltraPanel master")
			return
		}
		block, _ := pem.Decode([]byte(req.CSRPEM))
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			fail(http.StatusBadRequest, "csr_pem must be a PEM CERTIFICATE REQUEST")
			return
		}

		var cert pki.SignedCert
		res, err := db.EnrollNode(ctx, secret, truncate(req.AgentVersion, 40), func(nodeID string) (string, time.Time, error) {
			var err error
			cert, err = ca.SignNodeCSR(block.Bytes, nodeID)
			return cert.Serial, cert.NotAfter, err
		})
		if errors.Is(err, paneldb.ErrNotFound) {
			db.Audit(ctx, paneldb.AuditEntry{Via: "agent", IP: ip, Action: "node.enroll_rejected",
				Details: map[string]string{"reason": "invalid, used or expired token", "hostname": truncate(req.Hostname, 253)}})
			fail(http.StatusUnauthorized, "join token is invalid, already used, or expired")
			return
		}
		if err != nil {
			log.Warn("enrollment failed", "err", err)
			fail(http.StatusBadRequest, "enrollment failed: "+err.Error())
			return
		}
		db.Audit(ctx, paneldb.AuditEntry{Via: "agent", IP: ip, Action: "node.enrolled", TargetKind: "node", TargetID: res.NodeID,
			Details: map[string]string{"reported_hostname": truncate(req.Hostname, 253), "cert_serial": cert.Serial}})
		log.Info("node enrolled", "node_id", res.NodeID, "hostname", res.Hostname)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(Response{
			NodeID: res.NodeID, Hostname: res.Hostname, Roles: res.Roles,
			CertificatePEM: string(cert.PEM), CAPEM: string(ca.CertPEM),
		})
	})
}

func peerIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
