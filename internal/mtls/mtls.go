// Package mtls builds TLS 1.3 configurations for the control plane <-> agent channel.
//
// Identities are SPIFFE-style URI SANs, not DNS names:
//
//	spiffe://ultrapanel/control-plane   the master (gRPC client)
//	spiffe://ultrapanel/node/<uuid>     a node agent (gRPC server)
//
// Both chain to the UltraPanel internal CA. Hostname verification is replaced by an
// exact URI-SAN match, so a valid cert for node A can never impersonate node B.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync/atomic"
)

const TrustDomain = "ultrapanel"

// ControlPlaneID is the URI SAN carried by the master's client certificate.
const ControlPlaneID = "spiffe://" + TrustDomain + "/control-plane"

// NodeID returns the URI SAN for a node.
func NodeID(nodeUUID string) string { return "spiffe://" + TrustDomain + "/node/" + nodeUUID }

// LoadCAPool reads a PEM bundle into a cert pool.
func LoadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("mtls: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("mtls: no certificates in CA bundle")
	}
	return pool, nil
}

// SPIFFEID extracts the single spiffe:// URI SAN of a certificate in our trust domain.
func SPIFFEID(cert *x509.Certificate) (string, error) {
	var found string
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		if found != "" {
			return "", errors.New("mtls: certificate has more than one spiffe URI")
		}
		found = u.String()
		if u.Host != TrustDomain {
			return "", fmt.Errorf("mtls: foreign trust domain %q", u.Host)
		}
	}
	if found == "" {
		return "", errors.New("mtls: certificate has no spiffe URI")
	}
	if _, err := url.Parse(found); err != nil {
		return "", err
	}
	return found, nil
}

// PeerHasID reports whether the verified peer leaf certificate carries exactly want.
func PeerHasID(cs tls.ConnectionState, want string) bool {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return false
	}
	id, err := SPIFFEID(cs.VerifiedChains[0][0])
	return err == nil && id == want
}

// Reloadable holds a key pair that can be swapped at runtime (certificate rotation).
type Reloadable struct {
	certFile, keyFile string
	cur               atomic.Pointer[tls.Certificate]
}

func NewReloadable(certFile, keyFile string) (*Reloadable, error) {
	r := &Reloadable{certFile: certFile, keyFile: keyFile}
	return r, r.Reload()
}

// Reload re-reads the key pair from disk. Existing connections are unaffected.
func (r *Reloadable) Reload() error {
	if r.certFile == "" {
		return errors.New("mtls: in-memory key pair has no files to reload")
	}
	kp, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("mtls: load key pair: %w", err)
	}
	r.cur.Store(&kp)
	return nil
}

// NewStatic holds an in-memory key pair (panel-api's control-plane certificate, which
// is issued at start and renewed with Set; it is never written to disk).
func NewStatic(c tls.Certificate) *Reloadable {
	r := &Reloadable{}
	r.cur.Store(&c)
	return r
}

// Set swaps in a new key pair. New handshakes use it; existing connections are unaffected.
func (r *Reloadable) Set(c tls.Certificate) { r.cur.Store(&c) }

func (r *Reloadable) get() *tls.Certificate { return r.cur.Load() }

// ServerConfig is used by panel-agent. A client certificate chaining to clientCAs is
// required at the handshake; the gRPC interceptor in internal/agent then checks that
// it carries the control-plane identity (a node certificate is not enough).
func ServerConfig(kp *Reloadable, clientCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return kp.get(), nil
		},
		NextProtos: []string{"h2"},
	}
}

// ClientConfig is used by panel-api to dial one specific node. The server chain is
// verified against roots and the leaf must carry exactly NodeID(nodeUUID).
func ClientConfig(kp *Reloadable, roots *x509.CertPool, nodeUUID string) *tls.Config {
	want := NodeID(nodeUUID)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return kp.get(), nil
		},
		// Standard hostname verification is replaced (not skipped) by VerifyConnection.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServer(cs, roots, want)
		},
		NextProtos: []string{"h2"},
	}
}

func verifyServer(cs tls.ConnectionState, roots *x509.CertPool, want string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("mtls: server sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("mtls: server chain: %w", err)
	}
	id, err := SPIFFEID(leaf)
	if err != nil {
		return err
	}
	if id != want {
		return fmt.Errorf("mtls: server identity %q, want %q", id, want)
	}
	return nil
}
