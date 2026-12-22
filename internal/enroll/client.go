package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ourpanel/ourpanel/internal/mtls"
	"github.com/ourpanel/ourpanel/internal/pki"
)

// Files the agent keeps in its directory.
const (
	CertFile  = "node.crt"
	KeyFile   = "node.key"
	CAFile    = "ca.crt"
	StateFile = "node.json"
)

// NodeState is saved as node.json next to the certificate.
type NodeState struct {
	NodeID     string    `json:"node_id"`
	Hostname   string    `json:"hostname"`
	Roles      []string  `json:"roles"`
	MasterURL  string    `json:"master_url"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

type ClientOptions struct {
	MasterURL    string // https://panel.example.com
	Token        string
	Dir          string // where node.key / node.crt / ca.crt / node.json are written
	AgentVersion string
	AllowHTTP    bool // local development only
	Force        bool // replace an existing identity (re-enrollment)
	HTTPClient   *http.Client
}

// Enroll runs the agent side of enrollment and writes the node identity to opt.Dir.
func Enroll(ctx context.Context, opt ClientOptions) (NodeState, error) {
	var st NodeState
	_, wantFP, err := ParseToken(opt.Token)
	if err != nil {
		return st, err
	}
	u, err := url.Parse(strings.TrimRight(opt.MasterURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return st, errors.New("enroll: -master must be an absolute https:// URL")
	}
	if u.Scheme == "http" && !opt.AllowHTTP {
		return st, errors.New("enroll: refusing plain http:// master (the join token could be sniffed); use https:// or -insecure-http for local development")
	}
	if _, err := os.Stat(filepath.Join(opt.Dir, CertFile)); err == nil && !opt.Force {
		return st, fmt.Errorf("enroll: %s already holds a node identity; use -force to replace it", opt.Dir)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return st, err
	}
	host, _ := os.Hostname()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}}, key)
	if err != nil {
		return st, err
	}
	body, _ := json.Marshal(Request{
		Token: opt.Token, Hostname: host, AgentVersion: opt.AgentVersion,
		CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String()+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return st, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := opt.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return st, fmt.Errorf("enroll: contact master: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e errorBody
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return st, fmt.Errorf("enroll: master refused (%d): %s", resp.StatusCode, e.Error)
		}
		return st, fmt.Errorf("enroll: master returned HTTP %d", resp.StatusCode)
	}
	var out Response
	if err := json.Unmarshal(raw, &out); err != nil {
		return st, fmt.Errorf("enroll: bad response: %w", err)
	}

	// ── verify everything before trusting it
	caBlock, _ := pem.Decode([]byte(out.CAPEM))
	if caBlock == nil {
		return st, errors.New("enroll: response has no CA certificate")
	}
	if got := pki.Fingerprint(caBlock.Bytes); got != wantFP {
		return st, errors.New("enroll: the master's CA does not match the fingerprint in the join token; refusing to trust it")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return st, err
	}
	leafBlock, _ := pem.Decode([]byte(out.CertificatePEM))
	if leafBlock == nil {
		return st, errors.New("enroll: response has no node certificate")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		return st, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return st, fmt.Errorf("enroll: node certificate does not chain to the CA: %w", err)
	}
	if id, err := mtls.SPIFFEID(leaf); err != nil || id != mtls.NodeID(out.NodeID) {
		return st, errors.New("enroll: node certificate carries the wrong identity")
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return st, errors.New("enroll: node certificate is not for this node's key")
	}

	// ── save: key first, cert last, so a half-written identity is never loadable
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return st, err
	}
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return st, err
	}
	st = NodeState{NodeID: out.NodeID, Hostname: out.Hostname, Roles: out.Roles, MasterURL: u.String(), EnrolledAt: time.Now().UTC()}
	stJSON, _ := json.MarshalIndent(st, "", "  ")
	writes := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600},
		{CAFile, []byte(out.CAPEM), 0o644},
		{StateFile, stJSON, 0o644},
		{CertFile, []byte(out.CertificatePEM), 0o644},
	}
	for _, f := range writes {
		if err := writeAtomic(filepath.Join(opt.Dir, f.name), f.data, f.mode); err != nil {
			return st, err
		}
	}
	return st, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// LoadState reads node.json.
func LoadState(dir string) (NodeState, error) {
	var st NodeState
	b, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}
