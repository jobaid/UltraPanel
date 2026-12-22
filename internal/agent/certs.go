package agent

import (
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
	"log/slog"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
)

// Issuer obtains a certificate for the given names (first = primary). It returns the
// PEM chain (leaf first) and the PEM private key.
type Issuer interface {
	Name() string // "letsencrypt"
	Obtain(ctx context.Context, sans []string) (chainPEM, keyPEM []byte, err error)
}

// CertState is the persisted state of one domain's certificate.
type CertState struct {
	DomainID    string    `json:"domain_id"`
	Name        string    `json:"name"`
	SANs        []string  `json:"sans"`
	State       string    `json:"state"` // pending | issued | failed
	Issuer      string    `json:"issuer,omitempty"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Attempts    int       `json:"attempts,omitempty"`
	NextAttempt time.Time `json:"next_attempt"`
}

const (
	renewBefore  = 30 * 24 * time.Hour
	firstBackoff = 5 * time.Minute
	maxBackoff   = 6 * time.Hour
)

// CertManager issues and renews site certificates in the background. Until a real
// certificate exists, each site uses a self-signed placeholder, so OLS can always load
// the vhost and answer the ACME HTTP-01 challenge on :80.
type CertManager struct {
	StateFile string                               // JSON file in the agent state dir
	CertFiles func(domain string) (string, string) // fullchain, privkey paths
	FS        HostFS
	Issuer    Issuer // nil: ACME disabled (dry run, or terms not accepted)
	Disabled  string // why Issuer is nil, reported as last_error
	OnIssued  func() // called after new files are written (reload OLS)
	Log       *slog.Logger
	Now       func() time.Time

	mu    sync.Mutex
	certs map[string]*CertState
	wake  chan struct{}
}

func (m *CertManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Load reads persisted state. Call once before Run.
func (m *CertManager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certs = map[string]*CertState{}
	m.wake = make(chan struct{}, 1)
	b, err := os.ReadFile(m.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &m.certs)
}

func (m *CertManager) saveLocked() error {
	b, _ := json.MarshalIndent(m.certs, "", " ")
	if err := os.MkdirAll(filepath.Dir(m.StateFile), 0o700); err != nil {
		return err
	}
	tmp := m.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.StateFile)
}

func (m *CertManager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Want makes sure the domain has certificate files (a placeholder if needed) and
// schedules ACME issuance when the names changed or no real certificate exists.
func (m *CertManager) Want(domainID, name string, sans []string) error {
	cert, key := m.CertFiles(name)
	if !m.FS.Exists(cert) || !m.FS.Exists(key) {
		chain, k, err := selfSigned(sans)
		if err != nil {
			return err
		}
		if err := m.FS.WriteFile(key, k, 0o600); err != nil {
			return err
		}
		if err := m.FS.WriteFile(cert, chain, 0o644); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.certs[domainID]
	if ok && cur.Name == name && slices.Equal(cur.SANs, sans) {
		return nil // nothing changed; the renewal loop keeps it current
	}
	st := &CertState{DomainID: domainID, Name: name, SANs: slices.Clone(sans), State: "pending", NextAttempt: m.now()}
	if m.Issuer == nil {
		st.LastError = m.Disabled
	}
	m.certs[domainID] = st
	if err := m.saveLocked(); err != nil {
		return err
	}
	m.kick()
	return nil
}

// Forget drops a domain's certificate state and files.
func (m *CertManager) Forget(domainID, name string) error {
	m.mu.Lock()
	delete(m.certs, domainID)
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	cert, _ := m.CertFiles(name)
	return m.FS.RemoveAll(path.Dir(cert))
}

// List reports all certificate states, sorted by domain.
func (m *CertManager) List() []*agentv1.CertificateStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*agentv1.CertificateStatus, 0, len(m.certs))
	for _, c := range m.certs {
		cs := &agentv1.CertificateStatus{
			DomainResourceId: c.DomainID, Name: c.Name, Sans: c.SANs, State: c.State, Issuer: c.Issuer,
			LastError: c.LastError, NextAttempt: timestamppb.New(c.NextAttempt),
		}
		if !c.NotBefore.IsZero() {
			cs.NotBefore, cs.NotAfter = timestamppb.New(c.NotBefore), timestamppb.New(c.NotAfter)
		}
		out = append(out, cs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Run issues due certificates until ctx is cancelled.
func (m *CertManager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// RunOnce processes every certificate that is due now.
func (m *CertManager) RunOnce(ctx context.Context) {
	if m.Issuer == nil {
		return
	}
	m.mu.Lock()
	var due []CertState
	for _, c := range m.certs {
		if !m.now().Before(c.NextAttempt) {
			due = append(due, *c)
		}
	}
	m.mu.Unlock()

	issued := false
	for _, c := range due {
		if ctx.Err() != nil {
			return
		}
		octx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		chain, key, err := m.Issuer.Obtain(octx, c.SANs)
		cancel()
		var nb, na time.Time
		if err == nil {
			nb, na, err = m.install(c.Name, c.SANs, chain, key)
		}
		m.mu.Lock()
		cur, ok := m.certs[c.DomainID]
		if !ok || !slices.Equal(cur.SANs, c.SANs) {
			m.mu.Unlock()
			continue // removed or changed while we were issuing; the next round handles it
		}
		if err != nil {
			cur.Attempts++
			cur.LastError = truncateErr(err)
			if cur.State != "issued" { // a failed renewal keeps the still-valid certificate
				cur.State = "failed"
			}
			cur.NextAttempt = m.now().Add(backoff(cur.Attempts))
			m.Log.Warn("certificate issuance failed", "domain", c.Name, "attempt", cur.Attempts, "err", err)
		} else {
			cur.State, cur.Issuer, cur.NotBefore, cur.NotAfter = "issued", m.Issuer.Name(), nb, na
			cur.LastError, cur.Attempts = "", 0
			cur.NextAttempt = na.Add(-renewBefore)
			issued = true
			m.Log.Info("certificate issued", "domain", c.Name, "not_after", na)
		}
		m.saveLocked()
		m.mu.Unlock()
	}
	if issued && m.OnIssued != nil {
		m.OnIssued()
	}
}

func backoff(attempts int) time.Duration {
	d := firstBackoff << min(attempts-1, 10)
	return min(d, maxBackoff)
}

func truncateErr(err error) string {
	s := err.Error()
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return s
}

// install checks the issued chain covers the names and matches the key, then writes it.
func (m *CertManager) install(name string, sans []string, chainPEM, keyPEM []byte) (time.Time, time.Time, error) {
	block, _ := pem.Decode(chainPEM)
	if block == nil {
		return time.Time{}, time.Time{}, errors.New("issuer returned no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	for _, n := range sans {
		if err := leaf.VerifyHostname(n); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("issued certificate does not cover %s", n)
		}
	}
	cert, key := m.CertFiles(name)
	if err := m.FS.WriteFile(key, keyPEM, 0o600); err != nil {
		return time.Time{}, time.Time{}, err
	}
	if err := m.FS.WriteFile(cert, chainPEM, 0o644); err != nil {
		return time.Time{}, time.Time{}, err
	}
	return leaf.NotBefore, leaf.NotAfter, nil
}

// selfSigned makes a 30-day placeholder certificate for the names.
func selfSigned(sans []string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	cn := "ultrapanel-placeholder"
	if len(sans) > 0 {
		cn = sans[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn, Organization: []string{"UltraPanel placeholder"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

// EnsureDefaultCert writes the listener's fallback certificate if missing.
func EnsureDefaultCert(fsys HostFS, cert, key string) error {
	if fsys.Exists(cert) && fsys.Exists(key) {
		return nil
	}
	c, k, err := selfSigned(nil)
	if err != nil {
		return err
	}
	if err := fsys.WriteFile(key, k, 0o600); err != nil {
		return err
	}
	return fsys.WriteFile(cert, c, 0o644)
}
