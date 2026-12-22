// Package pki is the master's internal certificate authority (ADR-011).
//
// The CA signs exactly two kinds of leaf certificates:
//   - node certificates, from a CSR sent at enrollment: URI SAN spiffe://ultrapanel/node/<uuid>,
//     ServerAuth, 30 days
//   - the control-plane client certificate, created in memory by panel-api at start:
//     URI SAN spiffe://ultrapanel/control-plane, ClientAuth, 24 hours, renewed automatically
//
// The CA key lives on the master only (0600 file). Phase 6 moves it to a PKCS#11/TPM
// key or an offline root plus an online intermediate.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/jobaid/UltraPanel/internal/mtls"
)

const (
	caCertFile = "ca.crt"
	caKeyFile  = "ca.key"

	NodeCertTTL         = 30 * 24 * time.Hour
	ControlPlaneCertTTL = 24 * time.Hour
	clockSkew           = 5 * time.Minute
)

type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	key     crypto.Signer
	pool    *x509.CertPool
}

// LoadOrCreate loads the CA from dir, creating a new ECDSA P-256 CA (10 years) on first use.
func LoadOrCreate(dir string) (*CA, error) {
	certPath, keyPath := filepath.Join(dir, caCertFile), filepath.Join(dir, caKeyFile)
	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := create(dir, certPath, keyPath); err != nil {
			return nil, err
		}
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("pki: CA files are not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("pki: CA key is not a signer")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Cert: cert, CertPEM: certPEM, key: signer, pool: pool}, nil
}

func create(dir, certPath, keyPath string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "UltraPanel Internal CA", Organization: []string{"UltraPanel"}},
		NotBefore:             time.Now().Add(-clockSkew),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true, // signs leaves only
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedURIDomains:   []string{mtls.TrustDomain}, // name constraint: spiffe://ultrapanel/... only
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	// Key first with O_EXCL so two processes can't race to create different CAs.
	if err := writeExclusive(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	return writeExclusive(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// Pool returns a pool containing only this CA.
func (c *CA) Pool() *x509.CertPool { return c.pool }

// Fingerprint is base64url(SHA-256(CA cert DER)). Join tokens carry it so a new
// agent can check it received the genuine CA.
func (c *CA) Fingerprint() string { return Fingerprint(c.Cert.Raw) }

func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SignedCert is an issued leaf.
type SignedCert struct {
	DER      []byte
	PEM      []byte
	Serial   string
	NotAfter time.Time
}

// SignNodeCSR issues a node certificate for nodeID: a server certificate, and a client
// one for dialing another node during an account move (ADR-028). Only the CSR's public key
// is used. Subject and SANs come from us, never from the CSR.
func (c *CA) SignNodeCSR(csrDER []byte, nodeID string) (SignedCert, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return SignedCert{}, fmt.Errorf("pki: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return SignedCert{}, fmt.Errorf("pki: CSR signature: %w", err) // proves possession of the key
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return SignedCert{}, errors.New("pki: ECDSA key must be P-256 or P-384")
		}
	case ed25519.PublicKey:
	default:
		return SignedCert{}, errors.New("pki: node key must be ECDSA P-256/P-384 or Ed25519")
	}
	u, err := url.Parse(mtls.NodeID(nodeID))
	if err != nil {
		return SignedCert{}, err
	}
	return c.sign(csr.PublicKey, pkix.Name{CommonName: "node " + nodeID}, u, NodeCertTTL, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
}

// IssueControlPlane creates a fresh in-memory key and client certificate for panel-api.
func (c *CA) IssueControlPlane() (tls.Certificate, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, time.Time{}, err
	}
	u, _ := url.Parse(mtls.ControlPlaneID)
	sc, err := c.sign(&key.PublicKey, pkix.Name{CommonName: "UltraPanel control plane"}, u, ControlPlaneCertTTL, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return tls.Certificate{}, time.Time{}, err
	}
	leaf, _ := x509.ParseCertificate(sc.DER)
	return tls.Certificate{Certificate: [][]byte{sc.DER}, PrivateKey: key, Leaf: leaf}, sc.NotAfter, nil
}

func (c *CA) sign(pub crypto.PublicKey, subj pkix.Name, uri *url.URL, ttl time.Duration, eku ...x509.ExtKeyUsage) (SignedCert, error) {
	now := time.Now()
	serial := randomSerial()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subj,
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.key)
	if err != nil {
		return SignedCert{}, err
	}
	return SignedCert{
		DER: der, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Serial: serial.Text(16), NotAfter: tmpl.NotAfter,
	}, nil
}
