package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "UltraPanel test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue writes a leaf cert+key to dir and returns a Reloadable for it.
func (ca *testCA) issue(t *testing.T, dir, name, spiffe string, eku x509.ExtKeyUsage) *Reloadable {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(spiffe)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		URIs:         []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	cf, kf := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	r, err := NewReloadable(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func handshake(t *testing.T, srv, cli *tls.Config) (tls.ConnectionState, error, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s, c := tls.Server(a, srv), tls.Client(b, cli)
	errc := make(chan error, 1)
	go func() { errc <- s.Handshake() }()
	cerr := c.Handshake()
	if cerr != nil {
		b.Close() // unblock the server side
	}
	serr := <-errc
	return s.ConnectionState(), serr, cerr
}

func TestMutualTLSIdentity(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	const node = "0193a0b2-0000-7000-8000-000000000001"
	nodeKP := ca.issue(t, dir, "node", NodeID(node), x509.ExtKeyUsageServerAuth)
	cpKP := ca.issue(t, dir, "cp", ControlPlaneID, x509.ExtKeyUsageClientAuth)

	cs, serr, cerr := handshake(t, ServerConfig(nodeKP, ca.pool), ClientConfig(cpKP, ca.pool, node))
	if serr != nil || cerr != nil {
		t.Fatalf("handshake: server=%v client=%v", serr, cerr)
	}
	if !PeerHasID(cs, ControlPlaneID) {
		t.Fatal("server did not see control-plane identity")
	}
}

func TestClientRejectsWrongNode(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	nodeKP := ca.issue(t, dir, "node", NodeID("node-a"), x509.ExtKeyUsageServerAuth)
	cpKP := ca.issue(t, dir, "cp", ControlPlaneID, x509.ExtKeyUsageClientAuth)

	_, _, cerr := handshake(t, ServerConfig(nodeKP, ca.pool), ClientConfig(cpKP, ca.pool, "node-b"))
	if cerr == nil {
		t.Fatal("client accepted a certificate for a different node")
	}
}

func TestClientRejectsForeignCA(t *testing.T) {
	dir := t.TempDir()
	good, evil := newCA(t), newCA(t)
	const node = "node-a"
	nodeKP := evil.issue(t, dir, "node", NodeID(node), x509.ExtKeyUsageServerAuth)
	cpKP := good.issue(t, dir, "cp", ControlPlaneID, x509.ExtKeyUsageClientAuth)

	_, _, cerr := handshake(t, ServerConfig(nodeKP, good.pool), ClientConfig(cpKP, good.pool, node))
	if cerr == nil {
		t.Fatal("client accepted a server chain from a foreign CA")
	}
}
