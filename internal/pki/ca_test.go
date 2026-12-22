package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/jobaid/UltraPanel/internal/mtls"
)

func csrFor(t *testing.T, key any, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCAPersistsAndSigns(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Fingerprint() != again.Fingerprint() {
		t.Fatal("CA changed between loads")
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR asks for an evil CN; the CA must ignore it.
	sc, err := ca.SignNodeCSR(csrFor(t, key, "spiffe://ultrapanel/control-plane"), "node-1")
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(sc.DER)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("node cert does not verify: %v", err)
	}
	if id, err := mtls.SPIFFEID(leaf); err != nil || id != mtls.NodeID("node-1") {
		t.Fatalf("SAN = %q, %v", id, err)
	}
	// A node dials another node only for an account move; the agent's Authorize keeps
	// node certificates out of every other RPC.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("node cert must also be a client cert: %v", err)
	}

	cp, _, err := ca.IssueControlPlane()
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := mtls.SPIFFEID(cp.Leaf); id != mtls.ControlPlaneID {
		t.Fatalf("control plane SAN = %q", id)
	}
}

func TestSignRejectsBadCSRs(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := csrFor(t, key, "x")
	der[len(der)-5] ^= 0xff // corrupt the signature
	if _, err := ca.SignNodeCSR(der, "n"); err == nil {
		t.Fatal("tampered CSR accepted")
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := ca.SignNodeCSR(csrFor(t, rsaKey, "x"), "n"); err == nil {
		t.Fatal("RSA key accepted")
	}
	if _, err := ca.SignNodeCSR([]byte("garbage"), "n"); err == nil {
		t.Fatal("garbage accepted")
	}
}
