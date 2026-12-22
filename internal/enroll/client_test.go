package enroll

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/pki"
)

func TestParseToken(t *testing.T) {
	s43 := strings.Repeat("a", 43)
	if sec, fp, err := ParseToken(" opj1." + s43 + "." + s43 + "\n"); err != nil || sec != s43 || fp != s43 {
		t.Fatalf("valid token: %q %q %v", sec, fp, err)
	}
	for _, bad := range []string{"", "opj_" + s43, "opj1." + s43, "opj2." + s43 + "." + s43, "opj1." + s43 + "." + s43 + ".x", "opj1.short." + s43} {
		if _, _, err := ParseToken(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A man-in-the-middle that answers with its own CA (and a cert it signed) must be refused,
// because the CA does not match the fingerprint inside the join token.
func TestEnrollRefusesWrongCA(t *testing.T) {
	genuine, _ := pki.LoadOrCreate(t.TempDir())
	evil, _ := pki.LoadOrCreate(t.TempDir())

	mitm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		json.NewDecoder(r.Body).Decode(&req)
		b, _ := pem.Decode([]byte(req.CSRPEM))
		cert, err := evil.SignNodeCSR(b.Bytes, "n1")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(Response{NodeID: "n1", Hostname: "h", CertificatePEM: string(cert.PEM), CAPEM: string(evil.CertPEM)})
	}))
	defer mitm.Close()

	token := FormatToken(strings.Repeat("s", 43), genuine.Fingerprint())
	dir := t.TempDir()
	_, err := Enroll(context.Background(), ClientOptions{MasterURL: mitm.URL, Token: token, Dir: dir, AllowHTTP: true})
	if err == nil || !strings.Contains(err.Error(), "does not match the fingerprint") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := LoadState(dir); statErr == nil {
		t.Fatal("identity was written despite the failure")
	}
}
