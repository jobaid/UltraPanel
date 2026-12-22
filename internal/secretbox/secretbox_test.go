package secretbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kek")
	box, err := LoadOrCreateKEK(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Size() != 32 {
		t.Fatalf("kek size %d", st.Size())
	}
	again, err := LoadOrCreateKEK(path)
	if err != nil {
		t.Fatal(err)
	}

	aad := []byte("outbox:database_user:u1:1")
	sealed, err := box.Seal([]byte("hunter2-long-password"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("hunter2")) {
		t.Fatal("plaintext visible in sealed value")
	}
	pt, err := again.Open(sealed, aad)
	if err != nil || string(pt) != "hunter2-long-password" {
		t.Fatalf("open: %q %v", pt, err)
	}
	other, _ := box.Seal([]byte("hunter2-long-password"), aad)
	if bytes.Equal(other, sealed) {
		t.Fatal("sealing is deterministic")
	}

	// Wrong context, other key, tampering and truncation all fail the same way.
	if _, err := box.Open(sealed, []byte("outbox:database_user:u2:1")); !errors.Is(err, ErrOpen) {
		t.Fatalf("other context: %v", err)
	}
	stranger, _ := New(bytes.Repeat([]byte{7}, 32))
	if _, err := stranger.Open(sealed, aad); !errors.Is(err, ErrOpen) {
		t.Fatalf("other key: %v", err)
	}
	for _, i := range []int{0, 5, 30, len(sealed) - 1} {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := box.Open(bad, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("tampered byte %d: %v", i, err)
		}
	}
	if _, err := box.Open(sealed[:20], aad); !errors.Is(err, ErrOpen) {
		t.Fatal("truncated value opened")
	}
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}
