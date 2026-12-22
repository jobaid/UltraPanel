// Package acme obtains certificates from an ACME CA (Let's Encrypt by default) with
// the lego library, answering HTTP-01 challenges from a webroot that every
// OpenLiteSpeed vhost serves at /.well-known/acme-challenge/ (ADR-008).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
)

const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

type Config struct {
	StateDir     string // account key + registration (0700)
	Email        string // optional contact for expiry notices
	DirectoryURL string // default Let's Encrypt production
	Webroot      string // the directory that holds .well-known/acme-challenge/
	// AcceptTOS must be true: the operator agrees to the CA's subscriber agreement.
	AcceptTOS bool
}

type Issuer struct {
	mu     sync.Mutex // lego clients are not safe for concurrent Obtain calls
	client *lego.Client
}

type user struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *user) GetEmail() string                        { return u.email }
func (u *user) GetRegistration() *registration.Resource { return u.reg }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

// New loads (or creates and registers) the ACME account.
func New(cfg Config) (*Issuer, error) {
	if !cfg.AcceptTOS {
		return nil, errors.New("acme: set ULTRAPANEL_ACME_ACCEPT_TOS=true after reading the CA's subscriber agreement")
	}
	if cfg.DirectoryURL == "" {
		cfg.DirectoryURL = LetsEncrypt
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(cfg.Webroot, ".well-known", "acme-challenge"), 0o755); err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(filepath.Join(cfg.StateDir, "account.key"))
	if err != nil {
		return nil, err
	}
	u := &user{email: cfg.Email, key: key}
	regFile := filepath.Join(cfg.StateDir, "registration.json")
	if b, err := os.ReadFile(regFile); err == nil {
		var reg registration.Resource
		if json.Unmarshal(b, &reg) == nil {
			u.reg = &reg
		}
	}
	lc := lego.NewConfig(u)
	lc.CADirURL = cfg.DirectoryURL
	lc.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(lc)
	if err != nil {
		return nil, err
	}
	provider, err := webroot.NewHTTPProvider(cfg.Webroot)
	if err != nil {
		return nil, err
	}
	if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
		return nil, err
	}
	if u.reg == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, err
		}
		u.reg = reg
		b, _ := json.Marshal(reg)
		if err := os.WriteFile(regFile, b, 0o600); err != nil {
			return nil, err
		}
	}
	return &Issuer{client: client}, nil
}

func (*Issuer) Name() string { return "letsencrypt" }

// Obtain requests a certificate for sans (HTTP-01). lego has no context support for
// Obtain; the caller's timeout bounds how long we wait for the result.
func (i *Issuer) Obtain(ctx context.Context, sans []string) ([]byte, []byte, error) {
	type result struct {
		res *certificate.Resource
		err error
	}
	done := make(chan result, 1)
	go func() {
		i.mu.Lock()
		defer i.mu.Unlock()
		res, err := i.client.Certificate.Obtain(certificate.ObtainRequest{Domains: sans, Bundle: true})
		done <- result{res, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, nil, r.err
		}
		return r.res.Certificate, r.res.PrivateKey, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func loadOrCreateKey(path string) (crypto.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("acme: account key is not PEM")
		}
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
