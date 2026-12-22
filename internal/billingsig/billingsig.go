// Package billingsig signs and checks provisioning API requests.
//
// A billing system sends two headers:
//
//	X-UltraPanel-Integration: <integration id>
//	X-UltraPanel-Signature:   t=<unix seconds>,n=<nonce>,v1=<hex HMAC-SHA256(key, message)>
//
// where message is "<t>\n<nonce>\n<METHOD>\n<path and query, as sent>\n<body>" and the
// nonce is 16–64 random characters from [A-Za-z0-9_-], new for every request. Signing the
// method and path stops a signature being reused on another endpoint (a suspend body and a
// terminate body are both empty); the nonce lets the panel refuse replays while two
// identical requests in the same second (a quick retry) still differ.
package billingsig

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderIntegration and HeaderSignature are the request headers.
	HeaderIntegration = "X-UltraPanel-Integration"
	HeaderSignature   = "X-UltraPanel-Signature"
	// MaxSkew is how far a request's time may be from the panel's clock.
	MaxSkew = 5 * time.Minute
)

var (
	ErrMalformed = errors.New("billingsig: malformed signature header")
	ErrStale     = errors.New("billingsig: request time too far from the panel's clock")
	ErrMismatch  = errors.New("billingsig: signature mismatch")
)

var reNonce = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

func mac(key []byte, t int64, nonce, method, uri string, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strconv.FormatInt(t, 10) + "\n" + nonce + "\n" + method + "\n" + uri + "\n"))
	m.Write(body)
	return m.Sum(nil)
}

// NewNonce returns a random nonce.
func NewNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Sign returns the signature header value for a request with the given nonce.
func Sign(key []byte, t time.Time, nonce, method, uri string, body []byte) string {
	ts := t.Unix()
	return "t=" + strconv.FormatInt(ts, 10) + ",n=" + nonce + ",v1=" + hex.EncodeToString(mac(key, ts, nonce, method, uri, body))
}

// Parse splits a header value into its time, nonce and MAC.
func Parse(header string) (t int64, nonce string, sig []byte, err error) {
	var haveT bool
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return 0, "", nil, ErrMalformed
		}
		switch k {
		case "t":
			if t, err = strconv.ParseInt(v, 10, 64); err != nil || t <= 0 {
				return 0, "", nil, ErrMalformed
			}
			haveT = true
		case "n":
			if !reNonce.MatchString(v) {
				return 0, "", nil, ErrMalformed
			}
			nonce = v
		case "v1":
			if len(v) != 64 {
				return 0, "", nil, ErrMalformed
			}
			if sig, err = hex.DecodeString(v); err != nil {
				return 0, "", nil, ErrMalformed
			}
		}
	}
	if !haveT || nonce == "" || sig == nil {
		return 0, "", nil, ErrMalformed
	}
	return t, nonce, sig, nil
}

// Verify checks a header against the request at time now. It returns the nonce, which the
// caller records (per integration) to refuse replays.
func Verify(key []byte, header string, now time.Time, method, uri string, body []byte) (string, error) {
	t, nonce, sig, err := Parse(header)
	if err != nil {
		return "", err
	}
	if d := now.Sub(time.Unix(t, 0)); d > MaxSkew || d < -MaxSkew {
		return "", ErrStale
	}
	if !hmac.Equal(sig, mac(key, t, nonce, method, uri, body)) {
		return "", ErrMismatch
	}
	return nonce, nil
}
