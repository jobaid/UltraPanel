// Package enroll implements node enrollment: the master's HTTPS endpoint
// (POST /api/v1/enroll) and the agent's client for it.
//
// Flow:
//  1. The admin adds a node in the UI and gets a join token: opj1.<secret>.<ca-fingerprint>
//  2. On the node: panel-agent enroll -master https://panel.example.com -token opj1...
//     The agent generates its own ECDSA P-256 key (it never leaves the node) and a CSR.
//  3. The master redeems the token (single use, 15 min), signs the CSR with SAN
//     spiffe://ultrapanel/node/<id>, and returns the certificate and the CA.
//  4. The agent checks that the CA matches the fingerprint in the token, that the cert
//     chains to it, carries its node ID and matches its own key, then saves everything.
//
// Because of step 4, a man-in-the-middle can't make the agent trust a different CA.
// Over plain HTTP the token itself could still be sniffed and redeemed first, which is
// why the agent refuses http:// masters unless -insecure-http is given (local dev only).
package enroll

import (
	"errors"
	"regexp"
	"strings"
)

const tokenPrefix = "opj1"

var b64url43 = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// FormatToken builds the join token shown to the admin.
func FormatToken(secret, caFingerprint string) string {
	return tokenPrefix + "." + secret + "." + caFingerprint
}

// ParseToken splits a join token into its secret and the CA fingerprint.
func ParseToken(token string) (secret, caFingerprint string, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != tokenPrefix || !b64url43.MatchString(parts[1]) || !b64url43.MatchString(parts[2]) {
		return "", "", errors.New("enroll: malformed join token (expected opj1.<secret>.<fingerprint>)")
	}
	return parts[1], parts[2], nil
}
